# Run in an elevated Windows PowerShell console or Windows Terminal.
param(
    [ValidateRange(0, 86400)]
    [int] $ScanSeconds = 0,
    [ValidateRange(0, 65535)]
    [int] $TracePort = 0
)

& {
    param([int] $ScanSeconds, [int] $TracePort)
    $ErrorActionPreference = 'Stop'
    if ($env:OS -ne 'Windows_NT') {
        throw 'This scanner requires Windows with the Pktmon streaming API.'
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Open PowerShell as Administrator and run the scanner again.'
        }
    }
    finally {
        $identity.Dispose()
    }

    if ($ScanSeconds -eq 0 -and ([Console]::IsInputRedirected -or $Host.Name -ne 'ConsoleHost')) {
        throw 'This shell does not support interactive scanning. Use -ScanSeconds to run a timed scan.'
    }

    # PowerShell cannot replace an Add-Type definition in an existing process.
    if (-not ('PktmonNeighbors.V7.Capture' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace PktmonNeighbors.V7
{
    public sealed class Neighbor
    {
        public string Protocol { get; internal set; }
        public string Device { get; internal set; }
        public string Chassis { get; internal set; }
        public string Port { get; internal set; }
        public string PortDescription { get; internal set; }
        public int? PortVlanId { get; internal set; }
        public int? NativeVlanId { get; internal set; }
        public string VoiceVlan { get; internal set; }
        public string ManagementIP { get; internal set; }
        public string SourceMAC { get; internal set; }
        public int Component { get; internal set; }
        public string Key { get; internal set; }
    }

    public sealed class PacketObservation
    {
        public string Key { get; internal set; }
        public string Flow { get; internal set; }
        public string Flags { get; internal set; }
        public int Appearance { get; internal set; }
        public int Component { get; internal set; }
        public int Edge { get; internal set; }
        public int Direction { get; internal set; }
        public uint DropReason { get; internal set; }
        public uint DropLocation { get; internal set; }
    }

    public static class Decoder
    {
        private static int U16(byte[] frame, int p)
        {
            return (frame[p] << 8) | frame[p + 1];
        }

        public static PacketObservation ReadTcp(byte[] frame, int packetType, int port)
        {
            int p = 0;
            if (packetType == 1)
            {
                if (frame.Length < 14) return null;
                int etherType = U16(frame, 12);
                p = 14;
                while (etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100)
                {
                    if (frame.Length - p < 4) return null;
                    etherType = U16(frame, p + 2);
                    p += 4;
                }
                if (etherType != 0x0800 && etherType != 0x86dd) return null;
            }

            IPAddress source = null;
            IPAddress destination = null;
            int end = frame.Length;
            if (packetType != 4) // TCP payloads start directly at the TCP header.
            {
                if ((packetType != 1 && packetType != 3) || frame.Length <= p) return null;
                int version = frame[p] >> 4;
                if (version == 4)
                {
                    if (end - p < 20 || frame[p + 9] != 6 || (U16(frame, p + 6) & 0x1fff) != 0)
                        return null;
                    int headerLength = (frame[p] & 15) * 4;
                    if (headerLength < 20) return null;
                    end = Math.Min(end, p + U16(frame, p + 2));
                    source = new IPAddress(new byte[] { frame[p + 12], frame[p + 13], frame[p + 14], frame[p + 15] });
                    destination = new IPAddress(new byte[] { frame[p + 16], frame[p + 17], frame[p + 18], frame[p + 19] });
                    p += headerLength;
                }
                else if (version == 6)
                {
                    if (end - p < 40) return null;
                    int next = frame[p + 6];
                    end = Math.Min(end, p + 40 + U16(frame, p + 4));
                    byte[] address = new byte[16];
                    Array.Copy(frame, p + 8, address, 0, 16);
                    source = new IPAddress(address);
                    Array.Copy(frame, p + 24, address, 0, 16);
                    destination = new IPAddress(address);
                    p += 40;
                    while (next != 6)
                    {
                        if (end - p < 8) return null;
                        int size;
                        switch (next)
                        {
                            case 0: case 43: case 60:
                                size = (frame[p + 1] + 1) * 8;
                                break;
                            case 44:
                                if ((U16(frame, p + 2) & 0xfff8) != 0) return null;
                                size = 8;
                                break;
                            case 51:
                                size = (frame[p + 1] + 2) * 4;
                                break;
                            default: return null;
                        }
                        next = frame[p];
                        p += size;
                    }
                }
                else return null;
            }

            if (end - p < 20 || (frame[p + 12] >> 4) < 5) return null;
            int from = U16(frame, p);
            int to = U16(frame, p + 2);
            if (from != port && to != port) return null;

            int flags = frame[p + 13];
            string flagNames = ((flags & 2) != 0 ? "SYN " : "") + ((flags & 16) != 0 ? "ACK " : "") +
                ((flags & 4) != 0 ? "RST " : "") + ((flags & 1) != 0 ? "FIN " : "");
            return new PacketObservation {
                Flow = source == null ? from + " -> " + to :
                    new IPEndPoint(source, from) + " -> " + new IPEndPoint(destination, to),
                Flags = flagNames.TrimEnd()
            };
        }

        private static string DisplayText(byte[] frame, int p, int length)
        {
            string value = Encoding.UTF8.GetString(frame, p, length).TrimEnd('\0');
            StringBuilder clean = new StringBuilder(value.Length);
            foreach (char c in value)
                clean.Append(char.IsControl(c) || char.IsWhiteSpace(c) ||
                    char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format ? ' ' : c);
            return clean.ToString().Trim();
        }

        private static string Identifier(byte[] frame, int p, int length, int macSubtype, int networkSubtype)
        {
            int subtype = frame[p];
            if (subtype == macSubtype && length == 7)
                return BitConverter.ToString(frame, p + 1, 6);
            if (subtype == networkSubtype && length > 2)
                return Address(frame, p + 2, length - 2, frame[p + 1])
                    ?? BitConverter.ToString(frame, p + 1, length - 1);
            return DisplayText(frame, p + 1, length - 1);
        }

        private static string Address(byte[] frame, int p, int length, int family)
        {
            if ((family != 1 || length != 4) && (family != 2 || length != 16))
                return null;
            byte[] bytes = new byte[length];
            Array.Copy(frame, p, bytes, 0, length);
            return new IPAddress(bytes).ToString();
        }

        private static string CdpAddress(byte[] frame, int p, int end)
        {
            if (end - p < 4)
                return null;

            uint count = ((uint)U16(frame, p) << 16) | (uint)U16(frame, p + 2);
            p += 4;
            while (count-- > 0 && end - p >= 4)
            {
                int encoding = frame[p++];
                int protocolLength = frame[p++];
                if (protocolLength > end - p - 2)
                    return null;

                int family = 0;
                if (encoding == 1 && protocolLength == 1 && frame[p] == 0xcc)
                    family = 1;
                if (encoding == 2 && protocolLength == 8 &&
                    frame[p] == 0xaa && frame[p + 1] == 0xaa && frame[p + 2] == 3 &&
                    frame[p + 3] == 0 && frame[p + 4] == 0 && frame[p + 5] == 0 &&
                    U16(frame, p + 6) == 0x86dd)
                    family = 2;

                p += protocolLength;
                int length = U16(frame, p);
                p += 2;
                if (length > end - p)
                    return null;
                string address = Address(frame, p, length, family);
                if (address != null)
                    return address;
                p += length;
            }
            return null;
        }

        public static Neighbor Read(byte[] frame, int component)
        {
            if (frame.Length < 14)
                return null;

            int p = 14;
            int etherType = U16(frame, 12);
            while (etherType == 0x8100 || etherType == 0x88a8 || etherType == 0x9100)
            {
                if (frame.Length - p < 4)
                    return null;
                etherType = U16(frame, p + 2);
                p += 4;
            }

            Neighbor neighbor = new Neighbor {
                Component = component,
                SourceMAC = BitConverter.ToString(frame, 6, 6)
            };

            string identity;
            if (etherType == 0x88cc)
            {
                neighbor.Protocol = "LLDP";
                identity = ReadLldp(frame, p, neighbor);
            }
            else if (etherType >= 12 && etherType <= 1500 && etherType <= frame.Length - p &&
                     frame[0] == 0x01 && frame[1] == 0 && frame[2] == 0x0c &&
                     frame[3] == 0xcc && frame[4] == 0xcc && frame[5] == 0xcc &&
                     U16(frame, p) == 0xaaaa && U16(frame, p + 2) == 0x0300 &&
                     U16(frame, p + 4) == 0x000c && U16(frame, p + 6) == 0x2000)
            {
                neighbor.Protocol = "CDP";
                identity = ReadCdp(frame, p + 8, p + etherType, neighbor);
            }
            else
            {
                return null;
            }

            if (identity == null)
                return null;

            neighbor.Key = neighbor.Protocol + "/" + identity;
            return neighbor;
        }

        private static string ReadLldp(byte[] frame, int p, Neighbor neighbor)
        {
            string chassisKey = null;
            string portKey = null;
            bool ttlPresent = false;
            while (frame.Length - p >= 2)
            {
                int header = U16(frame, p);
                int kind = header >> 9;
                int length = header & 0x1ff;
                p += 2;
                if (length > frame.Length - p)
                    return null;
                switch (kind)
                {
                    case 0:
                        return length == 0 && ttlPresent && chassisKey != null && portKey != null
                            ? chassisKey + "/" + portKey : null;
                    case 1:
                        if (length < 2) return null;
                        neighbor.Chassis = Identifier(frame, p, length, 4, 5);
                        chassisKey = BitConverter.ToString(frame, p, length);
                        break;
                    case 2:
                        if (length < 2) return null;
                        neighbor.Port = Identifier(frame, p, length, 3, 4);
                        portKey = BitConverter.ToString(frame, p, length);
                        break;
                    case 3:
                        if (length != 2 || U16(frame, p) == 0) return null;
                        ttlPresent = true;
                        break;
                    case 4:
                        neighbor.PortDescription = DisplayText(frame, p, length);
                        break;
                    case 5:
                        neighbor.Device = DisplayText(frame, p, length);
                        break;
                    case 8:
                        if (neighbor.ManagementIP == null && length >= 2 &&
                            frame[p] >= 2 && frame[p] <= length - 1)
                            neighbor.ManagementIP = Address(frame, p + 2, frame[p] - 1, frame[p + 1]);
                        break;
                    case 127:
                        ReadLldpVlan(frame, p, length, neighbor);
                        break;
                }
                p += length;
            }
            return null;
        }

        private static void ReadLldpVlan(byte[] frame, int p, int length, Neighbor neighbor)
        {
            // IEEE 802.1 Port VLAN ID (00-80-C2, subtype 1).
            if (length == 6 && U16(frame, p) == 0x0080 && U16(frame, p + 2) == 0xc201)
            {
                int pvid = U16(frame, p + 4);
                if (pvid >= 1 && pvid <= 4094)
                    neighbor.PortVlanId = pvid;
                return;
            }

            // LLDP-MED Network Policy (00-12-BB, subtype 2), application 1 (voice).
            if (length != 8 || U16(frame, p) != 0x0012 || U16(frame, p + 2) != 0xbb02 ||
                frame[p + 4] != 1 || (frame[p + 5] & 0x80) != 0)
                return;

            if ((frame[p + 5] & 0x40) == 0)
            {
                neighbor.VoiceVlan = "Untagged";
                return;
            }

            int vid = (U16(frame, p + 5) >> 1) & 0x0fff;
            if (vid == 0)
                neighbor.VoiceVlan = "Priority tagged";
            else if (vid <= 4094)
                neighbor.VoiceVlan = vid + " (tagged)";
        }

        private static string ReadCdp(byte[] frame, int p, int end, Neighbor neighbor)
        {
            if ((frame[p] != 1 && frame[p] != 2) || frame[p + 1] == 0)
                return null;
            p += 4;
            string deviceKey = null;
            string portKey = null;
            string advertisedAddress = null;
            while (end - p >= 4)
            {
                int kind = U16(frame, p);
                int length = U16(frame, p + 2) - 4;
                p += 4;
                if (length < 0 || length > end - p)
                    return null;
                switch (kind)
                {
                    case 1:
                        neighbor.Device = DisplayText(frame, p, length);
                        deviceKey = BitConverter.ToString(frame, p, length);
                        break;
                    case 2:
                        advertisedAddress = CdpAddress(frame, p, p + length);
                        break;
                    case 3:
                        neighbor.Port = DisplayText(frame, p, length);
                        portKey = BitConverter.ToString(frame, p, length);
                        break;
                    case 0x0a: // Native VLAN
                        if (length == 2)
                        {
                            int vid = U16(frame, p);
                            if (vid >= 1 && vid <= 4094)
                                neighbor.NativeVlanId = vid;
                        }
                        break;
                    case 0x0e: // VoIP VLAN Reply: appliance type followed by VLAN ID
                        if (length == 3)
                        {
                            int vid = U16(frame, p + 1);
                            if (vid >= 1 && vid <= 4094)
                                neighbor.VoiceVlan = vid.ToString();
                        }
                        break;
                    case 0x16:
                        neighbor.ManagementIP = CdpAddress(frame, p, p + length);
                        break;
                }
                p += length;
            }

            neighbor.ManagementIP = neighbor.ManagementIP ?? advertisedAddress;
            return p == end && !String.IsNullOrEmpty(deviceKey) && !String.IsNullOrEmpty(portKey)
                ? deviceKey + "/" + portKey : null;
        }
    }

    public sealed class Capture : IDisposable
    {
        private const string Library = "PktMonApi.dll";
        private readonly DataCallback onData;
        private readonly EventCallback onEvent;
        private readonly int tracePort;
        private readonly ConcurrentQueue<PacketObservation> packets = new ConcurrentQueue<PacketObservation>();
        private int packetObservations;
        private volatile bool traceIncomplete;
        private readonly ConcurrentDictionary<string, Neighbor> neighbors =
            new ConcurrentDictionary<string, Neighbor>(StringComparer.Ordinal);
        private IntPtr monitor;
        private IntPtr session;
        private IntPtr stream;
        private bool active;
        private volatile bool failed;

        public bool Failed { get { return failed; } }
        public bool TraceIncomplete { get { return traceIncomplete; } }
        public PacketObservation[] TraceSnapshot() { return packets.ToArray(); }
        public Neighbor[] Snapshot()
        {
            return new System.Collections.Generic.List<Neighbor>(neighbors.Values).ToArray();
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void DataCallback(IntPtr context, ref DataDescriptor data);
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate void EventCallback(IntPtr context, IntPtr info, int kind);

        [StructLayout(LayoutKind.Sequential)]
        private struct DataDescriptor
        {
            public IntPtr Data;
            public uint DataSize, MetadataOffset, PacketOffset, PacketLength, MissedWrites, MissedReads;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StreamConfiguration
        {
            public IntPtr Context;
            public EventCallback OnEvent;
            public DataCallback OnData;
            public ushort BufferMultiplier, TruncationSize;
        }

        [DllImport(Library, ExactSpelling = true)]
        private static extern int PacketMonitorInitialize(uint version, IntPtr reserved, out IntPtr handle);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int PacketMonitorCreateLiveSession(IntPtr handle, string name, out IntPtr session);
        [DllImport(Library, ExactSpelling = true)]
        private static extern int PacketMonitorCreateRealtimeStream(IntPtr handle, ref StreamConfiguration configuration, out IntPtr stream);
        [DllImport(Library, ExactSpelling = true)]
        private static extern int PacketMonitorAttachOutputToSession(IntPtr session, IntPtr stream);
        [DllImport(Library, ExactSpelling = true)]
        private static extern int PacketMonitorSetSessionActive(IntPtr session, byte active);
        [DllImport(Library, ExactSpelling = true)]
        private static extern void PacketMonitorCloseRealtimeStream(IntPtr stream);
        [DllImport(Library, ExactSpelling = true)]
        private static extern void PacketMonitorCloseSessionHandle(IntPtr session);
        [DllImport(Library, ExactSpelling = true)]
        private static extern void PacketMonitorUninitialize(IntPtr handle);

        public Capture(int tracePort)
        {
            this.tracePort = tracePort;
            onData = Receive;
            onEvent = HandleEvent;
            try
            {
                Check(PacketMonitorInitialize(0x00010000, IntPtr.Zero, out monitor), "Initialize Pktmon");
                Check(PacketMonitorCreateLiveSession(monitor, "SwitchPeek " + Guid.NewGuid(), out session), "Create Pktmon session");
                StreamConfiguration settings = new StreamConfiguration {
                    OnData = onData, OnEvent = onEvent, BufferMultiplier = 10, TruncationSize = 2048
                };
                Check(PacketMonitorCreateRealtimeStream(monitor, ref settings, out stream), "Create Pktmon stream");
                Check(PacketMonitorAttachOutputToSession(session, stream), "Attach Pktmon stream");
                Check(PacketMonitorSetSessionActive(session, 1), "Start Pktmon capture");
                active = true;
            }
            catch (Exception ex)
            {
                Dispose();
                if (ex is DllNotFoundException || ex is EntryPointNotFoundException)
                    throw new PlatformNotSupportedException("This Windows build does not expose the Pktmon streaming API.", ex);
                throw;
            }
        }

        private static void Check(int result, string operation)
        {
            if (result < 0)
                throw new InvalidOperationException(operation + " failed (0x" + result.ToString("X8") + ").",
                    Marshal.GetExceptionForHR(result));
        }

        private void HandleEvent(IntPtr context, IntPtr info, int kind)
        {
            if (kind == 2)
                failed = true;
        }

        private void Receive(IntPtr context, ref DataDescriptor data)
        {
            try
            {
                // The metadata identifies receive events at a network interface (Rx)
                // and distinguishes Ethernet frames from other payload formats.
                if (data.Data == IntPtr.Zero || data.DataSize < 18 ||
                    data.MetadataOffset > data.DataSize - 18 ||
                    data.PacketOffset > data.DataSize || data.PacketLength < 14 ||
                    data.PacketLength > 2048 || data.PacketLength > data.DataSize - data.PacketOffset ||
                    data.DataSize > Int32.MaxValue)
                    return;

                IntPtr metadata = IntPtr.Add(data.Data, (int)data.MetadataOffset);
                IntPtr packet = IntPtr.Add(data.Data, (int)data.PacketOffset);
                if (tracePort != 0)
                {
                    if (data.MissedReads != 0 || data.MissedWrites != 0)
                        traceIncomplete = true;
                    if (data.DataSize - data.MetadataOffset >= 32)
                        ReceiveTrace(metadata, packet, (int)data.PacketLength);
                    return;
                }
                if (Marshal.ReadInt16(metadata, 12) != 3 || Marshal.ReadInt16(metadata, 14) != 1)
                    return;
                int component = (ushort)Marshal.ReadInt16(metadata, 16);
                if (!IsDiscoveryDestination(packet))
                    return;

                byte[] frame = new byte[(int)data.PacketLength];
                Marshal.Copy(packet, frame, 0, frame.Length);
                Neighbor neighbor = Decoder.Read(frame, component);
                if (neighbor != null)
                    neighbors[neighbor.Key + "/" + component] = neighbor;
            }
            catch (Exception)
            {
                // Managed exceptions must not cross the native callback boundary.
                failed = true;
            }
        }

        private void ReceiveTrace(IntPtr metadata, IntPtr packet, int length)
        {
            int packetType = (ushort)Marshal.ReadInt16(metadata, 14);
            if (packetType != 1 && packetType != 3 && packetType != 4) return;
            byte[] frame = new byte[length];
            Marshal.Copy(packet, frame, 0, length);
            PacketObservation observation = Decoder.ReadTcp(frame, packetType, tracePort);
            if (observation == null) return;

            if (System.Threading.Interlocked.Increment(ref packetObservations) > 2048)
            {
                traceIncomplete = true;
                return;
            }

            // Pktmon identifies each packet by its group ID and packet number.
            observation.Key = Marshal.ReadInt64(metadata, 0).ToString("X16") + "/" +
                (ushort)Marshal.ReadInt16(metadata, 8);
            observation.Appearance = (ushort)Marshal.ReadInt16(metadata, 10);
            observation.Direction = (ushort)Marshal.ReadInt16(metadata, 12);
            observation.Component = (ushort)Marshal.ReadInt16(metadata, 16);
            observation.Edge = (ushort)Marshal.ReadInt16(metadata, 18);
            ReadDropMetadata(metadata, observation);
            packets.Enqueue(observation);
        }

        public static void ReadDropMetadata(IntPtr metadata, PacketObservation observation)
        {
            // Some Windows builds stream these fields without the two bytes
            // of padding in the documented layout. Use the drop-location
            // facility marker to distinguish a location from adjacent fields.
            uint location = unchecked((uint)Marshal.ReadInt32(metadata, 28));
            int reasonOffset = 24;
            if ((location & 0xffff0000u) != 0xe0000000u)
            {
                location = unchecked((uint)Marshal.ReadInt32(metadata, 26));
                reasonOffset = 22;
                if ((location & 0xffff0000u) != 0xe0000000u) return;
            }
            observation.DropLocation = location;
            observation.DropReason = unchecked((uint)Marshal.ReadInt32(metadata, reasonOffset));
        }

        private static bool IsDiscoveryDestination(IntPtr packet)
        {
            if (Marshal.ReadByte(packet, 0) != 1)
                return false;
            int second = Marshal.ReadByte(packet, 1);
            int third = Marshal.ReadByte(packet, 2);
            int last = Marshal.ReadByte(packet, 5);
            if (second == 0 && third == 0x0c && last == 0xcc)
                return Marshal.ReadByte(packet, 3) == 0xcc && Marshal.ReadByte(packet, 4) == 0xcc;
            return second == 0x80 && third == 0xc2 &&
                Marshal.ReadByte(packet, 3) == 0 && Marshal.ReadByte(packet, 4) == 0 &&
                (last == 0 || last == 3 || last == 0x0e);
        }

        public void Stop()
        {
            if (active)
            {
                Check(PacketMonitorSetSessionActive(session, 0), "Stop Pktmon capture");
                active = false;
            }
        }

        public void Dispose()
        {
            if (active)
            {
                PacketMonitorSetSessionActive(session, 0);
                active = false;
            }
            if (stream != IntPtr.Zero)
            {
                PacketMonitorCloseRealtimeStream(stream);
                stream = IntPtr.Zero;
            }
            if (session != IntPtr.Zero)
            {
                PacketMonitorCloseSessionHandle(session);
                session = IntPtr.Zero;
            }
            if (monitor != IntPtr.Zero)
            {
                PacketMonitorUninitialize(monitor);
                monitor = IntPtr.Zero;
            }
            GC.KeepAlive(onData);
            GC.KeepAlive(onEvent);
        }
    }
}
'@
    }

    if ($ScanSeconds -eq 0 -and $TracePort -eq 0) {
        Write-Host 'Press Space to scan for CDP/LLDP, T to trace a TCP port, or Esc to exit.'
        do {
            $key = [Console]::ReadKey($true).Key
            if ($key -eq [ConsoleKey]::Escape) { return }
        } until ($key -eq [ConsoleKey]::Spacebar -or $key -eq [ConsoleKey]::T)

        if ($key -eq [ConsoleKey]::T) {
            if (-not [int]::TryParse((Read-Host 'TCP port to trace'), [ref] $TracePort) -or
                $TracePort -lt 1 -or $TracePort -gt 65535) {
                throw 'Enter a TCP port from 1 to 65535.'
            }
        }
    }

    $counts = @{ CDP = 0; LLDP = 0 }
    $capture = [PktmonNeighbors.V7.Capture]::new($TracePort)
    try {
        $activity = 'Scanning for CDP and LLDP'
        if ($TracePort -gt 0) { $activity = "Tracing TCP port $TracePort. Reproduce the connection attempt now" }
        if ($ScanSeconds -gt 0) {
            $timer = [Diagnostics.Stopwatch]::StartNew()
            Write-Host "$activity ($ScanSeconds seconds)."
        }
        else {
            # Allow the starting Space press and any auto-repeat to settle.
            # Some remote terminals forward key-down events only.
            $spaceQuietTime = [Diagnostics.Stopwatch]::StartNew()
            Write-Host "$activity. Press Space to stop."
        }

        do {
            $stopping = $ScanSeconds -gt 0 -and $timer.Elapsed.TotalSeconds -ge $ScanSeconds
            # Poll with the same console API used to read the key, so key-up
            # records cannot send the scan loop into a blocking key-down read.
            while ($ScanSeconds -eq 0 -and [Console]::KeyAvailable) {
                $key = [Console]::ReadKey($true).Key
                if ($key -eq [ConsoleKey]::Escape -or
                    ($key -eq [ConsoleKey]::Spacebar -and $spaceQuietTime.ElapsedMilliseconds -ge 750)) {
                    $stopping = $true
                    break
                }
                if ($key -eq [ConsoleKey]::Spacebar) { $spaceQuietTime.Restart() }
            }

            if ($stopping) { $capture.Stop() }

            if ($TracePort -eq 0) {
                $neighbors = $capture.Snapshot()
                foreach ($protocol in @('CDP', 'LLDP')) {
                    $count = @($neighbors | Where-Object Protocol -eq $protocol | Group-Object Key).Count
                    if ($count -gt $counts[$protocol]) {
                        $noun = 'neighbors'
                        if ($count -eq 1) { $noun = 'neighbor' }
                        Write-Host "$count $protocol $noun found"
                        $counts[$protocol] = $count
                    }
                }
            }

            if ($capture.Failed) {
                Write-Warning 'The Pktmon stream was interrupted. Showing results collected so far.'
                break
            }
            if (-not $stopping) { Start-Sleep -Milliseconds 100 }
        } until ($stopping)
    }
    finally {
        $capture.Dispose()
    }

    $neighbors = $capture.Snapshot()
    if ($TracePort -eq 0 -and $neighbors.Length -eq 0) {
        Write-Host 'No CDP or LLDP neighbors found. The switch may need more time to send an advertisement.'
        return
    }

    $adapters = @{}
    $pktmon = Join-Path ([Environment]::SystemDirectory) 'pktmon.exe'
    if (Test-Path -LiteralPath $pktmon) {
        try {
            $listArgs = @('list')
            if ($TracePort -gt 0) { $listArgs += '--all' }
            foreach ($line in (& $pktmon @listArgs 2>$null)) {
                if ($line -match '^\s*(\d+)\s+(?:[\da-f]{2}[:-]){5}[\da-f]{2}\s+(.+?)\s*$') {
                    $adapters[[int]$Matches[1]] = $Matches[2]
                }
                elseif ($TracePort -gt 0 -and $line -match '^\s*(\d+)\s+(\S+\.sys)\b\s*(.*)$') {
                    $adapters[[int]$Matches[1]] = $Matches[2]
                }
            }
        }
        catch {
            Write-Verbose "Could not look up Pktmon adapter names. $_"
        }
    }

    if ($TracePort -gt 0) {
        if ($capture.TraceIncomplete) {
            Write-Warning 'The trace missed observations or reached its 2048-observation limit.'
        }

        $packets = $capture.TraceSnapshot()
        if ($packets.Length -eq 0) {
            Write-Host "No TCP packets matching port $TracePort were observed on this Windows endpoint."
            return
        }

        $directions = @('Unknown', 'In', 'Out', 'Rx', 'Tx', 'Ingress', 'Egress')
        $dropReasons = @{
            '0' = 'Unknown'
            '8' = 'Filtered'
            '12' = 'Failed security policy'
            '1203' = 'Invalid checksum'
            '1204' = 'Transport endpoint not found'
            '1207' = 'Receive inspection'
            '1231' = 'Accept inspection'
        }
        $dropLocations = @{
            'E0004502' = 'TCP listener inspection'
            'E0004503' = 'TCP listener inspection'
            'E0004504' = 'TCP SYN receive inspection'
            'E0004505' = 'TCP transport inspection'
        }
        foreach ($packet in ($packets | Group-Object Key)) {
            $observations = @($packet.Group | Sort-Object Appearance)
            $header = $observations | Where-Object { $_.Flow.Contains(':') } | Select-Object -First 1
            if (-not $header) { $header = $observations[0] }
            Write-Host ''
            Write-Host ('TCP {0} {1} [{2}]' -f $header.Flow, $header.Flags, $packet.Name)
            $dropObserved = $false
            foreach ($observation in $observations) {
                $componentName = $adapters[$observation.Component]
                $component = 'component {0}' -f $observation.Component
                if ($componentName) { $component = "$component ($componentName)" }
                $direction = $directions[$observation.Direction]
                $line = '  #{0} {1} {2}, edge {3}' -f $observation.Appearance, $direction, $component, $observation.Edge
                if ($observation.DropLocation -ne 0) {
                    $dropObserved = $true
                    $reason = $dropReasons[[string] $observation.DropReason]
                    if ($reason) { $reason = "$reason " }
                    $locationCode = '{0:X8}' -f $observation.DropLocation
                    $location = $dropLocations[$locationCode]
                    if ($location) { $location = "$location " }
                    $line += ' | DROP: {0}(location 0x{1}, {2}reason {3})' -f $location, $locationCode, $reason, $observation.DropReason
                }
                Write-Host $line
            }
            if (-not $dropObserved) {
                Write-Host ('  Last seen: {0}. No drop reported for this packet.' -f $component)
            }
        }
        return
    }

    $uniqueNeighbors = $neighbors | Group-Object Key | ForEach-Object {
        $observations = @($_.Group | Sort-Object Component)
        $namedAdapter = $observations | Where-Object { $adapters.ContainsKey($_.Component) } |
            Select-Object -First 1
        if ($namedAdapter) { $namedAdapter } else { $observations[0] }
    }

    foreach ($group in ($uniqueNeighbors | Sort-Object Component | Group-Object Component)) {
        $component = $group.Group[0].Component
        $adapter = $adapters[$component]
        if (-not $adapter) { $adapter = 'Pktmon component {0}' -f $component }
        Write-Host ''
        Write-Host "Adapter: $adapter"

        $rows = @($group.Group | Sort-Object Protocol, Device, Port | ForEach-Object {
            $device = $_.Device
            if (-not $device) { $device = $_.Chassis }
            [pscustomobject]@{
                Proto = $_.Protocol
                Device = $device
                Port = $_.Port
                'Mgmt IP' = $_.ManagementIP
                'Port Description' = $_.PortDescription
                'Port VLAN' = $_.PortVlanId
                'Native VLAN' = $_.NativeVlanId
                'Voice VLAN' = $_.VoiceVlan
                'Source MAC' = $_.SourceMAC
            }
        })
        $rows | Format-Table -Property Proto, Device, Port, 'Mgmt IP' -AutoSize -Wrap | Out-Host

        foreach ($row in $rows) {
            Write-Host ('  {0} ({1}, port {2})' -f $row.Device, $row.Proto, $row.Port)
            foreach ($label in 'Port Description', 'Port VLAN', 'Native VLAN', 'Voice VLAN', 'Source MAC') {
                $value = $row.$label
                if ($null -ne $value -and $value -ne '') {
                    Write-Host ('    {0}: {1}' -f $label, $value)
                }
            }
        }
    }
} -ScanSeconds $ScanSeconds -TracePort $TracePort
