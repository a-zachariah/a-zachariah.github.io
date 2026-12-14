# Set this to the public URL of switchpeek.ps1 before hosting this launcher.
& {
    param([string] $LauncherPath)

    $ErrorActionPreference = 'Stop'
    $scannerUri = 'https://a-zachariah.github.io/switchpeek.ps1'

    if ($env:OS -ne 'Windows_NT') {
        throw 'SwitchPeek requires Windows.'
    }

    $scannerPath = ''
    if ($LauncherPath) {
        $scannerPath = Join-Path (Split-Path -Parent $LauncherPath) 'switchpeek.ps1'
        if (-not (Test-Path -LiteralPath $scannerPath -PathType Leaf)) {
            throw 'Keep s.ps1 and switchpeek.ps1 in the same folder.'
        }
    }
    elseif (([uri] $scannerUri).Host -eq 'yourname.github.io') {
        throw 'Set the scanner URL in s.ps1 to your hosted switchpeek.ps1.'
    }

    $menu = {
        param([string] $ScannerPath, [string] $ScannerUri)

        $ErrorActionPreference = 'Stop'
        $Host.UI.RawUI.WindowTitle = 'SwitchPeek'
        $Host.UI.RawUI.BackgroundColor = [ConsoleColor]::Black
        $Host.UI.RawUI.ForegroundColor = [ConsoleColor]::Gray
        $downloadedScanner = $null

        while ($true) {
            Clear-Host
            Write-Host 'SwitchPeek'
            Write-Host '  1  Scan for CDP / LLDP neighbors'
            Write-Host '  0  Exit'
            Write-Host ''
            Write-Host 'Select an option.'

            $key = [Console]::ReadKey($true).KeyChar
            if ($key -eq '0' -or $key -eq [char] 27) { return }
            if ($key -ne '1') { continue }

            Write-Host ''
            try {
                if ($ScannerPath) {
                    & $ScannerPath
                }
                else {
                    if ($null -eq $downloadedScanner) {
                        $source = Invoke-RestMethod -Uri $ScannerUri
                        $downloadedScanner = [scriptblock]::Create($source)
                    }
                    & $downloadedScanner
                }
            }
            catch {
                Write-Host $_.Exception.Message -ForegroundColor Red
            }

            Write-Host ''
            Write-Host 'Press Enter to return to the menu.'
            do {
                $key = [Console]::ReadKey($true).Key
            } until ($key -eq [ConsoleKey]::Enter)
        }
    }

    $encoding = [Text.Encoding]::Unicode
    $pathArgument = [Convert]::ToBase64String($encoding.GetBytes($scannerPath))
    $uriArgument = [Convert]::ToBase64String($encoding.GetBytes($scannerUri))
    $command = @"
`$path = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('$pathArgument'))
`$uri = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('$uriArgument'))
& {
$menu
} `$path `$uri
"@
    $encodedCommand = [Convert]::ToBase64String($encoding.GetBytes($command))
    $systemDirectory = [Environment]::SystemDirectory
    $powerShellPath = Join-Path $systemDirectory 'WindowsPowerShell\v1.0\powershell.exe'

    # Start the console host explicitly so Windows Terminal does not take over.
    $launch = @{
        FilePath = Join-Path $systemDirectory 'conhost.exe'
        ArgumentList = '"{0}" -NoLogo -NoProfile -EncodedCommand {1}' -f $powerShellPath, $encodedCommand
        WindowStyle = 'Normal'
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $launch.Verb = 'RunAs'
        }
    }
    finally {
        $identity.Dispose()
    }

    Start-Process @launch
} $MyInvocation.MyCommand.Path
