& {
    # ==========================================================
    # Configuration
    # ==========================================================
    $MinTargetVersion = [version]"15.85.6.0"  # Skips download/install if installed version >= this
    $MsiDownloadUrl   = ""                     # Direct URL to your custom TeamViewer_Host.msi (if applicable)
    $CustomConfigId   = ""                     # Optional: CUSTOMCONFIGID for MSI installs
    $AssignmentId     = ""                     # Optional: ASSIGNMENTID for MSI installs
    # ==========================================================

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    # 1. Locate existing TeamViewer executable
    $Paths = @(
        "$env:ProgramFiles\TeamViewer\TeamViewer.exe",
        "${env:ProgramFiles(x86)}\TeamViewer\TeamViewer.exe"
    )
    $TvExe = $Paths | Where-Object { Test-Path $_ } | Select-Object -First 1

    # Configure WebClient with standard User-Agent to prevent HTTP 403 blocks
    $WebClient = New-Object System.Net.WebClient
    $WebClient.Headers.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
    $BaseUrl = "https://teamviewer.com"

    try {
        # ==========================================================
        # Scenario 0: Fresh Installation (TeamViewer NOT installed)
        # ==========================================================
        if (-not $TvExe) {
            $Is64BitOS = [Environment]::Is64BitOperatingSystem
            Write-Output "TeamViewer is not installed. Starting fresh Host installation ($(if ($Is64BitOS) {'x64'} else {'x86'}))..."

            # Use custom MSI if configured; otherwise download official TeamViewer Host EXE
            if (-not [string]::IsNullOrWhiteSpace($MsiDownloadUrl)) {
                $MsiPath = "$env:TEMP\TeamViewer_Fresh.msi"
                Write-Output "Downloading custom MSI package..."
                $WebClient.DownloadFile($MsiDownloadUrl, $MsiPath)

                $MsiArgs = "/i `"$MsiPath`" ALLUSERS=1 /qn /norestart"
                if (-not [string]::IsNullOrWhiteSpace($CustomConfigId)) { $MsiArgs += " CUSTOMCONFIGID=$CustomConfigId" }
                if (-not [string]::IsNullOrWhiteSpace($AssignmentId))   { $MsiArgs += " ASSIGNMENTID=$AssignmentId" }

                Write-Output "Installing MSI silently..."
                $Proc = Start-Process "msiexec.exe" -ArgumentList $MsiArgs -Wait -PassThru
                Remove-Item -Path $MsiPath -Force -ErrorAction SilentlyContinue

                if ($Proc.ExitCode -notin @(0, 3010)) {
                    throw "msiexec failed with exit code $($Proc.ExitCode)"
                }
            }
            else {
                $Url = if ($Is64BitOS) { "$BaseUrl/TeamViewer_Host_Setup_x64.exe" } else { "$BaseUrl/TeamViewer_Host_Setup.exe" }
                $ExePath = "$env:TEMP\TeamViewer_Fresh.exe"
                Write-Output "Downloading official Host installer from $Url..."
                $WebClient.DownloadFile($Url, $ExePath)

                $Sig = Get-AuthenticodeSignature -FilePath $ExePath
                if ($Sig.Status -ne "Valid" -or $Sig.SignerCertificate.Subject -notlike "*TeamViewer*") {
                    Remove-Item -Path $ExePath -Force -ErrorAction SilentlyContinue
                    throw "Signature validation failed (Status: $($Sig.Status)). Aborting."
                }

                Write-Output "Installing TeamViewer Host silently..."
                $Proc = Start-Process -FilePath $ExePath -ArgumentList "/S" -Wait -PassThru
                Remove-Item -Path $ExePath -Force -ErrorAction SilentlyContinue

                if ($Proc.ExitCode -ne 0) {
                    throw "Installer exited with code $($Proc.ExitCode)"
                }
            }

            Start-Sleep -Seconds 5
            Start-Service -Name "TeamViewer" -ErrorAction SilentlyContinue
            $TvExeNew = $Paths | Where-Object { Test-Path $_ } | Select-Object -First 1
            $InstalledVer = if ($TvExeNew) { (Get-Item $TvExeNew).VersionInfo.FileVersion } else { "Unknown" }
            Write-Output "Fresh installation complete! Installed Version: $InstalledVer"
            return
        }

        # ==========================================================
        # Existing Installation Detected -> Inspect Version & Type
        # ==========================================================
        $OldVersionRaw = (Get-Item $TvExe).VersionInfo.FileVersion
        $OldVersion    = [version]($OldVersionRaw -replace '[^0-9.]', '')
        $Is64Bit       = $TvExe -like "$env:ProgramFiles\*"
        $InstallDir    = Split-Path -Path $TvExe -Parent

        $UninstallKeys = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like "TeamViewer*" }

        $IsMsi  = $UninstallKeys.WindowsInstaller -contains 1
        $IsHost = ($UninstallKeys.DisplayName -match "Host") -or (Test-Path "$InstallDir\TeamViewer_Host.exe")

        Write-Output "Detected: $(if ($IsMsi) {'MSI'} else {'EXE'}) | $(if ($IsHost) {'Host'} else {'Full'}) | $(if ($Is64Bit) {'x64'} else {'x86'}) | Installed Version: $OldVersion"

        # Fast version check before downloading anything
        if ($OldVersion -ge $MinTargetVersion) {
            Write-Output "TeamViewer is already up to date (Installed: $OldVersion >= Target: $MinTargetVersion). Exiting cleanly."
            return
        }

        # ==========================================================
        # Scenario A: Existing MSI Installation (e.g., TeamViewer 13 MSI Wrapper)
        # ==========================================================
        if ($IsMsi) {
            if ([string]::IsNullOrWhiteSpace($MsiDownloadUrl)) {
                Write-Output "MSI installation detected, but MsiDownloadUrl is empty. Skipping MSI endpoint."
                return
            }

            $MsiPath = "$env:TEMP\TeamViewer_Update.msi"
            Write-Output "Downloading MSI package..."
            $WebClient.DownloadFile($MsiDownloadUrl, $MsiPath)

            foreach ($Key in ($UninstallKeys | Where-Object { $_.WindowsInstaller -eq 1 })) {
                $ProductCode = $Key.PSChildName
                if ($ProductCode -match "^\{[0-9A-Fa-f-]+\}$") {
                    Write-Output "Uninstalling legacy MSI ($($Key.DisplayName))..."
                    Start-Process "msiexec.exe" -ArgumentList "/x `"$ProductCode`" /qn /norestart" -Wait
                }
            }

            Stop-Service -Name "TeamViewer" -Force -ErrorAction SilentlyContinue
            Get-Process -Name "TeamViewer*" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3

            $MsiArgs = "/i `"$MsiPath`" ALLUSERS=1 /qn /norestart"
            if (-not [string]::IsNullOrWhiteSpace($CustomConfigId)) { $MsiArgs += " CUSTOMCONFIGID=$CustomConfigId" }
            if (-not [string]::IsNullOrWhiteSpace($AssignmentId))   { $MsiArgs += " ASSIGNMENTID=$AssignmentId" }

            Write-Output "Installing updated MSI silently..."
            $Proc = Start-Process "msiexec.exe" -ArgumentList $MsiArgs -Wait -PassThru
            Remove-Item -Path $MsiPath -Force -ErrorAction SilentlyContinue

            if ($Proc.ExitCode -notin @(0, 3010)) {
                throw "msiexec failed with exit code $($Proc.ExitCode)"
            }
        }
        # ==========================================================
        # Scenario B: Existing Standard EXE Installation (Host or Full)
        # ==========================================================
        else {
            if ($IsHost) {
                $Url = if ($Is64Bit) { "$BaseUrl/TeamViewer_Host_Setup_x64.exe" } else { "$BaseUrl/TeamViewer_Host_Setup.exe" }
            } else {
                $Url = if ($Is64Bit) { "$BaseUrl/TeamViewer_Setup_x64.exe" } else { "$BaseUrl/TeamViewer_Setup.exe" }
            }

            $ExePath = "$env:TEMP\TeamViewer_Update.exe"
            Write-Output "Downloading EXE installer from $Url..."
            $WebClient.DownloadFile($Url, $ExePath)

            $Sig = Get-AuthenticodeSignature -FilePath $ExePath
            if ($Sig.Status -ne "Valid" -or $Sig.SignerCertificate.Subject -notlike "*TeamViewer*") {
                Remove-Item -Path $ExePath -Force -ErrorAction SilentlyContinue
                throw "Signature validation failed (Status: $($Sig.Status)). Aborting."
            }

            $LatestVersionRaw = (Get-Item $ExePath).VersionInfo.FileVersion
            $LatestVersion    = [version]($LatestVersionRaw -replace '[^0-9.]', '')

            if ($OldVersion -ge $LatestVersion) {
                Write-Output "TeamViewer is already up to date (Installed: $OldVersion, Server: $LatestVersion). Exiting cleanly."
                Remove-Item -Path $ExePath -Force -ErrorAction SilentlyContinue
                return
            }

            Write-Output "Updating TeamViewer ($OldVersion -> $LatestVersion)..."
            Stop-Service -Name "TeamViewer" -Force -ErrorAction SilentlyContinue
            Get-Process -Name "TeamViewer*" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 3

            Write-Output "Installing EXE update silently..."
            $Proc = Start-Process -FilePath $ExePath -ArgumentList "/S" -Wait -PassThru
            Remove-Item -Path $ExePath -Force -ErrorAction SilentlyContinue

            if ($Proc.ExitCode -ne 0) {
                throw "Installer exited with code $($Proc.ExitCode)"
            }
        }

        # 3. Restart service and verify final version
        Start-Sleep -Seconds 5

Start-Service -Name "TeamViewer" -ErrorAction SilentlyContinue
$TvExeAfter = $Paths | Where-Object { Test-Path $_ } | Select-Object -First 1
$NewVersion = if ($TvExeAfter) { (Get-Item $TvExeAfter).VersionInfo.FileVersion } else { "Unknown" }
Write-Output "Update complete! Version: $OldVersion -> $NewVersion"
}
catch {
Start-Service -Name "TeamViewer" -ErrorAction SilentlyContinue
Write-Error "Operation failed: $_"
}
}
