& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $pc = $env:COMPUTERNAME
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = [Security.Principal.WindowsPrincipal]::new($who)

    Write-Host '========================================'
    Write-Host 'TeamViewer Maintenance V6'
    Write-Host "Computer: $pc"
    Write-Host "Account: $($who.Name)"
    Write-Host 'Policy: NO AUTOMATIC REBOOT'
    Write-Host '========================================'

    if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator or SYSTEM required'
    }

    $os64 = [Environment]::Is64BitOperatingSystem
    $native = if ($os64) {'Registry64'} else {'Registry32'}

    $pf = if ($env:ProgramW6432) {
        $env:ProgramW6432
    } else {
        $env:ProgramFiles
    }

    $pf32 = if ($os64) {
        ${env:ProgramFiles(x86)}
    } else {
        $pf
    }

    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'

    # =====================================================
    # SYSTEM READINESS - NEVER REBOOT
    # =====================================================

    function Assert-TVReady {

        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            'LocalMachine',$native
        )

        $sm = $null

        try {

            foreach ($path in @(
                "$cv\Component Based Servicing\RebootPending"
                "$cv\Component Based Servicing\RebootInProgress"
                "$cv\WindowsUpdate\Auto Update\RebootRequired"
                "$cv\Installer\InProgress"
            )) {

                $key = $base.OpenSubKey($path)

                if ($key) {

                    $key.Dispose()

                    throw "SKIPPED | $path"
                }
            }

            $sm = $base.OpenSubKey(
                'SYSTEM\CurrentControlSet\Control\Session Manager'
            )

            if (!$sm) {
                throw 'Cannot verify Session Manager'
            }

            foreach ($name in @(
                'PendingFileRenameOperations'
                'PendingFileRenameOperations2'
            )) {

                if (($sm.GetValue($name) -join '').Trim()) {

                    throw "SKIPPED | $name"
                }
            }

        } finally {

            if ($sm) {
                $sm.Dispose()
            }

            $base.Dispose()
        }
    }

    # =====================================================
    # TEAMVIEWER INVENTORY
    # =====================================================

    function Get-TVApps {

        $views = @('Registry32')

        if ($os64) {
            $views += 'Registry64'
        }

        foreach ($view in $views) {

            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                'LocalMachine',$view
            )

            $root = $null

            try {

                $root = $base.OpenSubKey("$cv\Uninstall")

                if (!$root) {
                    throw "Cannot inspect $view"
                }

                foreach ($key in $root.GetSubKeyNames()) {

                    $r = $root.OpenSubKey($key)

                    if (!$r) {
                        continue
                    }

                    try {

                        $name = ([string]$r.GetValue('DisplayName')).Trim()

                        if ($name -notmatch '^TeamViewer\b') {
                            continue
                        }

                        if ($name -match 'Wrapper') {

                            throw "SKIPPED | Legacy MSI Wrapper | $name"
                        }

                        if ($name -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \d+)?( \((32-bit|64-bit|x86|x64)\))?$') {

                            throw "SKIPPED | Other TeamViewer component | $name"
                        }

                        if ($r.GetValue('WindowsInstaller') -ne 1) {

                            throw "SKIPPED | EXE or unknown installer | $name"
                        }

                        if ($key -ne ([guid]$key).ToString('B')) {

                            throw 'Invalid MSI product ID'
                        }

                        [pscustomobject]@{

                            Name = $name
                            Id = $key

                            Bits = if ($view -eq 'Registry32') {
                                32
                            } else {
                                64
                            }

                            Edition = if ($name -match '\bHost\b') {
                                'Host'
                            } else {
                                'Full'
                            }

                            Version = [string]$r.GetValue('DisplayVersion')
                            Folder = [string]$r.GetValue('InstallLocation')
                        }

                    } finally {

                        $r.Dispose()
                    }
                }

            } finally {

                if ($root) {
                    $root.Dispose()
                }

                $base.Dispose()
            }
        }
    }

    # =====================================================
    # FILE VERSION
    # =====================================================

    function Get-TVVersion($path) {

        if (![IO.File]::Exists($path)) {
            return [version]'0.0.0'
        }

        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)

        [version]::new(
            $v.FileMajorPart,
            $v.FileMinorPart,
            $v.FileBuildPart
        )
    }

    # =====================================================
    # INSTALLATION LAYOUT VALIDATION
    # =====================================================

    function Assert-TVLayout {

        foreach ($path in $dir,"$dir\Update",$client,$serviceFile) {

            if (
                (Test-Path -LiteralPath $path) -and
                ((Get-Item -LiteralPath $path -Force).Attributes -band
                [IO.FileAttributes]::ReparsePoint)
            ) {
                throw "Redirected path | $path"
            }
        }

        if (
            (Test-Path "$dir\uninstall.exe") -or
            (Test-Path "$dir\tvca.dll")
        ) {

            throw 'SKIPPED | EXE or legacy installation files present'
        }

        if ($other -ne $dir -and (Test-Path "$other\TeamViewer.exe")) {

            throw 'SKIPPED | Multiple installation paths'
        }

        foreach ($path in $client,$serviceFile) {

            if (![IO.File]::Exists($path)) {
                continue
            }

            $br = [IO.BinaryReader]::new(
                [IO.File]::OpenRead($path)
            )

            try {

                $br.BaseStream.Position = 60
                $br.BaseStream.Position = $br.ReadUInt32()

                $machine = if ($app.Bits -eq 32) {
                    332
                } else {
                    34404
                }

                if (
                    $br.ReadUInt32() -ne 17744 -or
                    $br.ReadUInt16() -ne $machine
                ) {

                    throw "Architecture mismatch | $path"
                }

            } finally {

                $br.Dispose()
            }
        }

        $s = Get-CimInstance Win32_Service -Filter "Name='TeamViewer'"

        if (
            $s -and (
                $s.StartMode -eq 'Disabled' -or
                $s.PathName -notmatch (
                    '^"?' + [regex]::Escape($serviceFile) + '"?(\s|$)'
                )
            )
        ) {

            throw 'SKIPPED | Nonstandard or disabled service'
        }
    }

    # =====================================================
    # HEALTH CHECK
    # =====================================================

    function Test-TVHealth {

        $list = @(Get-TVApps)

        if (
            $list.Count -ne 1 -or
            $list[0].Id -ne $target.Id -or
            $list[0].Edition -ne $app.Edition -or
            $list[0].Bits -ne $app.Bits -or
            $list[0].Version -notin "$latest","$latest.0" -or
            (Get-TVVersion $client) -ne $latest
        ) {

            return $false
        }

        $svc = Get-CimInstance Win32_Service -Filter "Name='TeamViewer'"

        if (!$svc) {
            return !$requireService
        }

        if (
            $svc.State -ne 'Running' -or
            (Get-TVVersion $serviceFile) -ne $latest
        ) {

            return $false
        }

        $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)"

        return ($proc.ExecutablePath -eq $serviceFile)
    }

    # =====================================================
    # ISOLATED SIGNATURE AND MSI INSPECTION
    # =====================================================

    function Get-TVMedia($path,$mode) {

        $job = Start-Job -ArgumentList $path,$mode -ScriptBlock {

            param($file,$kind)

            $ErrorActionPreference = 'Stop'

            function Release-TVObject($o) {

                if ($null -ne $o) {

                    $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($o)
                }
            }

            $sig = Get-AuthenticodeSignature -LiteralPath $file

            if (
                $sig.Status -ne 'Valid' -or
                $sig.SignerCertificate.GetNameInfo(
                    'SimpleName',$false
                ) -notin 'TeamViewer Germany GmbH','TeamViewer GmbH'
            ) {

                throw "Signature rejected | $file"
            }

            if ($kind -eq 'VersionOnly') {
                return 'Valid'
            }

            $hash = (
                Get-FileHash -LiteralPath $file -Algorithm SHA256
            ).Hash

            $wi = $db = $summary = $null

            try {

                $wi = New-Object -ComObject WindowsInstaller.Installer

                $db = $wi.OpenDatabase($file,0)

                $values = @{}

                foreach ($prop in @(
                    'ProductCode'
                    'UpgradeCode'
                    'ProductVersion'
                )) {

                    $q = $row = $null

                    try {

                        $sql = 'SELECT `Value` FROM `Property` WHERE `Property` = ''{0}''' -f $prop

                        $q = $db.OpenView($sql)

                        $null = $q.Execute()

                        $row = $q.Fetch()

                        if (!$row) {
                            throw "Missing MSI property | $prop"
                        }

                        $values[$prop] = $row.GetType().InvokeMember(
                            'StringData',
                            'GetProperty',
                            $null,
                            $row,
                            @(1)
                        )

                    } finally {

                        Release-TVObject $row

                        if ($q) {

                            try {

                                $null = $q.Close()

                            } finally {

                                Release-TVObject $q
                            }
                        }
                    }
                }

                $summary = $wi.GetType().InvokeMember(
                    'SummaryInformation',
                    'GetProperty',
                    $null,
                    $wi,
                    @($file,0)
                )

                [pscustomobject]@{

                    Id = $values.ProductCode

                    Family = $values.UpgradeCode

                    Release = (
                        [version]$values.ProductVersion
                    ).ToString(3)

                    Code = $summary.GetType().InvokeMember(
                        'Property',
                        'GetProperty',
                        $null,
                        $summary,
                        @(9)
                    )

                    Hash = $hash
                }

            } finally {

                Release-TVObject $summary
                Release-TVObject $db
                Release-TVObject $wi
            }
        }

        try {

            if (!(Wait-Job -Job $job -Timeout 120)) {

                throw 'Media inspection timed out'
            }

            $result = Receive-Job -Job $job -ErrorAction Stop

            if ($job.State -ne 'Completed' -or !$result) {

                throw 'Media inspection failed'
            }

            return $result

        } finally {

            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }

    # =====================================================
    # WINDOWS INSTALLER REGISTRATION
    # =====================================================

    function Get-TVRegistration($id,[switch]$Absent) {

        $wi = New-Object -ComObject WindowsInstaller.Installer

        try {

            $type = $wi.GetType()

            $state = $type.InvokeMember(
                'ProductState',
                'GetProperty',
                $null,
                $wi,
                @($id)
            )

            if ($Absent) {

                if ($state -ne -1) {

                    throw 'Previous product is still registered'
                }

                return
            }

            if ($state -ne 5) {

                throw 'MSI is not fully registered'
            }

            $info = @{}

            foreach ($prop in @(
                'AssignmentType'
                'InstalledProductName'
                'VersionString'
                'PackageName'
                'PackageCode'
            )) {

                $info[$prop] = $type.InvokeMember(
                    'ProductInfo',
                    'GetProperty',
                    $null,
                    $wi,
                    @($id,$prop)
                )
            }

            if ($info.AssignmentType -ne '1') {

                throw 'Not a machine-wide MSI installation'
            }

            return $info

        } finally {

            $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($wi)
        }
    }

    # =====================================================
    # DOWNLOAD WITH READINESS CHECK
    # =====================================================

    function Get-TVDownload($relative,$outFile) {

        Assert-TVReady

        $url = "https://download.teamviewer.com/download/$relative"

        Write-Host "[$pc] Downloading $relative"

        Invoke-WebRequest -UseBasicParsing `
            -Uri $url `
            -OutFile $outFile `
            -MaximumRedirection 6 `
            -TimeoutSec 240
    }

    # =====================================================
    # SAFE TEMPORARY FILE CLEANUP
    # =====================================================

    function Remove-TVStage($path) {

        if (
            !$path -or
            [IO.Path]::GetDirectoryName($path) -ne $pf -or
            [IO.Path]::GetFileName($path) -notmatch '^TV6-[a-f0-9]{32}$'
        ) {

            return
        }

        for ($n=1; $n -le 8; $n++) {

            try {

                if (![IO.Directory]::Exists($path)) {
                    return
                }

                if (
                    [IO.File]::GetAttributes($path) -band
                    [IO.FileAttributes]::ReparsePoint
                ) {

                    Write-Warning "Cleanup blocked | $path"

                    return
                }

                foreach ($file in [IO.Directory]::GetFiles($path)) {

                    [IO.File]::Delete($file)
                }

                [IO.Directory]::Delete($path,$false)

                Write-Host "[$pc] Temporary files removed" -ForegroundColor Green

                return

            } catch {

                if ($n -eq 8) {

                    Write-Warning "Cleanup incomplete | $path | $($_.Exception.Message)"

                } else {

                    Start-Sleep -Milliseconds (300 * $n)
                }
            }
        }
    }

    # =====================================================
    # MAIN EXECUTION
    # =====================================================

    $mx = [Threading.Mutex]::new(
        $false,
        'Global\Datto-TeamViewer-Local-Upgrade'
    )

    $locked = $false
    $busy = $false
    $started = $false
    $work = $null

    $tls = [Net.ServicePointManager]::SecurityProtocol

    try {

        try {

            $locked = $mx.WaitOne(0)

        } catch [Threading.AbandonedMutexException] {

            $locked = $true
        }

        if (!$locked) {

            throw 'SKIPPED | Another maintenance run is active'
        }

        # -------------------------------------------------
        # CHECK BEFORE ANY DOWNLOAD OR TEMPORARY DIRECTORY
        # -------------------------------------------------

        Write-Host "[$pc] Checking Windows reboot status..."

        Assert-TVReady

        Write-Host "[$pc] Windows readiness check passed" -ForegroundColor Green

        if (
            $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or
            $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64'
        ) {

            throw 'SKIPPED | ARM64'
        }

        # -------------------------------------------------
        # DETECTION
        # -------------------------------------------------

        $apps = @(Get-TVApps)

        if ($apps.Count -ne 1) {

            throw "SKIPPED | Found $($apps.Count) supported clients"
        }

        $app = $apps[0]

        $bits = $app.Bits
        $edition = $app.Edition

        $old = [version](
            ([version]$app.Version).ToString(3)
        )

        Write-Host "Detected: $($app.Name)"
        Write-Host "Version: $old"
        Write-Host "Platform: $bits-bit"
        Write-Host "ProductCode: $($app.Id)"

        if ($old.Major -lt 14) {

            throw 'SKIPPED | Legacy MSI'
        }

        $info = Get-TVRegistration $app.Id

        if (
            $info.InstalledProductName -ne $app.Name -or
            ([version]$info.VersionString).ToString(3) -ne $old.ToString()
        ) {

            throw 'MSI identity mismatch'
        }

        $dir = if ($bits -eq 32) {

            "$pf32\TeamViewer"

        } else {

            "$pf\TeamViewer"
        }

        $other = if ($bits -eq 32) {

            "$pf\TeamViewer"

        } else {

            "$pf32\TeamViewer"
        }

        if (
            $app.Folder -and
            $app.Folder.TrimEnd('\') -ne $dir
        ) {

            throw 'SKIPPED | Custom installation path'
        }

        $client = "$dir\TeamViewer.exe"

        $serviceFile = "$dir\TeamViewer_Service.exe"

        Assert-TVLayout

        $requireService = $edition -eq 'Host' -or [bool](
            Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
        )

        if (
            ([IO.DriveInfo]::new(
                [IO.Path]::GetPathRoot($pf)
            )).AvailableFreeSpace -lt 1GB
        ) {

            throw 'SKIPPED | Low disk space'
        }

        # -------------------------------------------------
        # CREATE PRIVATE STAGING DIRECTORY
        # -------------------------------------------------

        $token = [guid]::NewGuid().ToString('N')

        $work = (
            New-Item -ItemType Directory -Path $pf -Name "TV6-$token"
        ).FullName

        [Net.ServicePointManager]::SecurityProtocol = $tls -bor [Net.SecurityProtocolType]::Tls12

        # -------------------------------------------------
        # VENDOR VERSION REFERENCE
        # EXE IS NEVER EXECUTED
        # -------------------------------------------------

        $part = if ($edition -eq 'Host') {
            '_Host'
        } else {
            ''
        }

        $suffix = if ($bits -eq 64) {
            '_x64'
        } else {
            ''
        }

        $setup = "$work\reference.exe"

        Write-Host "[$pc] Checking latest vendor release..."

        Get-TVDownload "TeamViewer${part}_Setup$suffix.exe" $setup

        if ((Get-TVMedia $setup VersionOnly) -ne 'Valid') {

            throw 'Invalid version reference'
        }

        Write-Host "[$pc] Vendor signature verified" -ForegroundColor Green

        $latest = Get-TVVersion $setup

        Write-Host "[$pc] Current vendor release: $latest"

        if (
            $latest -lt [version]'15.85.6' -or
            $old -gt $latest -or
            (Get-TVVersion $client) -gt $latest -or
            (Get-TVVersion $serviceFile) -gt $latest
        ) {

            throw 'SKIPPED | Downgrade blocked'
        }

        # -------------------------------------------------
        # DOWNLOAD AND EXTRACT MSI
        # -------------------------------------------------

        $zip = "$work\bundle.zip"

        Get-TVDownload "version_$($latest.Major)x/TeamViewer_MSI$bits.zip" $zip

        $leaf = "TeamViewer_$edition.msi"

        $media = "$work\$leaf"

        Add-Type -AssemblyName System.IO.Compression.FileSystem

        $archive = [IO.Compression.ZipFile]::OpenRead($zip)

        try {

            $entry = @(
                $archive.Entries | Where-Object {
                    $_.Name -eq $leaf
                }
            )

            if (
                $entry.Count -ne 1 -or
                $entry[0].Length -gt 512MB
            ) {

                throw 'Unexpected MSI ZIP contents'
            }

            [IO.Compression.ZipFileExtensions]::ExtractToFile(
                $entry[0],
                $media
            )

        } finally {

            $archive.Dispose()
        }

        # -------------------------------------------------
        # VERIFY MSI IDENTITY AND ARCHITECTURE
        # -------------------------------------------------

        $family = @{

            Host32 = '{150798A5-21DE-431E-BDC7-A822769BE9A2}'
            Host64 = '{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
            Full32 = '{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
            Full64 = '{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }

        $target = Get-TVMedia $media MSI

        if (
            !$target.Hash -or
            $target.Id -ne ([guid]$target.Id).ToString('B') -or
            $target.Family -ne $family["$edition$bits"] -or
            $target.Release -ne $latest.ToString()
        ) {

            throw 'Wrong package or version'
        }

        Write-Host "[$pc] MSI signature and identity verified" -ForegroundColor Green

        # -------------------------------------------------
        # ALREADY CURRENT AND HEALTHY
        # -------------------------------------------------

        if (Test-TVHealth) {

            Write-Host '========================================'

            Write-Host "Computer: $pc"
            Write-Host "Edition: $edition"
            Write-Host "Platform: $bits-bit"
            Write-Host "Version: $latest"

            Write-Host 'Status: CURRENT' -ForegroundColor Green
            Write-Host 'No installation required'
            Write-Host 'No reboot requested'

            Write-Host '========================================'

            return
        }

        # -------------------------------------------------
        # RESOLVE ORIGINAL MSI SOURCE FOR REPAIR
        # -------------------------------------------------

        $props = 'ALLUSERS=1'

        if ($target.Id -eq $app.Id) {

            $name = $info.PackageName

            if ($name -notmatch '^[a-z0-9_][a-z0-9 ._{}()-]{0,149}\.msi$') {

                throw 'Unsafe MSI package name'
            }

            $source = "$dir\Update\$name"

            $dest = "$work\$name"

            if (
                $old -eq $latest -and
                [IO.File]::Exists($source)
            ) {

                Write-Host "[$pc] Original MSI source detected: $source"

                if (
                    [IO.File]::GetAttributes($source) -band
                    [IO.FileAttributes]::ReparsePoint
                ) {

                    throw 'Redirected MSI source'
                }

                if ($dest -eq $media) {

                    [IO.File]::Move(
                        $media,
                        "$work\vendor.msi.bak"
                    )
                }

                [IO.File]::Copy($source,$dest)

                $local = Get-TVMedia $dest MSI

                if (
                    $local.Id -ne $app.Id -or
                    $local.Family -ne $target.Family -or
                    $local.Release -ne $target.Release -or
                    !$local.Code -or
                    $local.Code -ne $info.PackageCode
                ) {

                    throw 'Original MSI mismatch'
                }

                $target = $local

                Write-Host "[$pc] Original MSI verified" -ForegroundColor Green

            } else {

                if (
                    $old -eq $latest -and
                    (
                        !$target.Code -or
                        $target.Code -ne $info.PackageCode
                    )
                ) {

                    throw 'SKIPPED | Matching original MSI required'
                }

                if ($media -ne $dest) {

                    [IO.File]::Move($media,$dest)
                }
            }

            $media = $dest

            $props += ' REINSTALL=ALL REINSTALLMODE=vomus'

        } elseif ($old -eq $latest) {

            throw 'SKIPPED | Same version with a different product code'
        }

        # -------------------------------------------------
        # MSI INSTALLATION ONLY
        # NO EXE INSTALLATION
        # NO AUTOMATIC REBOOT
        # -------------------------------------------------

        $log = "$pf\TV6-$token.log"

        Write-Host "[$pc] MSI maintenance | $old -> $latest"
        Write-Host "[$pc] Automatic reboot disabled"
        Write-Host "[$pc] Log: $log"

        $line = '/i "{0}" /qn /norestart {1} /L*v "{2}"' -f $media,$props,$log

        $pi = [Diagnostics.ProcessStartInfo]::new(
            "$env:SystemRoot\System32\msiexec.exe",
            $line
        )

        $pi.UseShellExecute = $false
        $pi.WorkingDirectory = $work
        $pi.CreateNoWindow = $true

        for ($attempt=1; $attempt -le 2; $attempt++) {

            if (
                (Get-FileHash -LiteralPath $media -Algorithm SHA256).Hash -ne
                $target.Hash
            ) {

                throw 'MSI changed after verification'
            }

            Assert-TVLayout

            $now = @(Get-TVApps)

            if (
                $now.Count -ne 1 -or
                ($now[0] | ConvertTo-Json -Compress) -ne
                ($app | ConvertTo-Json -Compress) -or
                (Get-TVVersion $client) -gt $latest -or
                (Get-TVVersion $serviceFile) -gt $latest
            ) {

                throw 'Installation inventory changed'
            }

            # FINAL READINESS CHECK BEFORE INSTALLATION

            Assert-TVReady

            $p = [Diagnostics.Process]::Start($pi)

            $busy = $true
            $started = $true

            try {

                if (!$p.WaitForExit(900000)) {

                    throw "MSI still running | PID $($p.Id)"
                }

                $busy = $false

                $rc = $p.ExitCode

            } finally {

                $p.Dispose()
            }

            Write-Host "[$pc] MSI exit code: $rc"

            if ($rc -ne 1618 -or $attempt -eq 2) {

                break
            }

            Write-Warning 'Windows Installer busy. Waiting 20 seconds.'

            Start-Sleep -Seconds 20
        }

        # -------------------------------------------------
        # EXIT CODE HANDLING
        # NEVER INITIATE A REBOOT
        # -------------------------------------------------

        if ($rc -eq 3010) {

            Write-Warning "[$pc] REBOOT REQUIRED"
            Write-Warning 'No restart requested by this script.'

            return
        }

        if ($rc -eq 1641) {

            throw 'CRITICAL | Installer reported restart already initiated'
        }

        if ($rc -ne 0) {

            throw "MSI failed | Exit code $rc"
        }

        # -------------------------------------------------
        # POST-INSTALLATION VERIFICATION
        # -------------------------------------------------

        Write-Host "[$pc] Performing final verification..."

        for ($i=0; $i -lt 30; $i++) {

            Start-Sleep -Seconds 2

            if (Test-TVHealth) {

                break
            }
        }

        if ($i -eq 30) {

            throw 'TeamViewer verification failed'
        }

        Assert-TVLayout

        if ($target.Id -ne $app.Id) {

            Get-TVRegistration $app.Id -Absent
        }

        $post = Get-TVRegistration $target.Id

        if (
            ([version]$post.VersionString).ToString(3) -ne
            $latest.ToString()
        ) {

            throw 'Installed MSI version mismatch'
        }

        Write-Host '========================================'

**אפשר להיפטר מה־Wrapper. השאלה היא האם הוא עדיין מותקן בפועל או שנשארה רק רשומה ישנה ב־Registry.**

ב־`IL-AVIRAN1` ראינו שהסרת ה־Wrapper של גרסה 13 גרמה גם להיעלמות הקבצים והשירות של גרסה 15. נאלצנו לשחזר אותה באמצעות `update.msi`.

לכן שיניתי את V6 כך שיבדיל בין המצבים הבאים.

| מצב | פעולה |
|---|---|
| Wrapper יתום של גרסה 13 שזיהינו | אימות, גיבוי והסרת הרשומה |
| Wrapper שעדיין רשום ב־Windows Installer | עצירה ודיווח על מצב הרישום |
| MSI מיושן | שדרוג לגרסה העדכנית |
| MSI עדכני ופגום | ניסיון תיקון באמצעות חבילה מאומתת |
| התקנה עדכנית ותקינה | ללא שינוי |
| התקנת EXE | דילוג |
| מחשב שממתין לאתחול | דילוג לפני הורדת המתקינים |
| קובץ זמני נעול | שחרור אובייקטים ועד שמונה ניסיונות ניקוי |

**בנוגע לאתחולים:** הסקריפט אינו מכיל פקודת אתחול, וכל התקנת MSI מתבצעת עם `/norestart`, המקביל ל־`REBOOT=ReallySuppress`. :chatgpt-content-reference{index="1"}

לא מצאתי דרך מתועדת להבטיח מניעת אתחול באמצעות מתקין ה־EXE או פעולת ההסרה הפנימית של ה־Wrapper הישן. לכן חסמתי את הפעלתם. הסקריפט גם אינו יכול למנוע אתחול ש־Windows או מערכת ניהול אחרת יוזמים באופן עצמאי.

## Update-DattoTeamViewer.ps1 — V6

להעתקה מלאה. אין צורך להזין שם מחשב.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $pc = $env:COMPUTERNAME

    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = [Security.Principal.WindowsPrincipal]::new($who)

    Write-Host '========================================'
    Write-Host ' TeamViewer Maintenance V6'
    Write-Host " Computer: $pc"
    Write-Host " Account: $($who.Name)"
    Write-Host ' Automatic reboot: DISABLED'
    Write-Host ' EXE installation: BLOCKED'
    Write-Host '========================================'

    if (!$admin.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )) {
        throw 'Administrator or SYSTEM required'
    }

    $os64 = [Environment]::Is64BitOperatingSystem

    $native = if ($os64) {
        'Registry64'
    } else {
        'Registry32'
    }

    $pf = if ($env:ProgramW6432) {
        $env:ProgramW6432
    } else {
        $env:ProgramFiles
    }

    $pf32 = if ($os64) {
        ${env:ProgramFiles(x86)}
    } else {
        $pf
    }

    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'

    # ========================================
    # REBOOT AND INSTALLER PREFLIGHT
    # ========================================

    function Assert-TVReady {

        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            'LocalMachine',
            $native
        )

        $sm = $null

        try {

            foreach ($path in @(
                "$cv\Component Based Servicing\RebootPending"
                "$cv\Component Based Servicing\RebootInProgress"
                "$cv\WindowsUpdate\Auto Update\RebootRequired"
                "$cv\Installer\InProgress"
            )) {

                $key = $base.OpenSubKey($path)

                if ($key) {

                    $key.Dispose()

                    throw "SKIPPED | $path"
                }
            }

            $sm = $base.OpenSubKey(
                'SYSTEM\CurrentControlSet\Control\Session Manager'
            )

            if (!$sm) {
                throw 'Cannot verify Session Manager'
            }

            foreach ($name in @(
                'PendingFileRenameOperations'
                'PendingFileRenameOperations2'
            )) {

                $pending = $sm.GetValue($name)

                if (($pending -join '').Trim()) {
                    throw "SKIPPED | $name"
                }
            }

        } finally {

            if ($sm) {
                $sm.Dispose()
            }

            $base.Dispose()
        }
    }

    # ========================================
    # TEAMVIEWER INVENTORY
    # ========================================

    function Get-TVApps([switch]$Inventory) {

        $views = @('Registry32')

        if ($os64) {
            $views += 'Registry64'
        }

        foreach ($view in $views) {

            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                'LocalMachine',
                $view
            )

            $root = $null

            try {

                $root = $base.OpenSubKey("$cv\Uninstall")

                if (!$root) {
                    throw "Cannot inspect $view"
                }

                foreach ($key in $root.GetSubKeyNames()) {

                    $r = $root.OpenSubKey($key)

                    if (!$r) {
                        continue
                    }

                    try {

                        $name = (
                            [string]$r.GetValue('DisplayName')
                        ).Trim()

                        if ($name -notmatch '^TeamViewer\b') {
                            continue
                        }

                        $wrap = $name -match 'Wrapper'

                        if ($wrap -and !$Inventory) {
                            throw "SKIPPED | Legacy wrapper | $name"
                        }

                        if (
                            !$wrap -and
                            $name -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \d+)?( \((32-bit|64-bit|x86|x64)\))?$'
                        ) {
                            throw "SKIPPED | Other TeamViewer component | $name"
                        }

                        if ($r.GetValue('WindowsInstaller') -ne 1) {
                            throw "SKIPPED | EXE or unknown installation | $name"
                        }

                        if ($key -ne ([guid]$key).ToString('B')) {
                            throw 'Invalid MSI product code'
                        }

                        [pscustomobject]@{

                            Wrap = $wrap

                            Name = $name

                            Id = $key

                            Bits = if ($view -eq 'Registry32') {
                                32
                            } else {
                                64
                            }

                            Edition = if ($name -match '\bHost\b') {
                                'Host'
                            } else {
                                'Full'
                            }

                            Version = [string]$r.GetValue(
                                'DisplayVersion'
                            )

                            Folder = [string]$r.GetValue(
                                'InstallLocation'
                            )
                        }

                    } finally {

                        $r.Dispose()
                    }
                }

            } finally {

                if ($root) {
                    $root.Dispose()
                }

                $base.Dispose()
            }
        }
    }

    # ========================================
    # LEGACY WRAPPER VERIFICATION
    # ========================================

    function Assert-TVOrphan($w) {

        if (
            $w.Id -ne '{16F2E3D9-B5E0-4462-9928-15852CD8D923}' -or
            $w.Bits -ne 32 -or
            $w.Name -ne 'TeamViewer 13 Host (MSI Wrapper)' -or
            $w.Version -notin '13.0.6447','13.0.6447.0'
        ) {
            throw "SKIPPED | Unknown wrapper | $($w.Name)"
        }

        $wi = New-Object -ComObject WindowsInstaller.Installer

        try {

            $t = $wi.GetType()

            $state = $t.InvokeMember(
                'ProductState',
                'GetProperty',
                $null,
                $wi,
                @($w.Id)
            )

            Write-Host "Wrapper product state: $state"

            if ($state -ne -1) {

                throw "SKIPPED | Wrapper MSI state $state | $($w.Id) | Client protected"
            }

            foreach ($scope in 4,3) {

                $sid = if ($scope -eq 4) {
                    ''
                } else {
                    'S-1-1-0'
                }

                $list = $t.InvokeMember(
                    'ProductsEx',
                    'GetProperty',
                    $null,
                    $wi,
                    @($w.Id,$sid,$scope)
                )

                if ($null -eq $list) {
                    throw 'Cannot confirm wrapper state'
                }

                try {

                    $count = $list.GetType().InvokeMember(
                        'Count',
                        'GetProperty',
                        $null,
                        $list,
                        $null
                    )

                    if ($null -eq $count -or $count -ne 0) {
                        throw 'SKIPPED | Wrapper registration exists'
                    }

                } finally {

                    $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject(
                        $list
                    )
                }
            }

        } finally {

            $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject(
                $wi
            )
        }

        $packed = '9D3E2F610E5B264499825158C28D9D32'

        foreach ($view in @('Registry32',$native)) {

            $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                'LocalMachine',
                $view
            )

            try {

                foreach ($p in @(
                    "SOFTWARE\Classes\Installer\Products\$packed"
                    "$cv\Installer\UserData\S-1-5-18\Products\$packed"
                )) {

                    $k = $b.OpenSubKey($p)

                    if ($k) {

                        $k.Dispose()

                        throw 'SKIPPED | MSI records still present'
                    }
                }

            } finally {

                $b.Dispose()
            }
        }
    }

    # ========================================
    # VERIFIED ORPHAN CLEANUP
    # ========================================

    function Remove-TVOrphan($w) {

        Assert-TVOrphan $w

        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
            'LocalMachine',
            'Registry32'
        )

        $root = $null
        $r = $null

        try {

            $root = $b.OpenSubKey("$cv\Uninstall",$true)

            $r = $root.OpenSubKey($w.Id)

            if (!$r) {
                throw 'Wrapper entry disappeared'
            }

            $cmd = [string]$r.GetValue('UninstallString')

            if (
                $r.SubKeyCount -ne 0 -or
                $r.GetValue('DisplayName') -ne $w.Name -or
                $r.GetValue('DisplayVersion') -ne $w.Version -or
                $r.GetValue('WindowsInstaller') -ne 1 -or
                $r.GetValue('Publisher') -notmatch '^TeamViewer\b' -or
                $cmd -notmatch (
                    '^msiexec(\.exe)?\s+/[IX]\s*' +
                    [regex]::Escape($w.Id) +
                    '\s*$'
                )
            ) {
                throw 'SKIPPED | Unverified orphan identity'
            }

            $key = "$cv\Uninstall\$($w.Id)"

            $sys = 'System32'

            if ($os64) {

                $key = $key.Replace(
                    'SOFTWARE\',
                    'SOFTWARE\WOW6432Node\'
                )

                if (![Environment]::Is64BitProcess) {
                    $sys = 'Sysnative'
                }
            }

            $bak = "$pf\TV6-Wrapper-$([guid]::NewGuid().ToString('N')).reg"

            $null = & "$env:SystemRoot\$sys\reg.exe" export "HKLM\$key" $bak

            if ($LASTEXITCODE -ne 0) {
                throw 'Wrapper backup failed'
            }

            $data = [IO.File]::ReadAllText($bak)

            if (
                $data.IndexOf(
                    "[HKEY_LOCAL_MACHINE\$key]",
                    [StringComparison]::OrdinalIgnoreCase
                ) -lt 0 -or
                !$data.Contains($w.Name)
            ) {
                throw 'Invalid registry backup'
            }

            Assert-TVReady

            Assert-TVOrphan $w

            if (
                $r.GetValue('DisplayName') -ne $w.Name -or
                $r.GetValue('UninstallString') -ne $cmd
            ) {
                throw 'Wrapper changed during verification'
            }

            $r.Dispose()
            $r = $null

            $root.DeleteSubKey($w.Id,$true)

            Write-Host "[$pc] ORPHAN ENTRY REMOVED" -ForegroundColor Green
            Write-Host "Backup: $bak"

        } finally {

            if ($r) {
                $r.Dispose()
            }

            if ($root) {
                $root.Dispose()
            }

            $b.Dispose()
        }
    }

    # ========================================
    # FILE VERSION
    # ========================================

    function Get-TVVersion($path) {

        if (![IO.File]::Exists($path)) {
            return [version]'0.0.0'
        }

        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)

        [version]::new(
            $v.FileMajorPart,
            $v.FileMinorPart,
            $v.FileBuildPart
        )
    }

    # ========================================
    # INSTALLATION LAYOUT
    # ========================================

    function Assert-TVLayout {

        foreach ($path in @(
            $dir
            "$dir\Update"
            $client
            $serviceFile
        )) {

            if (
                (Test-Path -LiteralPath $path) -and
                (
                    (Get-Item -LiteralPath $path -Force).Attributes -band
                    [IO.FileAttributes]::ReparsePoint
                )
            ) {
                throw "Redirected path | $path"
            }
        }

        if (
            (Test-Path "$dir\uninstall.exe") -or
            (Test-Path "$dir\tvca.dll")
        ) {
            throw 'SKIPPED | EXE or legacy files present'
        }

        if (
            $other -ne $dir -and
            (Test-Path "$other\TeamViewer.exe")
        ) {
            throw 'SKIPPED | Two installations'
        }

        foreach ($path in $client,$serviceFile) {

            if (![IO.File]::Exists($path)) {
                continue
            }

            $br = [IO.BinaryReader]::new(
                [IO.File]::OpenRead($path)
            )

            try {

                $br.BaseStream.Position = 60

                $br.BaseStream.Position = $br.ReadUInt32()

                $machine = if ($app.Bits -eq 32) {
                    332
                } else {
                    34404
                }

                if (
                    $br.ReadUInt32() -ne 17744 -or
                    $br.ReadUInt16() -ne $machine
                ) {
                    throw "Architecture mismatch | $path"
                }

            } finally {

                $br.Dispose()
            }
        }

        $s = Get-CimInstance Win32_Service -Filter "Name='TeamViewer'"

        if (
            $s -and (
                $s.StartMode -eq 'Disabled' -or
                $s.PathName -notmatch (
                    '^"?' +
                    [regex]::Escape($serviceFile) +
                    '"?(\s|$)'
                )
            )
        ) {
            throw 'SKIPPED | Nonstandard or disabled service'
        }
    }

    # ========================================
    # HEALTH VERIFICATION
    # ========================================

    function Test-TVHealth {

        $list = @(Get-TVApps)

        if (
            $list.Count -ne 1 -or
            $list[0].Id -ne $target.Id -or
            $list[0].Edition -ne $app.Edition -or
            $list[0].Bits -ne $app.Bits -or
            $list[0].Version -notin "$latest","$latest.0" -or
            (Get-TVVersion $client) -ne $latest
        ) {
            return $false
        }

        $svc = Get-CimInstance Win32_Service -Filter "Name='TeamViewer'"

        if (!$svc) {
            return (!$requireService)
        }

        if (
            $svc.State -ne 'Running' -or
            (Get-TVVersion $serviceFile) -ne $latest
        ) {
            return $false
        }

        $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)"

        return ($proc.ExecutablePath -eq $serviceFile)
    }

    # ========================================
    # SIGNATURE AND MSI INSPECTION
    # ISOLATED PROCESS TO RELEASE FILE LOCKS
    # ========================================

    function Get-TVMedia($path,$mode) {

        $job = Start-Job -ArgumentList $path,$mode -ScriptBlock {

            param($file,$kind)

            $ErrorActionPreference = 'Stop'

            function Release-TVObject($o) {

                if ($null -ne $o) {

                    $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject(
                        $o
                    )
                }
            }

            $sig = Get-AuthenticodeSignature -LiteralPath $file

            if (
                $sig.Status -ne 'Valid' -or
                $sig.SignerCertificate.GetNameInfo(
                    'SimpleName',
                    $false
                ) -notin 'TeamViewer Germany GmbH','TeamViewer GmbH'
            ) {
                throw "Signature rejected | $file"
            }

            if ($kind -eq 'VersionOnly') {
                return 'Valid'
            }

            $hash = (
                Get-FileHash -LiteralPath $file -Algorithm SHA256
            ).Hash

            $wi = $null
            $db = $null
            $summary = $null

            try {

                $wi = New-Object -ComObject WindowsInstaller.Installer

                $db = $wi.OpenDatabase($file,0)

                $values = @{}

                foreach ($prop in @(
                    'ProductCode'
                    'UpgradeCode'
                    'ProductVersion'
                )) {

                    $q = $null
                    $row = $null

                    try {

                        $sql = 'SELECT `Value` FROM `Property` WHERE `Property` = ''{0}''' -f $prop

                        $q = $db.OpenView($sql)

                        $null = $q.Execute()

                        $row = $q.Fetch()

                        if (!$row) {
                            throw "Missing MSI property $prop"
                        }

                        $values[$prop] = $row.GetType().InvokeMember(
                            'StringData',
                            'GetProperty',
                            $null,
                            $row,
                            @(1)
                        )

                    } finally {

                        Release-TVObject $row

                        if ($q) {

                            try {

                                $null = $q.Close()

                            } finally {

                                Release-TVObject $q
                            }
                        }
                    }
                }

                $summary = $wi.GetType().InvokeMember(
                    'SummaryInformation',
                    'GetProperty',
                    $null,
                    $wi,
                    @($file,0)
                )

                [pscustomobject]@{

                    Id = $values.ProductCode

                    Family = $values.UpgradeCode

                    Release = (
                        [version]$values.ProductVersion
                    ).ToString(3)

                    Code = $summary.GetType().InvokeMember(
                        'Property',
                        'GetProperty',
                        $null,
                        $summary,
                        @(9)
                    )

                    Hash = $hash
                }

            } finally {

                Release-TVObject $summary
                Release-TVObject $db
                Release-TVObject $wi
            }
        }

        try {

            if (!(Wait-Job -Job $job -Timeout 120)) {
                throw 'MSI inspection timed out'
            }

            $result = Receive-Job -Job $job -ErrorAction Stop

            if ($job.State -ne 'Completed' -or !$result) {
                throw 'Media inspection failed'
            }

            return $result

        } finally {

            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
        }
    }

    # ========================================
    # WINDOWS INSTALLER REGISTRATION
    # ========================================

    function Get-TVRegistration($id,[switch]$Absent) {

        $wi = New-Object -ComObject WindowsInstaller.Installer

        try {

            $type = $wi.GetType()

            $state = $type.InvokeMember(
                'ProductState',
                'GetProperty',
                $null,
                $wi,
                @($id)
            )

            if ($Absent) {

                if ($state -ne -1) {
                    throw 'Previous product is still registered'
                }

                return
            }

            if ($state -ne 5) {
                throw 'MSI is not fully registered'
            }

            $info = @{}

            foreach ($prop in @(
                'AssignmentType'
                'InstalledProductName'
                'VersionString'
                'PackageName'
                'PackageCode'
            )) {

                $info[$prop] = $type.InvokeMember(
                    'ProductInfo',
                    'GetProperty',
                    $null,
                    $wi,
                    @($id,$prop)
                )
            }

            if ($info.AssignmentType -ne '1') {
                throw 'Not a machine MSI'
            }

            return $info

        } finally {

            $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject(
                $wi
            )
        }
    }

    # ========================================
    # DOWNLOAD
    # ========================================

    function Get-TVDownload($relative,$outFile) {

        Assert-TVReady

        Write-Host "[$pc] Downloading $relative"

        $url = "https://download.teamviewer.com/download/$relative"

        Invoke-WebRequest `
            -UseBasicParsing `
            -Uri $url `
            -OutFile $outFile `
            -MaximumRedirection 6 `
            -TimeoutSec 240
    }

    # ========================================
    # TEMPORARY FILE CLEANUP
    # ========================================

    function Remove-TVStage($path) {

        if (
            !$path -or
            [IO.Path]::GetDirectoryName($path) -ne $pf -or
            [IO.Path]::GetFileName($path) -notmatch '^TV6-[a-f0-9]{32}$'
        ) {
            return
        }

        for ($n = 1; $n -le 8; $n++) {

            try {

                if (![IO.Directory]::Exists($path)) {
                    return
                }

                if (
                    [IO.File]::GetAttributes($path) -band
                    [IO.FileAttributes]::ReparsePoint
                ) {
                    Write-Warning "Cleanup blocked | $path"
                    return
                }

                foreach ($file in [IO.Directory]::GetFiles($path)) {

                    [IO.File]::Delete($file)
                }

                [IO.Directory]::Delete($path,$false)

                Write-Host 'Temporary files removed.'

                return

            } catch {

                if ($n -eq 8) {

                    Write-Warning "Cleanup incomplete | $path | $($_.Exception.Message)"

                } else {

                    Start-Sleep -Milliseconds (300 * $n)
                }
            }
        }
    }

    # ========================================
    # MAIN
    # ========================================

    $mx = [Threading.Mutex]::new(
        $false,
        'Global\Datto-TeamViewer-Local-Upgrade'
    )

    $locked = $false
    $busy = $false
    $started = $false
    $work = $null

    $tls = [Net.ServicePointManager]::SecurityProtocol

    try {

        try {

            $locked = $mx.WaitOne(0)

        } catch [Threading.AbandonedMutexException] {

            $locked = $true
        }

        if (!$locked) {
            throw 'SKIPPED | Another maintenance run is active'
        }

        Write-Host 'Checking pending reboot status...'

        Assert-TVReady

        Write-Host 'Reboot check passed.' -ForegroundColor Green

        if (
            $env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or
            $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64'
        ) {
            throw 'SKIPPED | ARM64'
        }

        $items = @(Get-TVApps -Inventory)

        foreach ($item in $items) {

            Write-Host "Detected: $($item.Name) | $($item.Version) | $($item.Id)"
        }

        $wrappers = @(
            $items | Where-Object { $_.Wrap }
        )

        $apps = @(
            $items | Where-Object { !$_.Wrap }
        )

        if ($wrappers.Count -gt 1) {
            throw 'SKIPPED | Multiple wrappers'
        }

        if ($wrappers.Count) {

            Write-Host 'Checking legacy wrapper registration...'

            Assert-TVOrphan $wrappers[0]
        }

        if ($apps.Count -ne 1) {
            throw "SKIPPED | Found $($apps.Count) supported clients"
        }

        $app = $apps[0]

        $bits = $app.Bits
        $edition = $app.Edition

        $old = [version](
            ([version]$app.Version).ToString(3)
        )

        Write-Host "[$pc] $edition $bits-bit | $old"

        if ($old.Major -lt 14) {
            throw 'SKIPPED | Legacy MSI'
        }

        $info = Get-TVRegistration $app.Id

        if (
            $info.InstalledProductName -ne $app.Name -or
            ([version]$info.VersionString).ToString(3) -ne $old.ToString()
        ) {
            throw 'MSI identity mismatch'
        }

        $dir = if ($bits -eq 32) {
            "$pf32\TeamViewer"
        } else {
            "$pf\TeamViewer"
        }

        $other = if ($bits -eq 32) {
            "$pf\TeamViewer"
        } else {
            "$pf32\TeamViewer"
        }

        if (
            $app.Folder -and
            $app.Folder.TrimEnd('\') -ne $dir
        ) {
            throw 'SKIPPED | Custom path'
        }

        $client = "$dir\TeamViewer.exe"

        $serviceFile = "$dir\TeamViewer_Service.exe"

        Assert-TVLayout

        $requireService = (
            $edition -eq 'Host' -or
            [bool](Get-Service -Name TeamViewer -ErrorAction SilentlyContinue)
        )

        $drive = [IO.DriveInfo]::new(
            [IO.Path]::GetPathRoot($pf)
        )

        if ($drive.AvailableFreeSpace -lt 1GB) {
            throw 'SKIPPED | Low disk space'
        }

        # Remove only a verified orphan entry.

        if ($wrappers.Count) {

            if (
                $edition -ne 'Host' -or
                $app.Id -eq $wrappers[0].Id -or
                (Get-TVVersion $client) -ne $old -or
                (Get-TVVersion $serviceFile) -ne $old
            ) {
                throw 'SKIPPED | Inconsistent Host installation'
            }

            Remove-TVOrphan $wrappers[0]

            $verified = @(Get-TVApps)

            if (
                $verified.Count -ne 1 -or
                $verified[0].Id -ne $app.Id
            ) {
                throw 'Wrapper cleanup verification failed'
            }
        }

        # Create a unique staging folder.

        $token = [guid]::NewGuid().ToString('N')

        $work = (
            New-Item -ItemType Directory -Path $pf -Name "TV6-$token"
        ).FullName

        [Net.ServicePointManager]::SecurityProtocol = (
            $tls -bor [Net.SecurityProtocolType]::Tls12
        )

        $part = if ($edition -eq 'Host') {
            '_Host'
        } else {
            ''
        }

        $suffix = if ($bits -eq 64) {
            '_x64'
        } else {
            ''
        }

        # Download the signed EXE for version inspection only.
        # The EXE is never executed.

        $setup = "$work\reference.exe"

        Get-TVDownload "TeamViewer${part}_Setup$suffix.exe" $setup

        if ((Get-TVMedia $setup VersionOnly) -ne 'Valid') {
            throw 'Invalid version reference'
        }

        $latest = Get-TVVersion $setup

        Write-Host "[$pc] Vendor release: $latest"

        if (
            $latest -lt [version]'15.85.6' -or
            $old -gt $latest -or
            (Get-TVVersion $client) -gt $latest -or
            (Get-TVVersion $serviceFile) -gt $latest
        ) {
            throw 'SKIPPED | Downgrade blocked'
        }

        # Download the matching MSI bundle.

        $zip = "$work\bundle.zip"

        Get-TVDownload "version_$($latest.Major)x/TeamViewer_MSI$bits.zip" $zip

        $leaf = "TeamViewer_$edition.msi"

        $media = "$work\$leaf"

        Add-Type -AssemblyName System.IO.Compression.FileSystem

        $archive = [IO.Compression.ZipFile]::OpenRead($zip)

        try {

            $entry = @(
                $archive.Entries | Where-Object {
                    $_.Name -eq $leaf
                }
            )

            if (
                $entry.Count -ne 1 -or
                $entry[0].Length -gt 512MB
            ) {
                throw 'Unexpected ZIP contents'
            }

            [IO.Compression.ZipFileExtensions]::ExtractToFile(
                $entry[0],
                $media
            )

        } finally {

            $archive.Dispose()
        }

        # Verify TeamViewer MSI edition and architecture.

        $family = @{

            Host32 = '{150798A5-21DE-431E-BDC7-A822769BE9A2}'

            Host64 = '{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'

            Full32 = '{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'

            Full64 = '{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }

        $target = Get-TVMedia $media MSI

        if (
            !$target.Hash -or
            $target.Id -ne ([guid]$target.Id).ToString('B') -or
            $target.Family -ne $family["$edition$bits"] -or
            $target.Release -ne $latest.ToString()
        ) {
            throw 'Wrong package or version'
        }

        Write-Host 'MSI signature and identity verified.' -ForegroundColor Green

        if (Test-TVHealth) {

            Write-Host "[$pc] CURRENT | $latest" -ForegroundColor Green

            return
        }

        # Prefer an in-place MSI upgrade.
        # Do not uninstall a working client first.

        $props = 'ALLUSERS=1'

        if ($target.Id -eq $app.Id) {

            $name = $info.PackageName

            if (
                $name -notmatch '^[a-z0-9_][a-z0-9 ._{}()-]{0,149}\.msi$'
            ) {
                throw 'Unsafe package name'
            }

            $source = "$dir\Update\$name"

            $dest = "$work\$name"

            if (
                $old -eq $latest -and
                [IO.File]::Exists($source)
            ) {

                Write-Host "Checking original MSI: $source"

                if (
                    [IO.File]::GetAttributes($source) -band
                    [IO.FileAttributes]::ReparsePoint
                ) {
                    throw 'Redirected source'
                }

                if ($dest -eq $media) {

                    [IO.File]::Move(
                        $media,
                        "$work\vendor.msi.bak"
                    )
                }

                [IO.File]::Copy($source,$dest)

                $local = Get-TVMedia $dest MSI

                if (
                    $local.Id -ne $app.Id -or
                    $local.Family -ne $target.Family -or
                    $local.Release -ne $target.Release -or
                    !$local.Code -or
                    $local.Code -ne $info.PackageCode
                ) {
                    throw 'Original MSI mismatch'
                }

                $target = $local

                Write-Host 'Original MSI verified.' -ForegroundColor Green

            } else {

                if (
                    $old -eq $latest -and (
                        !$target.Code -or
                        $target.Code -ne $info.PackageCode
                    )
                ) {
                    throw 'SKIPPED | Matching original MSI required'
                }

                if ($media -ne $dest) {

                    [IO.File]::Move($media,$dest)
                }
            }

            $media = $dest

            $props += ' REINSTALL=ALL REINSTALLMODE=vomus'

        } elseif ($old -eq $latest) {

            throw 'SKIPPED | Same version with a different product code'
        }

        # ========================================
        # MSI INSTALLATION
        # AUTOMATIC RESTART SUPPRESSED
        # ========================================

        $log = "$pf\TV6-$token.log"

        Write-Host "[$pc] MSI maintenance | $old -> $latest"

        $line = '/i "{0}" /qn /norestart {1} /L*v "{2}"' -f $media,$props,$log

        $pi = [Diagnostics.ProcessStartInfo]::new(
            "$env:SystemRoot\System32\msiexec.exe",
            $line
        )

        $pi.UseShellExecute = $false

        $pi.WorkingDirectory = $work

        for ($attempt = 1; $attempt -le 2; $attempt++) {

            $actualHash = (
                Get-FileHash -LiteralPath $media -Algorithm SHA256
            ).Hash

            if ($actualHash -ne $target.Hash) {
                throw 'Media changed'
            }

            Assert-TVLayout

            $now = @(Get-TVApps)

            if (
                $now.Count -ne 1 -or
                ($now[0] | ConvertTo-Json -Compress) -ne
                ($app | ConvertTo-Json -Compress) -or
                (Get-TVVersion $client) -gt $latest -or
                (Get-TVVersion $serviceFile) -gt $latest
            ) {
                throw 'Inventory changed'
            }

            # Final check immediately before execution.

            Assert-TVReady

            $p = [Diagnostics.Process]::Start($pi)

            $busy = $true
            $started = $true

            try {

                if (!$p.WaitForExit(900000)) {
                    throw "MSI still running | PID $($p.Id)"
                }

                $busy = $false

                $rc = $p.ExitCode

            } finally {

                $p.Dispose()
            }

            Write-Host "[$pc] MSI exit $rc"

            if ($rc -ne 1618 -or $attempt -eq 2) {
                break
            }

            Write-Warning 'Windows Installer busy. Retrying in 20 seconds.'

            Start-Sleep -Seconds 20
        }

        if ($rc -eq 3010) {

            Write-Warning "[$pc] REBOOT REQUIRED | No restart requested by script"

            return
        }

        if ($rc -eq 1641) {

            throw 'CRITICAL | Installer reported restart already initiated'
        }

        if ($rc -ne 0) {

            throw "MSI failed | $rc"
        }

        # ========================================
        # FINAL VERIFICATION
        # ========================================

        Write-Host 'Verifying installation...'

        for ($i = 0; $i -lt 30; $i++) {

            Start-Sleep -Seconds 2

            if (Test-TVHealth) {
                break
            }
        }

        if ($i -eq 30) {
            throw 'Verification failed'
        }

        Assert-TVLayout

        if ($target.Id -ne $app.Id) {

            Get-TVRegistration $app.Id -Absent
        }

        $post = Get-TVRegistration $target.Id

        if (
            ([version]$post.VersionString).ToString(3) -ne
            $latest.ToString()
        ) {
            throw 'Installed MSI version mismatch'
        }

        Write-Host '========================================'
        Write-Host " Computer   : $pc"
        Write-Host " Edition    : $edition"
        Write-Host " Platform   : $bits-bit"
        Write-Host " Version    : $latest"
        Write-Host ' Wrapper    : Absent'
        Write-Host ' Assignment : Not verified'
        Write-Host ' Status     : SUCCESS' -ForegroundColor Green
        Write-Host '========================================'

    } catch {

        $msg = $_.Exception.Message

        if (!$started -and $msg -like 'SKIPPED |*') {

            Write-Host "[$pc] $msg" -ForegroundColor Yellow

            return
        }

        Write-Host "[$pc] FAILED | $msg" -ForegroundColor Red

        throw

    } finally {

        [Net.ServicePointManager]::SecurityProtocol = $tls

        if ($started) {

            Write-Host "[$pc] MSI log | $log"
        }

        if ($busy) {

            Write-Warning "MSI may still be using $work"

        } elseif ($work) {

            Remove-TVStage $work
        }

        if ($locked) {

            $mx.ReleaseMutex()
        }

        $mx.Dispose()
    }
}
