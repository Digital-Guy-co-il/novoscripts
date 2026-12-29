& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $pc = $env:COMPUTERNAME
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $x64 = [Environment]::Is64BitOperatingSystem
    $views = @('Registry32')
    if ($x64) { $views = @('Registry64','Registry32') }
    $root = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    $local = !([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) -and [Environment]::UserInteractive -and ((Get-Process -Id $PID).SessionId -gt 0)
    $admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated' }

    function Get-TVList {
        foreach ($v in $views) {
            $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$v)
            $u = $b.OpenSubKey($root)
            try {
                foreach ($id in $u.GetSubKeyNames()) {
                    $k = $u.OpenSubKey($id)
                    if (!$k) { continue }
                    try {
                        $n = [string]$k.GetValue('DisplayName')
                        if ($n -match '^1E\s*Client\b') { throw '1E Client detected. No automatic removal.' }
                        if ($n -notmatch '^TeamViewer\b') { continue }
                        if ($n -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \((MSI Wrapper|32-bit|64-bit|x86|x64)\))?$') {
                            throw "Other TeamViewer component | $n"
                        }
                        [pscustomobject]@{
                            Name=$n; ID=$id; Version=[string]$k.GetValue('DisplayVersion')
                            Bits=if ($v -eq 'Registry32') {32} else {64}
                            HostEdition=($n -match '\bHost\b')
                            Wrapper=($n -match 'MSI Wrapper')
                            MSI=($k.GetValue('WindowsInstaller') -eq 1 -and $id -match '^\{[0-9a-f-]{36}\}$')
                        }
                    } finally { $k.Dispose() }
                }
            } finally { if ($u) { $u.Dispose() }; $b.Dispose() }
        }
    }
    function Get-TVVersion($p) {
        if (![IO.File]::Exists($p)) { return [version]'0.0.0' }
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($p)
        [version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart)
    }
    function Assert-TVSignature($p) {
        $s = Get-AuthenticodeSignature -LiteralPath $p
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -notin 'TeamViewer Germany GmbH','TeamViewer GmbH') {
            throw "Signature rejected | $p"
        }
    }
    function Get-TVPackage($p) {
        Assert-TVSignature $p
        $db = $wi.OpenDatabase($p,0)
        $values = @{}
        try {
            $q = $db.OpenView('SELECT `Property`,`Value` FROM `Property`')
            try {
                $null = $q.Execute()
                while ($r = $q.Fetch()) {
                    try {
                        $k = $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@(1))
                        if ($k -in 'ProductCode','UpgradeCode','ProductVersion','REBOOT') {
                            $values[$k] = $r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@(2))
                        }
                    } finally { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($r) }
                }
            } finally { $null=$q.Close(); $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($q) }
            $q = $db.OpenView('SELECT `Type`,`Source`,`Target` FROM `CustomAction`')
            try {
                $null = $q.Execute()
                while ($r = $q.Fetch()) {
                    try {
                        $t,$src,$val = foreach ($i in 1..3) { [string]$r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@($i)) }
                        if (([int]$t -band 63) -eq 51 -and $src -eq 'REBOOT' -and $val -cne 'ReallySuppress') { throw 'MSI reboot override' }
                    } finally { $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($r) }
                }
            } finally { $null=$q.Close(); $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($q) }
        } finally { $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($db) }
        if ($values.REBOOT -and $values.REBOOT -ne 'ReallySuppress') { throw 'Unexpected REBOOT property' }
        return $values
    }
    function Invoke-TVInstaller($cmd,$tag) {
        $line = "$cmd /qn /norestart REBOOT=ReallySuppress /L*v `"$work\$tag.log`""
        $p = Start-Process -FilePath "$env:windir\System32\msiexec.exe" -ArgumentList $line -WorkingDirectory $work -Wait -PassThru
        $rc = $p.ExitCode
        Write-Host "[$pc] $tag | $rc"
        if ($rc -eq 3010) { throw 'Restart required. Stopped without requesting a restart.' }
        if ($rc -eq 1641) { throw 'CRITICAL: installer reports restart already initiated' }
        if ($rc -ne 0) { throw "$tag failed | $rc" }
    }

    $sys = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$views[0])
    try {
        $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
        foreach ($key in "$cv\Installer\InProgress","$cv\Component Based Servicing\RebootInProgress","$cv\Component Based Servicing\RebootPending","$cv\WindowsUpdate\Auto Update\RebootRequired") {
            $k = $sys.OpenSubKey($key)
            if ($k) {
                $k.Dispose()
                if ($key -like '*InProgress') { throw 'Windows maintenance in progress' }
                Write-Warning 'Pending restart. Continuing without reboot.'
            }
        }
        $k = $sys.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
        if ($k) {
            try { if ($k.GetValue('PendingFileRenameOperations')) { Write-Warning 'Pending file changes. Continuing.' } }
            finally { $k.Dispose() }
        }
    } finally { $sys.Dispose() }
    $list = @(Get-TVList | Sort-Object ID)
    if (!$list.Count) { Write-Host "[$pc] No machine installation"; return }
    $apps = @($list | Where-Object { !$_.Wrapper })
    if ($apps.Count -ne 1) { throw 'Cannot identify a single TeamViewer client' }
    $app = $apps[0]
    $role = if ($app.HostEdition) { 'Host' } else { 'Full' }
    $bits = $app.Bits
    $base = if ($bits -eq 32 -and $x64) { ${env:ProgramFiles(x86)} } else { $pf }
    $dir = "$base\TeamViewer"
    $exe = "$dir\TeamViewer.exe"
    $svc = "$dir\TeamViewer_Service.exe"
    $old = Get-TVVersion $exe
    $needSvc = $app.HostEdition -or [bool](Get-Service TeamViewer -ErrorAction SilentlyContinue)
    $manual = !$app.MSI -or $list.Count -gt 1 -or (Test-Path "$dir\uninstall.exe") -or (Test-Path "$dir\tvca.dll")
    Write-Host "[$pc] $role $bits-bit | $old | MSI=$($app.MSI) | Wrapper=$($list.Count -gt 1)"
    if ($manual -and !$local) { Write-Warning 'LOCAL_REQUIRED | EXE or legacy wrapper. No changes.'; return }
    if ($old.Major -eq 0) { throw 'Client not found in standard location' }
    $other = if ($bits -eq 32) { $pf } else { ${env:ProgramFiles(x86)} }
    if ($x64 -and [IO.File]::Exists("$other\TeamViewer\TeamViewer.exe")) { throw 'Second client detected' }
    if (Get-Service -Name '1EClient','1E Client' -ErrorAction SilentlyContinue) { throw '1E service detected' }
    $family = @{
        Host32='{150798A5-21DE-431E-BDC7-A822769BE9A2}'
        Host64='{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
        Full32='{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
        Full64='{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
    }["$role$bits"]
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $mx = [Threading.Mutex]::new($false,'Global\Datto-TeamViewer-Local-Upgrade')
    $locked = $false
    $work = $null
    $keep = $false
    $tls = [Net.ServicePointManager]::SecurityProtocol
    try {
        try { $locked = $mx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
        if (!$locked) { throw 'Already running' }
        if (!$manual) {
            $id = ([guid]$app.ID).ToString('B').ToUpperInvariant()
            if ($wi.GetType().InvokeMember('ProductState','GetProperty',$null,$wi,@($id)) -ne 5) { throw 'MSI not registered' }
            $cache = $wi.GetType().InvokeMember('ProductInfo','GetProperty',$null,$wi,@($id,'LocalPackage'))
            $installed = Get-TVPackage $cache
            if ($installed.ProductCode -ne $id -or $installed.UpgradeCode -ne $family) { throw 'Installed MSI mismatch' }
        }
        $work = (New-Item -ItemType Directory -Path $pf -Name "TV-Setup-$([guid]::NewGuid().ToString('N'))").FullName
        [Net.ServicePointManager]::SecurityProtocol = $tls -bor [Net.SecurityProtocolType]::Tls12
        $url = 'https://download.teamviewer.com/download'
        $part = if ($app.HostEdition) { '_Host' } else { '' }
        $suffix = if ($bits -eq 64) { '_x64' } else { '' }
        $ref = "$work\version.exe"
        Invoke-WebRequest "$url/TeamViewer${part}_Setup$suffix.exe" -UseBasicParsing -OutFile $ref -TimeoutSec 240
        Assert-TVSignature $ref
        $latest = Get-TVVersion $ref
        if ($latest -lt $old -or $latest -lt (Get-TVVersion $svc) -or $latest -lt [version](([version]$app.Version).ToString(3))) { throw 'Downgrade blocked' }
        $zip = "$work\package.zip"
        $leaf = "TeamViewer_$role.msi"
        $msi = "$work\$leaf"
        Invoke-WebRequest "$url/version_$($latest.Major)x/TeamViewer_MSI$bits.zip" -UseBasicParsing -OutFile $zip -TimeoutSec 300
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $e = @($z.Entries | Where-Object { $_.Name -eq $leaf })
            if ($e.Count -ne 1 -or $e[0].Length -lt 1MB -or $e[0].Length -gt 512MB) { throw 'Invalid ZIP' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$msi)
        } finally { $z.Dispose() }
        $new = Get-TVPackage $msi
        if (!$new.ProductCode -or $new.UpgradeCode -ne $family -or ([version]$new.ProductVersion).ToString(3) -ne "$latest") { throw 'Wrong installer' }
        $hash = (Get-FileHash -LiteralPath $msi).Hash
        Write-Host "[$pc] VERIFIED | $leaf | $latest | $msi"
        $now = @(Get-TVList | Sort-Object ID)
        if (($now | ConvertTo-Json -Compress) -ne ($list | ConvertTo-Json -Compress) -or (Get-TVVersion $exe) -ne $old) { throw 'Installation changed' }
        $keep = $true
        if ($manual) {
            Write-Host "[$pc] Local removal required. Leave this console open."
            Start-Process -FilePath "$env:windir\System32\control.exe" -ArgumentList 'appwiz.cpl'
            $answer = Read-Host 'Remove TeamViewer entries only. Never choose Restart. Type DONE after removal or press Enter to cancel'
            if ($answer -ne 'DONE') { Write-Warning 'Cancelled'; return }
        } else {
            Invoke-TVInstaller "/x $id" 'Remove'
        }
        for ($i=0; $i -lt 20; $i++) {
            if (!(Get-Service TeamViewer -ErrorAction SilentlyContinue) -and ![IO.File]::Exists($exe) -and ![IO.File]::Exists($svc)) { break }
            Start-Sleep -Seconds 1
        }
        if ($i -eq 20 -or @(Get-TVList).Count -or (Test-Path "$dir\tvca.dll") -or (Test-Path "$dir\uninstall.exe")) { throw 'Removal incomplete' }
        if ((Get-FileHash -LiteralPath $msi).Hash -ne $hash) { throw 'Installer changed' }
        Invoke-TVInstaller "/i `"$msi`" ALLUSERS=1" 'Install'
        for ($i=0; $i -lt 30; $i++) {
            $s = Get-Service TeamViewer -ErrorAction SilentlyContinue
            if ((Get-TVVersion $exe) -eq $latest -and ((!$needSvc -and !$s) -or ($s.Status -eq 'Running' -and (Get-TVVersion $svc) -eq $latest))) { break }
            Start-Sleep -Seconds 2
        }
        $after = @(Get-TVList)
        if ($i -eq 30 -or $after.Count -ne 1 -or $after[0].ID -ne $new.ProductCode) { throw 'Verification failed' }
        $keep = $false
        Write-Host "[$pc] SUCCESS | $role $bits-bit | $latest"
    } finally {
        if ($locked) { $mx.ReleaseMutex() }
        $mx.Dispose()
        [Net.ServicePointManager]::SecurityProtocol = $tls
        $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($wi)
        if ($work -and $keep) { Write-Warning "Retained | $work" }
        elseif ($work) {
            for ($i=1; $i -le 5; $i++) {
                try {
                    if ([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected path' }
                    foreach ($file in 'version.exe','package.zip','TeamViewer_Host.msi','TeamViewer_Full.msi','Install.log','Remove.log') { [IO.File]::Delete("$work\$file") }
                    [IO.Directory]::Delete($work,$false)
                    break
                }
                catch { if ($i -eq 5) { Write-Warning "Cleanup pending | $work" } else { Start-Sleep -Seconds 1 } }
            }
        }
    }
}
