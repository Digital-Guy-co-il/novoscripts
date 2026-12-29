& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $pc = $env:COMPUTERNAME
    $os64 = [Environment]::Is64BitOperatingSystem
    $native = if ($os64) { 'Registry64' } else { 'Registry32' }
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $pf32 = if ($os64) { ${env:ProgramFiles(x86)} } else { $pf }
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    Write-Host "[$pc] TeamViewer V9 | Local clean install | MSI only | No automatic restart"
    $work = $wi = $mx = $null
    $locked = $keep = $false
    $tls = [Net.ServicePointManager]::SecurityProtocol

    function Stop-TV($why) { throw "BLOCKED|$why" }

    function Test-TVWindows {
        $pending = $false
        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$native)
        try {
            $policy = $b.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\Installer')
            if ($policy) {
                try { if ($policy.GetValue('DisableRollback') -eq 1) { Stop-TV 'ROLLBACK_DISABLED' } }
                finally { $policy.Dispose() }
            }
            foreach ($p in @(
                "$cv\Component Based Servicing\RebootInProgress"
                "$cv\Installer\InProgress"
                "$cv\Component Based Servicing\RebootPending"
                "$cv\WindowsUpdate\Auto Update\RebootRequired"
            )) {
                $k = $b.OpenSubKey($p)
                if (!$k) { continue }
                $k.Dispose()
                if ($p -like '*InProgress') { Stop-TV "BUSY $p" }
                $pending = $true
            }
            $s = $b.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
            try {
                foreach ($n in 'PendingFileRenameOperations','PendingFileRenameOperations2') {
                    if ($s.GetValue($n)) { $pending = $true }
                }
            } finally { if ($s) { $s.Dispose() } }
            if ($pending) { Write-Host "[$pc] REBOOT PENDING - continuing" }
        } finally { $b.Dispose() }
    }

    function Get-TVApps {
        $views = if ($os64) { 'Registry32','Registry64' } else { 'Registry32' }
        foreach ($view in $views) {
            $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
            $u = $b.OpenSubKey("$cv\Uninstall")
            try {
                foreach ($id in $u.GetSubKeyNames()) {
                    $k = $u.OpenSubKey($id)
                    if (!$k) { continue }
                    try {
                        $n = ([string]$k.GetValue('DisplayName')).Trim()
                        if ($n -notmatch '^TeamViewer\b') { continue }
                        [pscustomobject]@{
                            Id=$id; Name=$n; Wrap=($n -match 'Wrapper')
                            Msi=($k.GetValue('WindowsInstaller') -eq 1)
                            Version=[string]$k.GetValue('DisplayVersion')
                            Path=[string]$k.GetValue('InstallLocation')
                            Bits=if ($view -eq 'Registry32') {32} else {64}
                            Role=if ($n -match '\bHost\b') {'Host'} else {'Full'}
                        }
                    } finally { $k.Dispose() }
                }
            } finally { if ($u) { $u.Dispose() }; $b.Dispose() }
        }
    }

    function Get-TVFileVersion($file) {
        if (![IO.File]::Exists($file)) { return [version]'0.0.0' }
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        [version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart)
    }
    function Confirm-TVSignature($file) {
        $s = Get-AuthenticodeSignature -LiteralPath $file
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -notin
            'TeamViewer GmbH','TeamViewer Germany GmbH') { Stop-TV "SIGNATURE $file" }
    }
    function Clear-TVCom($obj) {
        if ($null -ne $obj) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) }
    }
    function Get-TVField($obj,$name,$values) {
        $obj.GetType().InvokeMember($name,'GetProperty',$null,$obj,[object[]]$values)
    }
    function Read-TVRows($db,$sql,$columns) {
        $q = $db.OpenView($sql)
        try {
            $null = $q.Execute()
            while ($row = $q.Fetch()) {
                try {
                    $a = foreach ($i in 1..$columns) { [string](Get-TVField $row StringData @($i)) }
                    ,@($a)
                } finally { Clear-TVCom $row }
            }
        } finally { try { $null = $q.Close() } finally { Clear-TVCom $q } }
    }
    function Read-TVPackage($file,$wrap,[switch]$NewMedia) {
        Confirm-TVSignature $file
        $db = $si = $null
        try {
            $si = Get-TVField $wi SummaryInformation @($file,0)
            $p = @{ Code=(Get-TVField $si Property @(9)); Hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
            $db = $wi.OpenDatabase($file,0)
            foreach ($row in @(Read-TVRows $db 'SELECT `Property`,`Value` FROM `Property`' 2)) {
                if ($row[0] -eq 'DISABLEROLLBACK' -and $row[1]) { Stop-TV 'MSI_ROLLBACK_DISABLED' }
                if ($row[0] -in 'ProductCode','ProductName','ProductVersion','UpgradeCode') {
                    $p[$row[0]] = $row[1]
                }
            }
            if (!$p.ProductName -or !$p.ProductVersion -or !$p.Code -or
                $p.ProductCode -ne ([guid]$p.ProductCode).ToString('B')) { Stop-TV 'INVALID_MSI' }
            $tables = @(Read-TVRows $db 'SELECT `Name` FROM `_Tables`' 1)
            $names = @($tables | ForEach-Object { $_[0] })
            if ($NewMedia) {
                if ('Media' -notin $names) { Stop-TV 'NO_MEDIA' }
                $cabs = @(Read-TVRows $db 'SELECT `Cabinet` FROM `Media`' 1)
                if (!$cabs.Count) { Stop-TV 'NO_CABINET' }
                $embedded = $false
                foreach ($cab in $cabs) {
                    if (!$cab[0]) { continue }
                    if ($cab[0] -notlike '#*') { Stop-TV 'EXTERNAL_CABINET' }
                    $embedded = $true
                }
                if (!$embedded) { Stop-TV 'NO_EMBEDDED_CABINET' }
            }
            if ('InstallExecuteSequence' -notin $names) { Stop-TV 'NO_MSI_SEQUENCE' }
            $acts = @(Read-TVRows $db 'SELECT `Action` FROM `InstallExecuteSequence`' 1)
            $actions = @($acts | ForEach-Object { $_[0] })
            if ('ForceReboot' -in $actions -or 'ScheduleReboot' -in $actions) {
                Stop-TV "REBOOT_ACTION $($p.ProductName)"
            }
            if ('CustomAction' -in $names) {
                $sql = 'SELECT `Action`,`Type`,`Source`,`Target` FROM `CustomAction`'
                foreach ($r in @(Read-TVRows $db $sql 4)) {
                    if ($r[0] -notin $actions) { continue }
                    $type = [int]$r[1] -band 63
                    if ($type -eq 51 -and $r[2] -in 'REBOOT','DISABLEROLLBACK') { Stop-TV 'REBOOT_OVERRIDE' }
                    if ($type -in 2,18,34,50) { Stop-TV "MSI_EXE_ACTION $($r[0])" }
                    if ($wrap -and $type -notin 19,35,51) {
                        Stop-TV "WRAPPER_CUSTOM_ACTION $($r[0]) type=$type"
                    }
                }
            }
            return $p
        } finally { Clear-TVCom $db; Clear-TVCom $si }
    }

    function Get-TVState($id) { Get-TVField $wi ProductState @($id) }
    function Get-TVInfo($id,$key) { Get-TVField $wi ProductInfo @($id,$key) }

    function Confirm-TVRegistration($item) {
        $id = $item.Id
        if (!$item.Msi -or $id -ne ([guid]$id).ToString('B')) { Stop-TV "EXE_OR_UNKNOWN $($item.Name)" }
        if ((Get-TVState $id) -ne 5) { Stop-TV "MSI_STATE $id" }
        if ((Get-TVInfo $id AssignmentType) -ne '1' -or
            (Get-TVInfo $id InstalledProductName) -ne $item.Name) { Stop-TV "REGISTRATION $id" }
        $path = Get-TVInfo $id LocalPackage
        if (!$path -or [IO.Path]::GetDirectoryName($path) -ne "$env:windir\Installer" -or
            !(Test-Path -LiteralPath $path -PathType Leaf)) { Stop-TV "NO_CACHE $id" }
        $m = Read-TVPackage $path $item.Wrap
        $v = ([version]$m.ProductVersion).ToString(3)
        if ($m.ProductCode -ne $id -or $m.ProductName -ne $item.Name -or
            $m.Code -ne (Get-TVInfo $id PackageCode) -or
            $v -ne ([version]$item.Version).ToString(3) -or
            $v -ne ([version](Get-TVInfo $id VersionString)).ToString(3)) {
            Stop-TV "MSI_MISMATCH $id"
        }
        if ((Get-TVInfo $id Transforms)) { Stop-TV "TRANSFORM $id" }
        return $m
    }

    function Get-TVService {
        Get-CimInstance -ClassName Win32_Service -Filter "Name='TeamViewer'"
    }
    function Confirm-TVLayout {
        foreach ($f in $dir,$exe,$svcFile) {
            if ((Test-Path -LiteralPath $f) -and
                ([IO.File]::GetAttributes($f) -band [IO.FileAttributes]::ReparsePoint)) {
                Stop-TV "REDIRECTED $f"
            }
        }
        if (Test-Path -LiteralPath "$dir\uninstall.exe") { Stop-TV 'EXE_UNINSTALLER' }
        if ($other -ne $dir -and (Test-Path -LiteralPath "$other\TeamViewer.exe")) {
            Stop-TV 'MULTIPLE_CLIENTS'
        }
        $s = Get-TVService
        if ($s -and ($s.StartMode -eq 'Disabled' -or
            $s.PathName -notmatch ('^"?' + [regex]::Escape($svcFile) + '"?(\s|$)'))) {
            Stop-TV 'SERVICE_PATH_OR_DISABLED'
        }
    }
    function Get-TVDownload($leaf,$path) {
        Write-Host "[$pc] Downloading $leaf"
        Invoke-WebRequest -Uri "https://download.teamviewer.com/download/$leaf" -UseBasicParsing -OutFile $path -TimeoutSec 300 -MaximumRedirection 5
    }
    function Remove-TVWork {
        for ($i=1; $i -le 6; $i++) {
            try {
                if (![IO.Directory]::Exists($work)) { return }
                if ([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) { break }
                foreach ($f in [IO.Directory]::GetFiles($work)) { [IO.File]::Delete($f) }
                [IO.Directory]::Delete($work,$false)
                return
            } catch { Start-Sleep -Milliseconds (400*$i) }
        }
        Write-Warning "Cleanup incomplete $work"
    }
    function Initialize-TVMsi {
        if ('DattoTv9Msi' -as [type]) { return }
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DattoTv9Msi {
    const string D = "msi.dll";
    const string NoRestart = "REBOOT=ReallySuppress REBOOTPROMPT=S";
    [DllImport(D)] static extern uint MsiSetInternalUI(uint level, IntPtr owner);
    [DllImport(D)] static extern uint MsiCloseHandle(uint h);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport(D,CharSet=CharSet.Unicode)] static extern uint MsiEnableLog(uint mode,string path,uint attr);
    [DllImport(D,CharSet=CharSet.Unicode)] static extern uint MsiBeginTransaction(string name,uint flags,out uint h,out IntPtr e);
    [DllImport(D)] static extern uint MsiEndTransaction(uint state);
    [DllImport(D,CharSet=CharSet.Unicode)] static extern uint MsiConfigureProductEx(string id,int level,int state,string cmd);
    [DllImport(D,CharSet=CharSet.Unicode)] static extern uint MsiInstallProduct(string file,string cmd);
    [DllImport(D,CharSet=CharSet.Unicode)] static extern int MsiQueryProductState(string id);
    static void Check(string op,uint rc) {
        if(rc!=0) throw new Exception(op+" MSI="+rc);
    }
    public static void Clean(string[] ids,string file,string log,string target,string exe,string service,string version) {
        uint h=0, old=MsiSetInternalUI(2,IntPtr.Zero);
        IntPtr ev=IntPtr.Zero;
        bool active=false;
        try {
            if(old==0) throw new Exception("UI mode failed");
            Check("Log",MsiEnableLog(0x1FFF,log,1));
            Check("Begin",MsiBeginTransaction("DattoTV9-"+Guid.NewGuid(),0,out h,out ev));
            active=true;
            foreach(string id in ids) {
                if(MsiQueryProductState(id)!=5) throw new Exception("State changed "+id);
                Check("Remove "+id,MsiConfigureProductEx(id,0,2,NoRestart));
                if(MsiQueryProductState(id)!=-1) throw new Exception("Still registered "+id);
            }
            Check("Install",MsiInstallProduct(file,NoRestart+" ALLUSERS=1"));
            if(MsiQueryProductState(target)!=5 || !System.IO.File.Exists(exe))
                throw new Exception("New client missing");
            if(!String.IsNullOrEmpty(service) && !System.IO.File.Exists(service))
                throw new Exception("Service file missing");
            var f=System.Diagnostics.FileVersionInfo.GetVersionInfo(exe);
            if(f.FileMajorPart+"."+f.FileMinorPart+"."+f.FileBuildPart!=version)
                throw new Exception("Wrong client version");
            uint rc=MsiEndTransaction(1);
            active=false;
            Check("Commit",rc);
        } catch(Exception ex) {
            if(active) throw new Exception(ex.Message+" Rollback="+MsiEndTransaction(0));
            throw;
        } finally {
            if(h!=0) MsiCloseHandle(h);
            if(ev!=IntPtr.Zero) CloseHandle(ev);
            MsiEnableLog(0,null,0);
            if(old!=0) MsiSetInternalUI(old,IntPtr.Zero);
        }
    }
}
'@
    }

    try {
        $me = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (!$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-TV 'NOT_ADMIN' }
        if ('ARM64' -in @($env:PROCESSOR_ARCHITECTURE,$env:PROCESSOR_ARCHITEW6432)) { Stop-TV 'ARM64' }
        $mx = [Threading.Mutex]::new($false,'Global\Datto-TeamViewer-Local-Upgrade')
        try { $locked = $mx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
        if (!$locked) { Stop-TV 'CONCURRENT_RUN' }
        $items = @(Get-TVApps | Sort-Object Id)
        $apps = @($items | Where-Object { !$_.Wrap })
        $wrap = @($items | Where-Object { $_.Wrap })
        foreach ($item in $items) { Write-Host "Detected | $($item.Name) | $($item.Version) | $($item.Id)" }
        Test-TVWindows
        if (!$items.Count) { Stop-TV 'NO_MACHINE_INSTALL' }
        if ($apps.Count -ne 1 -or $wrap.Count -gt 1) { Stop-TV 'AMBIGUOUS_OR_WRAPPER_ONLY' }
        $app = $apps[0]
        if (!$app.Msi) { Stop-TV 'EXE_OR_UNKNOWN' }
        if ($app.Name -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \((32-bit|64-bit|x86|x64)\))?$') {
            Stop-TV 'UNKNOWN_EDITION'
        }
        $role = $app.Role
        $bits = $app.Bits
        $old = [version](([version]$app.Version).ToString(3))
        $dir = if ($bits -eq 32) { "$pf32\TeamViewer" } else { "$pf\TeamViewer" }
        $other = if ($bits -eq 32) { "$pf\TeamViewer" } else { "$pf32\TeamViewer" }
        $exe = "$dir\TeamViewer.exe"
        $svcFile = "$dir\TeamViewer_Service.exe"
        if ($app.Path -and $app.Path.TrimEnd('\') -ne $dir) { Stop-TV 'CUSTOM_PATH' }
        Confirm-TVLayout
        $needService = $role -eq 'Host' -or [bool](Get-TVService)
        $family = @{
            Host32='{150798A5-21DE-431E-BDC7-A822769BE9A2}'
            Host64='{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
            Full32='{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
            Full64='{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }["$role$bits"]
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $plan = @($wrap) + @($app)
        $checks = @{}
        if ($wrap.Count) {
            $w = $wrap[0]
            Write-Host "[$pc] Inspecting wrapper before any removal"
            if ($w.Name -notmatch '^TeamViewer \d+( Host)? \(MSI Wrapper\)$' -or
                $w.Role -ne $role -or $w.Bits -ne $bits) { Stop-TV 'UNKNOWN_WRAPPER' }
        }
        foreach ($item in $plan) {
            $check = Confirm-TVRegistration $item
            if (!$item.Wrap -and $check.UpgradeCode -ne $family) { Stop-TV 'WRONG_FAMILY' }
            $checks[$item.Id] = $check.Hash
        }
        if (!$wrap.Count -and (Test-Path -LiteralPath "$dir\tvca.dll")) { Stop-TV 'LEGACY_DLL_PRESENT' }
        if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($pf)).AvailableFreeSpace -lt 1GB) { Stop-TV 'DISK_SPACE' }

        Initialize-TVMsi
        $token = [guid]::NewGuid().ToString('N')
        $work = (New-Item -ItemType Directory -Path $pf -Name "TV9-$token").FullName
        [Net.ServicePointManager]::SecurityProtocol = $tls -bor [Net.SecurityProtocolType]::Tls12
        $part = if ($role -eq 'Host') { '_Host' } else { '' }
        $suffix = if ($bits -eq 64) { '_x64' } else { '' }
        $reference = "$work\reference.exe"
        Get-TVDownload "TeamViewer${part}_Setup$suffix.exe" $reference
        Confirm-TVSignature $reference
        $latest = Get-TVFileVersion $reference
        Write-Host "[$pc] Vendor version $latest"
        if ($latest -lt [version]'15.85.6' -or $old -gt $latest) { Stop-TV 'DOWNGRADE' }
        $zip = "$work\msi.zip"
        Get-TVDownload "version_$($latest.Major)x/TeamViewer_MSI$bits.zip" $zip
        $leaf = "TeamViewer_$role.msi"
        $media = "$work\$leaf"
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $e = @($z.Entries | Where-Object { $_.Name -eq $leaf })
            if ($e.Count -ne 1 -or $e[0].Length -lt 1MB -or $e[0].Length -gt 512MB) { Stop-TV 'ZIP' }
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$media)
        } finally { $z.Dispose() }
        $new = Read-TVPackage $media $false -NewMedia
        if ($new.UpgradeCode -ne $family -or
            ([version]$new.ProductVersion).ToString(3) -ne "$latest") { Stop-TV 'VENDOR_MISMATCH' }
        if ($new.ProductCode -ne $app.Id -and (Get-TVState $new.ProductCode) -ne -1) {
            Stop-TV 'TARGET_ALREADY_REGISTERED'
        }
        $now = @(Get-TVApps | Sort-Object Id)
        if (($items | ConvertTo-Json -Compress) -ne ($now | ConvertTo-Json -Compress)) { Stop-TV 'INVENTORY_CHANGED' }
        foreach ($item in $plan) {
            if ((Confirm-TVRegistration $item).Hash -ne $checks[$item.Id]) { Stop-TV 'CACHE_CHANGED' }
        }
        Confirm-TVLayout
        if ((Get-TVFileVersion $exe) -gt $latest -or (Get-TVFileVersion $svcFile) -gt $latest) {
            Stop-TV 'NEWER_FILES'
        }
        Test-TVWindows
        if ((Get-FileHash -LiteralPath $media -Algorithm SHA256).Hash -ne $new.Hash) { Stop-TV 'MEDIA_CHANGED' }
        $keep = $true
        Write-Host "[$pc] CLEAN $role $bits $old -> $latest | $work"
        $ids = [string[]]@($plan | ForEach-Object { $_.Id })
        $required = if ($needService) { $svcFile } else { '' }
        [DattoTv9Msi]::Clean($ids,$media,"$work\msi.log",$new.ProductCode,$exe,$required,"$latest")
        foreach ($item in $plan) {
            if ($item.Id -ne $new.ProductCode -and (Get-TVState $item.Id) -ne -1) { throw 'Old MSI remains' }
        }
        $ok = $false
        for ($i=0; $i -lt 30; $i++) {
            $svc = Get-TVService
            $ok = (Get-TVFileVersion $exe) -eq $latest
            if ($needService -or $svc) {
                $ok = $ok -and $svc.State -eq 'Running' -and (Get-TVFileVersion $svcFile) -eq $latest
            }
            if ($ok) { break }
            Start-Sleep -Seconds 2
        }
        $after = @(Get-TVApps)
        if (!$ok -or $after.Count -ne 1 -or $after[0].Wrap -or $after[0].Id -ne $new.ProductCode -or
            $after[0].Role -ne $role -or $after[0].Bits -ne $bits -or
            (Get-TVState $new.ProductCode) -ne 5 -or (Get-TVInfo $new.ProductCode PackageCode) -ne $new.Code -or
            (Test-Path -LiteralPath "$dir\tvca.dll")) { throw 'Post-install verification failed' }
        Confirm-TVLayout
        if ($svc) {
            $proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
            if ($proc.ExecutablePath -ne $svcFile) { throw 'Service executable mismatch' }
        }
        Write-Host "[$pc] CLEAN_OK | $role $bits-bit | $latest | Assignment not checked"
        $keep = $false
    } catch {
        $msg = $_.Exception.GetBaseException().Message
        if (!$keep -and $msg -like 'BLOCKED|*') { Write-Warning "[$pc] $msg"; return }
        if ($msg -match 'MSI=3010\b') { Write-Warning "[$pc] MSI requests reboot. No restart requested by script." }
        if ($msg -match 'MSI=1641\b') { Write-Warning "[$pc] CRITICAL - installer reports restart initiated" }
        throw "[$pc] FAILED | $msg"
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $tls
        if ($wi) { Clear-TVCom $wi }
        if ($work) {
            if ($keep) { Write-Warning "Files retained | $work" } else { Remove-TVWork }
        }
        if ($locked) { $mx.ReleaseMutex() }
        if ($mx) { $mx.Dispose() }
    }
}
