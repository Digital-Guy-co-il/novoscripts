& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $pc = $env:COMPUTERNAME
    $x64 = [Environment]::Is64BitOperatingSystem
    $native = if ($x64) { 'Registry64' } else { 'Registry32' }
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $pf32 = if ($x64) { ${env:ProgramFiles(x86)} } else { $pf }
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $ticket = "$pf\Datto-TV10-pending.json"
    $tls = [Net.ServicePointManager]::SecurityProtocol
    $wi = $mx = $work = $saved = $null
    $locked = $keep = $false
    Write-Host "[$pc] TeamViewer V10 | Local only | No Windows restart requested"

    function Check-Windows {
        $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$native)
        try {
            $pending = $false
            foreach ($p in @(
                "$cv\Component Based Servicing\RebootPending"
                "$cv\WindowsUpdate\Auto Update\RebootRequired"
                "$cv\Component Based Servicing\RebootInProgress"
                "$cv\Installer\InProgress"
            )) {
                $k = $b.OpenSubKey($p)
                if (!$k) { continue }
                $k.Dispose()
                if ($p -like '*InProgress') { throw "BUSY | $p" }
                $pending = $true
            }
            $k = $b.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
            try {
                if ($k.GetValue('PendingFileRenameOperations') -or
                    $k.GetValue('PendingFileRenameOperations2')) { $pending = $true }
            } finally { if ($k) { $k.Dispose() } }
            if ($pending) { Write-Warning "[$pc] REBOOT PENDING | Continuing" }
            $k = $b.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\Installer')
            if ($k) {
                try { if ($k.GetValue('DisableRollback') -eq 1) { throw 'Rollback disabled' } }
                finally { $k.Dispose() }
            }
        } finally { $b.Dispose() }
    }

    function Get-Apps {
        $views = if ($x64) { 'Registry32','Registry64' } else { 'Registry32' }
        foreach ($view in $views) {
            $b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
            $u = $b.OpenSubKey("$cv\Uninstall")
            try {
                foreach ($key in $u.GetSubKeyNames()) {
                    $k = $u.OpenSubKey($key)
                    if (!$k) { continue }
                    try {
                        $name = ([string]$k.GetValue('DisplayName')).Trim()
                        if ($name -notmatch '^TeamViewer\b') { continue }
                        $wrapper = $name -match '^TeamViewer( \d+)?( Host)? \(MSI Wrapper\)$'
                        if (!$wrapper -and $name -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \((32-bit|64-bit|x86|x64)\))?$') {
                            throw "Other TeamViewer component | $name"
                        }
                        $id = ''
                        if ($key -match '^\{[0-9a-f-]{36}\}$' -and $k.GetValue('WindowsInstaller') -eq 1) {
                            $id = ([guid]$key).ToString('B').ToUpperInvariant()
                        } else {
                            foreach ($value in 'UninstallString','QuietUninstallString') {
                                $cmd = [string]$k.GetValue($value)
                                if ($cmd -match '^\s*msiexec(?:\.exe)?\s+/[IX]\s*(\{[0-9a-f-]{36}\})(?:\s+/(?:qn|quiet|norestart))*\s*$') {
                                    $found = ([guid]$Matches[1]).ToString('B').ToUpperInvariant()
                                    if ($id -and $id -ne $found) { throw 'Conflicting MSI identifiers' }
                                    $id = $found
                                }
                            }
                        }
                        [pscustomobject]@{
                            Key=$key; Id=$id; Name=$name; Wrap=$wrapper
                            Version=[string]$k.GetValue('DisplayVersion')
                            Folder=[string]$k.GetValue('InstallLocation')
                            Role=if ($name -match '\bHost\b') {'Host'} else {'Full'}
                            Bits=if ($view -eq 'Registry32') {32} else {64}
                        }
                    } finally { $k.Dispose() }
                }
            } finally { if ($u) { $u.Dispose() }; $b.Dispose() }
        }
    }

    function Get-FileRelease($path) {
        if (![IO.File]::Exists($path)) { return [version]'0.0.0' }
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        [version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart)
    }
    function Check-Path($path) {
        if ((Test-Path -LiteralPath $path) -and
            ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Redirected path | $path"
        }
    }
    function Check-Signer($path) {
        $s = Get-AuthenticodeSignature -LiteralPath $path
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -notin
            'TeamViewer Germany GmbH','TeamViewer GmbH') { throw "Signature rejected | $path" }
    }
    function Release-Com($o) {
        if ($null -ne $o) { $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($o) }
    }
    function Read-Field($o,$key,$values) {
        $o.GetType().InvokeMember($key,'GetProperty',$null,$o,[object[]]$values)
    }
    function Get-State($id) { Read-Field $wi ProductState @($id) }
    function Get-Info($id,$field) { Read-Field $wi ProductInfo @($id,$field) }
    function Read-Rows($db,$sql,$n) {
        $q = $db.OpenView($sql)
        try {
            $null = $q.Execute()
            while ($r = $q.Fetch()) {
                try {
                    $a = foreach ($i in 1..$n) { [string](Read-Field $r StringData @($i)) }
                    ,@($a)
                } finally { Release-Com $r }
            }
        } finally { try { $null = $q.Close() } finally { Release-Com $q } }
    }
    function Read-Package($path,$kind) {
        Check-Path $path
        Check-Signer $path
        $db = $si = $null
        try {
            $si = Read-Field $wi SummaryInformation @($path,0)
            $p = @{ Code=(Read-Field $si Property @(9)); Hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
            $db = $wi.OpenDatabase($path,0)
            foreach ($r in @(Read-Rows $db 'SELECT `Property`,`Value` FROM `Property`' 2)) {
                if ($r[0] -in 'ProductCode','ProductVersion','ProductName','UpgradeCode') { $p[$r[0]]=$r[1] }
                if ($r[0] -eq 'DISABLEROLLBACK' -and $r[1]) { throw 'Package disables rollback' }
            }
            if (!$p.Code -or !$p.ProductName -or !$p.ProductVersion -or
                $p.ProductCode -ne ([guid]$p.ProductCode).ToString('B')) { throw 'Bad MSI metadata' }
            $tables = @(Read-Rows $db 'SELECT `Name` FROM `_Tables`' 1 | ForEach-Object { $_[0] })
            if ($kind -eq 'New') {
                $embedded = $false
                foreach ($r in @(Read-Rows $db 'SELECT `Cabinet` FROM `Media`' 1)) {
                    if (!$r[0]) { continue }
                    if ($r[0] -notlike '#*') { throw 'External cabinet' }
                    $embedded = $true
                }
                if (!$embedded) { throw 'Missing embedded cabinet' }
            }
            $actions = @(Read-Rows $db 'SELECT `Action` FROM `InstallExecuteSequence`' 1 | ForEach-Object { $_[0] })
            if ('ForceReboot' -in $actions -or 'ScheduleReboot' -in $actions) { throw 'MSI reboot action' }
            if ('CustomAction' -in $tables) {
                $sql = 'SELECT `Action`,`Type`,`Source`,`Target` FROM `CustomAction`'
                foreach ($r in @(Read-Rows $db $sql 4)) {
                    if ($r[0] -notin $actions) { continue }
                    $t = [int]$r[1] -band 63
                    if ($t -eq 51 -and $r[2] -in 'REBOOT','DISABLEROLLBACK') {
                        if ($r[2] -cne 'REBOOT' -or $r[3] -cne 'ReallySuppress') {
                            throw "MSI policy blocked | $kind | $($r[0]) | $($r[2])=<$($r[3])>"
                        }
                        Write-Host "MSI_POLICY | $kind | $($r[0]) | REBOOT=ReallySuppress"
                    }
                    if ($t -in 2,18,34,50) {
                        $rb = (([int]$r[1] -band 0x700) -eq 0x500)
                        Write-Host "MSI_ACTION | $kind | $($r[0]) | Type=$($r[1]) | Rollback=$rb | Source=$($r[2]) | Target=$($r[3])"
                        if ($kind -ne 'New' -or !$manual.Count) { throw "Action needs review | $($r[0])" }
                    }
                    if ($kind -eq 'Wrapper' -and $t -notin 19,35,51) {
                        throw "Wrapper custom action | $($r[3]) | Type $t"
                    }
                }
            }
            return $p
        } finally { Release-Com $db; Release-Com $si }
    }

    function Check-Product($item) {
        $id = $item.Id
        if (!$id) { throw "EXE or non-MSI | $($item.Name)" }
        if ((Get-State $id) -ne 5 -or (Get-Info $id AssignmentType) -ne '1' -or
            (Get-Info $id InstalledProductName) -ne $item.Name) { throw "MSI registration | $id" }
        $path = Get-Info $id LocalPackage
        if (!$path -or [IO.Path]::GetDirectoryName($path) -ne "$env:windir\Installer") { throw 'MSI cache unavailable' }
        $kind = if ($item.Wrap) { 'Wrapper' } else { 'Client' }
        $p = Read-Package $path $kind
        if ($p.ProductCode -ne $id -or $p.ProductName -ne $item.Name -or
            $p.Code -ne (Get-Info $id PackageCode) -or (Get-Info $id Transforms) -or
            ([version](Get-Info $id VersionString)).ToString(3) -ne ([version]$item.Version).ToString(3) -or
            ([version]$p.ProductVersion).ToString(3) -ne ([version]$item.Version).ToString(3) -or
            (!$item.Wrap -and $p.UpgradeCode -ne $family)) { throw "MSI identity | $id" }
        return $p.Hash
    }
    function Get-ServiceTV { Get-CimInstance -ClassName Win32_Service -Filter "Name='TeamViewer'" }
    function Check-Layout {
        foreach ($f in $dir,$exe,$serviceFile,"$dir\uninstall.exe","$dir\tvca.dll") { Check-Path $f }
        if ($other -ne $dir -and (Test-Path -LiteralPath "$other\TeamViewer.exe")) { throw 'Second client detected' }
        $s = Get-ServiceTV
        if ($s -and ($s.StartMode -eq 'Disabled' -or
            $s.PathName -notmatch ('^"?' + [regex]::Escape($serviceFile) + '"?(\s|$)'))) {
            throw 'Service disabled or unexpected path'
        }
    }
    function Get-VendorFile($name,$path) {
        Write-Host "[$pc] Checking $name"
        Invoke-WebRequest -Uri "https://download.teamviewer.com/download/$name" -UseBasicParsing -OutFile $path -TimeoutSec 300 -MaximumRedirection 5
    }
    function Clear-Stage($folder) {
        if (!$folder -or [IO.Path]::GetDirectoryName($folder) -ne $pf -or
            [IO.Path]::GetFileName($folder) -notmatch '^TV10-[a-f0-9]{32}$') { return }
        for ($i=1; $i -le 6; $i++) {
            try {
                if (![IO.Directory]::Exists($folder)) { return }
                Check-Path $folder
                foreach ($file in 'reference.exe','bundle.zip','TeamViewer_Host.msi','TeamViewer_Full.msi','msi.log','plan.tmp') {
                    [IO.File]::Delete("$folder\$file")
                }
                [IO.Directory]::Delete($folder,$false)
                return
            } catch { Start-Sleep -Milliseconds (350*$i) }
        }
        Write-Warning "Cleanup incomplete | $folder"
    }
    function Initialize-TVMsi {
        if ('DattoTv10Msi' -as [type]) { return }
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DattoTv10Msi {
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
            Check("Begin",MsiBeginTransaction("DattoTV10-"+Guid.NewGuid(),0,out h,out ev));
            active=true;
            foreach(string id in ids ?? new string[0]) {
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
        if (!$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator required' }
        if ('ARM64' -in @($env:PROCESSOR_ARCHITECTURE,$env:PROCESSOR_ARCHITEW6432)) { throw 'Unsupported ARM64' }
        $mx = [Threading.Mutex]::new($false,'Global\Datto-TeamViewer-Local-Upgrade')
        try { $locked = $mx.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
        if (!$locked) { throw 'Another maintenance run is active' }
        Check-Windows
        Check-Path $ticket
        $items = @(Get-Apps | Sort-Object Key)
        $apps = @($items | Where-Object { !$_.Wrap })
        $wrappers = @($items | Where-Object { $_.Wrap })
        foreach ($x in $items) { Write-Host "Detected | $($x.Name) | $($x.Version) | $($x.Key)" }
        if ($apps.Count -gt 1 -or $wrappers.Count -gt 1) { throw 'Multiple installations' }
        if ([IO.File]::Exists($ticket)) {
            $saved = [IO.File]::ReadAllText($ticket) | ConvertFrom-Json
            if ($saved.PC -ne $pc -or $saved.Role -notin 'Host','Full' -or $saved.Bits -notin 32,64 -or
                $saved.Token -notmatch '^[a-f0-9]{32}$' -or $saved.Hash -notmatch '^[a-f0-9]{64}$') {
                throw 'Invalid pending plan'
            }
            foreach ($x in $items) { if ($x.Key -notin $saved.Keys) { throw 'Installation changed since staging' } }
            $role = $saved.Role
            $bits = [int]$saved.Bits
            $old = [version]$saved.Old
            $prior = "$pf\TV10-$($saved.Token)"
            Check-Path $prior
        } else {
            if (!$items.Count) { Write-Host "[$pc] NO_INSTALL | No pending plan"; return }
            $source = if ($apps.Count) { $apps[0] } else { $wrappers[0] }
            $role = $source.Role
            $bits = $source.Bits
            $old = [version](([version]$source.Version).ToString(3))
        }
        $dir = if ($bits -eq 32) { "$pf32\TeamViewer" } else { "$pf\TeamViewer" }
        $other = if ($bits -eq 32) { "$pf\TeamViewer" } else { "$pf32\TeamViewer" }
        $exe = "$dir\TeamViewer.exe"
        $serviceFile = "$dir\TeamViewer_Service.exe"
        foreach ($x in $items) {
            if ($x.Role -ne $role -or $x.Bits -ne $bits) { throw 'Mixed editions or architectures' }
            if (!$x.Wrap -and $x.Folder -and $x.Folder.TrimEnd('\') -ne $dir) { throw 'Custom installation path' }
            $v = [version](([version]$x.Version).ToString(3))
            if ($v -gt $old) { $old = $v }
        }
        Check-Layout
        if ([IO.File]::Exists($exe)) {
            $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
            try {
                $reader.BaseStream.Position = 60
                $reader.BaseStream.Position = $reader.ReadUInt32()
                $machine = if ($bits -eq 32) { 332 } else { 34404 }
                if ($reader.ReadUInt32() -ne 17744 -or $reader.ReadUInt16() -ne $machine) {
                    throw 'Client architecture mismatch'
                }
            } finally { $reader.Dispose() }
        }
        $needService = $role -eq 'Host' -or [bool](Get-ServiceTV) -or [bool]$saved.Service
        $family = @{
            Host32='{150798A5-21DE-431E-BDC7-A822769BE9A2}'
            Host64='{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
            Full32='{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
            Full64='{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }["$role$bits"]
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $plan = @($wrappers) + @($apps)
        $ids = [string[]]@($plan | Where-Object { $_.Id } | ForEach-Object { $_.Id })
        $manual = @()
        $hashes = @{}
        foreach ($x in $plan) {
            try { $hashes[$x.Key] = Check-Product $x }
            catch { $manual += $_.Exception.GetBaseException().Message }
        }
        if (Test-Path -LiteralPath "$dir\uninstall.exe") { $manual += 'EXE uninstaller present' }
        if (!$wrappers.Count -and (Test-Path -LiteralPath "$dir\tvca.dll")) { $manual += 'Legacy DLL remains' }
        if (!$apps.Count -and ((Get-ServiceTV) -or [IO.File]::Exists($exe) -or [IO.File]::Exists($serviceFile))) {
            $manual += 'Client files or service still present'
        }
        if ($saved) {
            foreach ($id in $saved.Ids) {
                if ($id -notin $ids -and (Get-State $id) -ne -1) { $manual += "MSI still registered $id" }
            }
        }
        if (([IO.DriveInfo]::new([IO.Path]::GetPathRoot($pf))).AvailableFreeSpace -lt 1GB) { throw 'Low disk space' }
        $token = [guid]::NewGuid().ToString('N')
        $work = (New-Item -ItemType Directory -Path $pf -Name "TV10-$token").FullName
        [Net.ServicePointManager]::SecurityProtocol = $tls -bor [Net.SecurityProtocolType]::Tls12
        $part = if ($role -eq 'Host') { '_Host' } else { '' }
        $suffix = if ($bits -eq 64) { '_x64' } else { '' }
        $ref = "$work\reference.exe"
        Get-VendorFile "TeamViewer${part}_Setup$suffix.exe" $ref
        Check-Signer $ref
        $latest = Get-FileRelease $ref
        Write-Host "[$pc] $role $bits-bit | Installed baseline $old | Vendor $latest"
        if ($latest -lt [version]'15.85.6' -or $old -gt $latest -or
            (Get-FileRelease $exe) -gt $latest -or (Get-FileRelease $serviceFile) -gt $latest) {
            throw 'Downgrade blocked'
        }
        $leaf = "TeamViewer_$role.msi"
        $media = "$work\$leaf"
        if ($saved -and $saved.Release -eq "$latest" -and [IO.File]::Exists("$prior\$leaf")) {
            Check-Path "$prior\$leaf"
            [IO.File]::Copy("$prior\$leaf",$media)
            if ((Get-FileHash -LiteralPath $media).Hash -ne $saved.Hash) { throw 'Saved package changed' }
        } else {
            $zip = "$work\bundle.zip"
            Get-VendorFile "version_$($latest.Major)x/TeamViewer_MSI$bits.zip" $zip
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $z = [IO.Compression.ZipFile]::OpenRead($zip)
            try {
                $e = @($z.Entries | Where-Object { $_.Name -eq $leaf })
                if ($e.Count -ne 1 -or $e[0].Length -lt 1MB -or $e[0].Length -gt 512MB) { throw 'Invalid ZIP' }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$media)
            } finally { $z.Dispose() }
        }
        $new = Read-Package $media New
        if ($new.UpgradeCode -ne $family -or ([version]$new.ProductVersion).ToString(3) -ne "$latest") {
            throw 'MSI edition or release mismatch'
        }
        Write-Host "[$pc] VERIFIED MEDIA | $leaf | $latest"
        $now = @(Get-Apps | Sort-Object Key)
        if (($items | ConvertTo-Json -Compress) -ne ($now | ConvertTo-Json -Compress)) { throw 'Inventory changed' }
        Check-Windows
        Check-Layout
        Initialize-TVMsi
        if ($manual.Count) {
            if (!$saved) {
                $record = @{
                    PC=$pc; Role=$role; Bits=$bits; Old="$old"; Release="$latest"
                    Token=$token; Hash=$new.Hash; Service=$needService; Ids=$ids
                    Keys=@($items | ForEach-Object { $_.Key })
                }
                [IO.File]::WriteAllText("$work\plan.tmp",($record | ConvertTo-Json -Compress))
                [IO.File]::Move("$work\plan.tmp",$ticket)
                $keep = $true
                foreach ($file in 'bundle.zip','reference.exe') {
                    try { [IO.File]::Delete("$work\$file") } catch { Write-Warning "Retained $file" }
                }
            }
            Write-Warning "[$pc] MANUAL_REQUIRED | $($manual -join ' | ')"
            Write-Host "No uninstall attempted. Rerun after separate removal. Plan | $ticket"
            return
        }
        if ($new.ProductCode -notin $ids -and (Get-State $new.ProductCode) -ne -1) {
            throw 'Target already registered outside plan'
        }
        foreach ($x in $plan) {
            if ((Check-Product $x) -ne $hashes[$x.Key]) { throw 'Registered package changed' }
        }
        if ((Get-FileHash -LiteralPath $media -Algorithm SHA256).Hash -ne $new.Hash) { throw 'Media changed' }
        $required = if ($needService) { $serviceFile } else { '' }
        if ((Get-FileRelease $exe) -gt $latest -or (Get-FileRelease $serviceFile) -gt $latest) { throw 'Client changed' }
        if ((Test-Path -LiteralPath "$dir\uninstall.exe") -or
            (!$wrappers.Count -and (Test-Path -LiteralPath "$dir\tvca.dll"))) { throw 'Layout changed' }
        $keep = $true
        Write-Host "[$pc] CLEAN | Removing $($ids.Count) MSI products | Installing $leaf"
        [DattoTv10Msi]::Clean($ids,$media,"$work\msi.log",$new.ProductCode,$exe,$required,"$latest")
        foreach ($id in $ids) {
            if ($id -ne $new.ProductCode -and (Get-State $id) -ne -1) { throw "Old MSI remains | $id" }
        }
        for ($i=0; $i -lt 30; $i++) {
            $svc = Get-ServiceTV
            if (!$svc -and !$needService) { break }
            if ($svc.State -eq 'Running' -and (Get-FileRelease $serviceFile) -eq $latest) { break }
            Start-Sleep -Seconds 2
        }
        Check-Layout
        $after = @(Get-Apps)
        if ($i -eq 30 -or $after.Count -ne 1 -or $after[0].Id -ne $new.ProductCode -or $after[0].Wrap -or
            $after[0].Bits -ne $bits -or $after[0].Role -ne $role -or (Get-FileRelease $exe) -ne $latest -or
            (Get-State $new.ProductCode) -ne 5 -or (Get-Info $new.ProductCode PackageCode) -ne $new.Code -or
            [IO.File]::Exists("$dir\tvca.dll") -or [IO.File]::Exists("$dir\uninstall.exe")) {
            throw 'Post-install verification failed'
        }
        if ($svc) {
            $proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($svc.ProcessId)"
            if ($proc.ExecutablePath -ne $serviceFile) { throw 'Service process mismatch' }
        }
        if ($saved) { [IO.File]::Delete($ticket); Clear-Stage $prior }
        $keep = $false
        Write-Host "[$pc] CLEAN_OK | $role $bits-bit | $latest | Assignment not checked"
    } catch {
        $msg = $_.Exception.GetBaseException().Message
        if ($msg -match 'MSI=3010\b') { Write-Warning 'Reboot required by MSI. No restart requested by script.' }
        if ($msg -match 'MSI=1641\b') { Write-Warning 'CRITICAL - Installer reports restart already initiated' }
        throw "[$pc] FAILED | $msg"
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $tls
        if ($wi) { Release-Com $wi }
        if ($work) {
            if ($keep) { Write-Host "Retained | $work" } else { Clear-Stage $work }
        }
        if ($locked) { $mx.ReleaseMutex() }
        if ($mx) { $mx.Dispose() }
    }
}
