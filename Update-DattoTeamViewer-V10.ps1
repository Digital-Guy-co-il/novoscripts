& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $ForceClean = $false
    $pc = $env:COMPUTERNAME
    $os64 = [Environment]::Is64BitOperatingSystem
    $pf = if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles }
    $pf32 = if ($os64) { ${env:ProgramFiles(x86)} } else { $pf }
    $views = @('Registry32')
    if ($os64) { $views = @('Registry64','Registry32') }
    $cv = 'SOFTWARE\Microsoft\Windows\CurrentVersion'
    $user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrator or SYSTEM required' }

    function Get-TVApps {
        foreach ($view in $views) {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
            $root = $base.OpenSubKey("$cv\Uninstall")
            try {
                if (!$root) { throw "Cannot read $view" }
                foreach ($id in $root.GetSubKeyNames()) {
                    $key = $root.OpenSubKey($id)
                    if (!$key) { continue }
                    try {
                        $name = ([string]$key.GetValue('DisplayName')).Trim()
                        if ($name -match '^1E\s*Client\b') { $state.OneE=$true }
                        if ($name -notmatch '^TeamViewer\b') { continue }
                        if ($name -notmatch '^TeamViewer( \d+)?( Host| Full( Client)?| Remote)?( \((MSI Wrapper|32-bit|64-bit|x86|x64)\))?$') { throw "Other component | $name" }
                        $type = 'EXE'
                        if ($key.GetValue('WindowsInstaller') -eq 1) {
                            if ($id -ne ([guid]$id).ToString('B')) { throw 'Invalid MSI ID' }
                            $type = if ($name -match 'MSI Wrapper') { 'Wrapper' } else { 'MSI' }
                        } elseif ($id -ne 'TeamViewer' -or $name -match 'Wrapper') { throw "Unknown registration | $name" }
                        [pscustomobject]@{
                            ID=$id; Type=$type; Version=[string]$key.GetValue('DisplayVersion')
                            Role=if ($name -match '\bHost\b') { 'Host' } else { 'Full' }
                            Bits=if ($view -eq 'Registry64') { 64 } else { 32 }
                        }
                    } finally { $key.Dispose() }
                }
            } finally { if ($root) { $root.Dispose() }; $base.Dispose() }
        }
    }
    function Get-TVVersion($file) {
        if (![IO.File]::Exists($file)) { return [version]'0.0.0.0' }
        $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        [version]::new($v.FileMajorPart,$v.FileMinorPart,$v.FileBuildPart,$v.FilePrivatePart)
    }
    function Convert-TVVersion([version]$v) {
        [version]::new($v.Major,$v.Minor,$v.Build,[Math]::Max(0,$v.Revision))
    }
    function Assert-TVSigner($file) {
        $s = Get-AuthenticodeSignature -LiteralPath $file
        if ($s.Status -ne 'Valid' -or $s.SignerCertificate.GetNameInfo('SimpleName',$false) -notin 'TeamViewer Germany GmbH','TeamViewer GmbH') { throw "Invalid signature | $file" }
    }
    function Get-TVDownload([uri]$url,$file) {
        if (!$url.IsAbsoluteUri -or $url.Scheme -ne 'https') { throw 'HTTPS required' }
        Invoke-WebRequest -Uri $url -UseBasicParsing -OutFile $file -TimeoutSec 300 -Headers @{'Cache-Control'='no-cache';Pragma='no-cache'} -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
    }
    function Close-TVCom($obj) {
        if ($null -ne $obj) { $null=[Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) }
    }
    function Read-TVRows($sql,$count) {
        $q=$db.OpenView($sql)
        try {
            $null=$q.Execute()
            while ($r=$q.Fetch()) {
                try {
                    $fields=foreach ($i in 1..$count) { [string]$r.GetType().InvokeMember('StringData','GetProperty',$null,$r,@($i)) }
                    ,@($fields)
                } finally { Close-TVCom $r }
            }
        } finally { try { $null=$q.Close() } finally { Close-TVCom $q } }
    }
    function Get-TVPackage($path) {
        Assert-TVSigner $path
        $db=$wi.OpenDatabase($path,0)
        $data=@{}
        try {
            foreach ($row in @(Read-TVRows 'SELECT `Property`,`Value` FROM `Property`' 2)) { $data[$row[0]]=$row[1] }
            if ($data.REBOOT -and $data.REBOOT -cne 'ReallySuppress') { throw 'MSI reboot override' }
            foreach ($row in @(Read-TVRows 'SELECT `Type`,`Source`,`Target` FROM `CustomAction`' 3)) {
                if (([int]$row[0] -band 63) -eq 51 -and $row[1] -eq 'REBOOT' -and $row[2] -cne 'ReallySuppress') { throw 'Unsafe REBOOT action' }
                if ($row[2] -match '\b(shutdown\.exe|Restart-Computer|InitiateSystemShutdown\w*|ExitWindowsEx)\b') { throw 'Restart command in MSI' }
            }
            if (!$data.ProductCode -or $data.ProductCode -ne ([guid]$data.ProductCode).ToString('B')) { throw 'Invalid MSI' }
            return $data
        } finally { Close-TVCom $db }
    }
    function Get-TVMsiState($id) {
        $wi.GetType().InvokeMember('ProductState','GetProperty',$null,$wi,@($id))
    }
    function Get-TVInfo($id,$attr) {
        $wi.GetType().InvokeMember('ProductInfo','GetProperty',$null,$wi,@($id,$attr))
    }
    function Invoke-TVMsi($tag,$cmd) {
        if ($state.OneE -or (Get-Service -Name '1EClient','1E Client' -ErrorAction SilentlyContinue)) { throw '1E Client detected' }
        if ((Get-FileHash -LiteralPath $msi).Hash -ne $hash) { throw 'MSI changed' }
        $line="$cmd /qn /norestart REBOOT=ReallySuppress /L*v `"$work\$tag.log`""
        $pi=[Diagnostics.ProcessStartInfo]::new("$env:windir\System32\msiexec.exe",$line)
        $pi.UseShellExecute=$false
        $pi.WorkingDirectory=$work
        $p=[Diagnostics.Process]::Start($pi)
        try { $p.WaitForExit(); $rc=$p.ExitCode } finally { $p.Dispose() }
        Write-Host "[$pc] $tag | $rc"
        if ($rc -eq 1641) { $state.Critical=$true; throw 'CRITICAL | Installer reported restart initiated' }
        if ($rc -eq 3010) { $state.Pending=$true; Write-Warning '3010 | Restart required. No restart requested.'; return }
        if ($rc -ne 0) { throw "$tag failed | $rc | $work\$tag.log" }
    }
    function Get-TVLegacyDll($cache,$id) {
        $si=$wi.GetType().InvokeMember('SummaryInformation','GetProperty',$null,$wi,@($cache,0))
        try { $pkg=$si.GetType().InvokeMember('Property','GetProperty',$null,$si,@(9)) }
        finally { Close-TVCom $si }
        if (!$pkg -or $pkg -ne (Get-TVInfo $id 'PackageCode')) { throw 'Wrapper package mismatch' }
        $db=$wi.OpenDatabase($cache,0)
        $cab="$work\legacy.cab"
        try {
            $f=@(Read-TVRows 'SELECT `File`,`FileName`,`FileSize`,`Sequence` FROM `File`' 4 | Where-Object { $_[1] -match '(^|\|)tvca\.dll$' })
            if ($f.Count -ne 1 -or $f[0][0] -notmatch '^[A-Za-z_][A-Za-z0-9_.]{0,71}$') { throw 'Unknown wrapper DLL' }
            $key,$name,$size,$seq=$f[0]
            $media=@(Read-TVRows 'SELECT `LastSequence`,`Cabinet`,`DiskId` FROM `Media` ORDER BY `DiskId`' 3 | Where-Object { [int]$_[0] -ge [int]$seq })
            if (!$media.Count -or $media[0][1] -notmatch '^#([A-Za-z0-9_.-]+)$') { throw 'No embedded wrapper media' }
            $stream=$Matches[1]
            $q=$db.OpenView("SELECT ``Data`` FROM ``_Streams`` WHERE ``Name``='$stream'")
            try {
                $null=$q.Execute()
                $r=$q.Fetch()
                if (!$r) { throw 'Missing cabinet' }
                try {
                    $out=[IO.File]::Create($cab)
                    try {
                        $enc=[Text.Encoding]::GetEncoding(28591)
                        while ($true) {
                            $chunk=[string]$r.ReadStream(1,16384,1)
                            if (!$chunk.Length) { break }
                            $bytes=$enc.GetBytes($chunk)
                            $out.Write($bytes,0,$bytes.Length)
                            if ($out.Length -gt 512MB) { throw 'Invalid cabinet' }
                        }
                    } finally { $out.Dispose() }
                } finally { Close-TVCom $r }
            } finally { try { $null=$q.Close() } finally { Close-TVCom $q } }
        } finally { Close-TVCom $db }
        $null=& "$env:windir\System32\expand.exe" $cab "-F:$key" $work
        $file="$work\$key"
        if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $file).Length -ne [long]$size) { throw 'DLL extraction failed' }
        return $file
    }
    function Test-TVHealth {
        if ((Get-TVVersion $exe) -ne $latest) { return $false }
        $s=Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
        if (!$s) { return !$needSvc }
        return ($s.Status -eq 'Running' -and (Get-TVVersion $svc) -eq $latest)
    }
    function Confirm-TVInstall {
        for ($i=0; $i -lt 30; $i++) {
            if ($needSvc -and $i -eq 3 -and (Get-TVVersion $svc) -eq $latest) {
                $s=Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
                if ($s.Status -eq 'Stopped') { Assert-TVSigner $svc; Start-Service -Name TeamViewer }
            }
            if (Test-TVHealth) {
                $a=@(Get-TVApps)
                if ($a.Count -eq 1 -and $a[0].Type -eq 'MSI' -and $a[0].ID -eq $new.ProductCode -and
                    (Get-TVMsiState $new.ProductCode) -eq 5 -and (Convert-TVVersion $a[0].Version) -eq $latest -and
                    ![IO.File]::Exists($dll) -and ![IO.File]::Exists("$dir\uninstall.exe")) {
                    Assert-TVSigner $exe
                    if ([IO.File]::Exists($svc)) { Assert-TVSigner $svc }
                    return
                }
            }
            Start-Sleep -Seconds 2
        }
        throw "Verification failed | Expected $latest | Found $(Get-TVVersion $exe)"
    }
    $state=@{OneE=$false;Pending=$false;Critical=$false}
    $savedTLS=[Net.ServicePointManager]::SecurityProtocol
    $mutex=[Threading.Mutex]::new($false,'Global\Datto-TeamViewer-Local-Upgrade')
    $locked=$keep=$copied=$recover=$false
    $wi=$work=$null
    try {
        try { $locked=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked=$true }
        if (!$locked) { throw 'Another update is running' }
        $reg=[Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$views[0])
        try {
            foreach ($key in "$cv\Installer\InProgress","$cv\Component Based Servicing\RebootInProgress","$cv\Component Based Servicing\RebootPending","$cv\WindowsUpdate\Auto Update\RebootRequired") {
                $k=$reg.OpenSubKey($key)
                if ($k) {
                    $k.Dispose()
                    if ($key -like '*InProgress') { throw 'Windows maintenance in progress' }
                    Write-Warning "[$pc] Reboot pending. Continuing."
                }
            }
            $k=$reg.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
            if ($k) {
                try { if ($k.GetValue('PendingFileRenameOperations')) { Write-Warning 'Pending file changes. Continuing.' } }
                finally { $k.Dispose() }
            }
        } finally { $reg.Dispose() }

        $arch=if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        if (!$os64 -or $arch -ne 'AMD64') { throw 'Full x64 requires x64 Windows. No changes.' }
        $apps=@(Get-TVApps | Sort-Object ID)
        $wrap=@($apps | Where-Object { $_.Type -eq 'Wrapper' })
        $client=@($apps | Where-Object { $_.Type -ne 'Wrapper' })
        $full=@($client | Where-Object { $_.Type -eq 'EXE' -and $_.Role -eq 'Full' -and $_.Bits -eq 64 -and $_.ID -eq 'TeamViewer' })
        $hosts=@($client | Where-Object { $_.Type -eq 'MSI' -and $_.Role -eq 'Host' -and $_.Bits -eq 32 })
        $dual=(!$wrap.Count -and $client.Count -eq 2 -and $full.Count -eq 1 -and $hosts.Count -eq 1)
        if ($wrap.Count -gt 1 -or ($client.Count -gt 1 -and !$dual)) { throw "Conflicting registrations | $($apps.ID -join ', ')" }
        $dir="$pf\TeamViewer"
        $dir32="$pf32\TeamViewer"
        $exe="$dir\TeamViewer.exe"
        $svc="$dir\TeamViewer_Service.exe"
        $dll="$dir\tvca.dll"
        $service=Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
        $needSvc=[bool]$service
        $current=if ($client.Count) { $client[0] } elseif ($wrap.Count) { $wrap[0] } else { $null }
        if ($dual) { $current=$full[0] }
        $oldDir=if ($current -and $current.Bits -eq 32) { $dir32 } else { $dir }
        $old=Get-TVVersion "$oldDir\TeamViewer.exe"
        foreach ($folder in $dir,$dir32) {
            if (![IO.Directory]::Exists($folder)) { continue }
            if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected folder' }
            if (!$dual -and $folder -ne $oldDir -and [IO.File]::Exists("$folder\TeamViewer.exe")) { throw 'Second client detected' }
        }
        if (!$apps.Count -and ($service -or $old.Major)) { throw 'Unregistered client' }
        if ($client.Count -and $client[0].Type -eq 'EXE' -and !$old.Major) { throw 'Unknown EXE path' }
        foreach ($a in $apps) { Write-Host "[$pc] Found $($a.Role) $($a.Bits)-bit | $($a.Type) | $($a.Version)" }

        function Test-TVRunning($path) {
            $s=Get-CimInstance -ClassName Win32_Service -Filter "Name='TeamViewer'"
            if (!$s -or $s.State -ne 'Running' -or !$s.ProcessId) { return $false }
            if ($dual -and $path -eq $svc -and $s.StartMode -ne 'Auto') { return $false }
            if ($s.PathName.Trim() -notmatch ('^"?' + [regex]::Escape($path) + '"?(\s|$)')) { return $false }
            $p=Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($s.ProcessId)"
            return ($p.ExecutablePath -eq $path)
        }
        function Assert-TVDual {
            if (!(Test-TVRunning "$dir32\TeamViewer_Service.exe")) { throw 'Expected running Host x86 service' }
            foreach ($item in $full[0],$hosts[0]) {
                $folder=if ($item.Bits -eq 64) { $dir } else { $dir32 }
                foreach ($leaf in 'TeamViewer.exe','TeamViewer_Service.exe') {
                    $file="$folder\$leaf"
                    if ((Get-TVVersion $file) -ne (Convert-TVVersion $item.Version)) { throw "Version mismatch | $file" }
                    Assert-TVSigner $file
                }
            }
            if (![IO.File]::Exists("$dir\uninstall.exe")) { throw 'Incomplete EXE registration' }
        }
        if ($dual) { Assert-TVDual }
        [Net.ServicePointManager]::SecurityProtocol=$savedTLS -bor [Net.SecurityProtocolType]::Tls12
        $work=(New-Item -ItemType Directory -Path $pf -Name "TV-Setup-$([guid]::NewGuid().ToString('N'))").FullName
        $url='https://download.teamviewer.com/download'
        $ref="$work\TeamViewer_Setup_x64.exe"
        Get-TVDownload "$url/TeamViewer_Setup_x64.exe" $ref
        Assert-TVSigner $ref
        $latest=Get-TVVersion $ref
        if (!$latest.Major) { throw 'Cannot verify release' }
        Write-Host "[$pc] TARGET | Full Client x64 | $latest"
        if ($old -gt $latest -or (Get-TVVersion "$oldDir\TeamViewer_Service.exe") -gt $latest) { throw 'Downgrade blocked' }
        foreach ($a in $apps) {
            if ((Convert-TVVersion $a.Version) -gt $latest) { throw 'Newer version registered' }
        }
        function Test-TVFull64 {
            $a=@(Get-TVApps)
            if ($a.Count -ne 1 -or $a[0].Role -ne 'Full' -or $a[0].Bits -ne 64) { return $false }
            if ((Convert-TVVersion $a[0].Version) -ne $latest -or !(Test-TVHealth)) { return $false }
            if ($needSvc -and !(Test-TVRunning $svc)) { return $false }
            if ([IO.File]::Exists("$dir32\TeamViewer.exe") -or [IO.File]::Exists("$dir32\tvca.dll") -or [IO.File]::Exists($dll)) { return $false }
            $reader=[IO.BinaryReader]::new([IO.File]::OpenRead($exe))
            try {
                $reader.BaseStream.Position=60
                $reader.BaseStream.Position=$reader.ReadInt32()
                return ($reader.ReadUInt32() -eq 0x4550 -and $reader.ReadUInt16() -eq 0x8664)
            } finally { $reader.Dispose() }
        }
        $families=@{
            Host32='{150798A5-21DE-431E-BDC7-A822769BE9A2}'
            Host64='{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
            Full32='{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
            Full64='{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }
        $wi=New-Object -ComObject WindowsInstaller.Installer
        foreach ($a in $apps) {
            if ($a.Type -eq 'EXE') { continue }
            if ((Get-TVMsiState $a.ID) -ne 5) { throw 'Invalid MSI registration' }
            $cache=Get-TVInfo $a.ID 'LocalPackage'
            $meta=Get-TVPackage $cache
            if ($dual -and (Convert-TVVersion $meta.ProductVersion) -ne (Convert-TVVersion $a.Version)) { throw 'Wrong cached Host version' }
            if ($meta.ProductCode -ne $a.ID) { throw 'Wrong MSI product' }
            if ($a.Type -eq 'Wrapper') {
                if ($meta.ProductName -notmatch '^TeamViewer.*\(MSI Wrapper\)$') { throw 'Unknown wrapper' }
                $legacy=$cache
            } elseif ($meta.UpgradeCode -ne $families["$($a.Role)$($a.Bits)"]) { throw 'Installed MSI mismatch' }
        }
        if (!$ForceClean -and !$wrap.Count -and (Test-TVFull64)) {
            Assert-TVSigner $exe
            if ($service) { Assert-TVSigner $svc }
            Write-Host "[$pc] UP TO DATE | Full Client x64 | $latest"
            return
        }
        if (!$wrap.Count -and $client.Count -and $client[0].Type -eq 'EXE' -and $client[0].Bits -eq 32) {
            throw 'EXE x86 requires removal before x64. No changes.'
        }
        if ($state.OneE -or (Get-Service -Name '1EClient','1E Client' -ErrorAction SilentlyContinue)) { throw '1E Client detected' }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        function Get-TVFullMedia($dest) {
            $zip="$work\Full64.zip"
            Get-TVDownload "$url/version_$($latest.Major)x/TeamViewer_MSI64.zip" $zip
            $z=[IO.Compression.ZipFile]::OpenRead($zip)
            try {
                $e=@($z.Entries | Where-Object { $_.Name -eq 'TeamViewer_Full.msi' })
                if ($e.Count -ne 1 -or $e[0].Length -lt 1MB -or $e[0].Length -gt 512MB) { throw 'Invalid ZIP' }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$dest)
            } finally { $z.Dispose() }
            $data=Get-TVPackage $dest
            if ($data.UpgradeCode -ne $families.Full64 -or (Convert-TVVersion $data.ProductVersion) -ne $latest) { throw "Wrong Full x64 package" }
            return $data
        }
        $msi="$work\TeamViewer_Full.msi"
        $new=Get-TVFullMedia $msi
        $hash=(Get-FileHash -LiteralPath $msi).Hash
        $install="/i `"$msi`" ALLUSERS=1 STARTWITHWINDOWS=1"
        $needSvc=$true
        $now=@(Get-TVApps | Sort-Object ID)
        if (($now | ConvertTo-Json -Compress) -ne ($apps | ConvertTo-Json -Compress) -or (Get-TVVersion "$oldDir\TeamViewer.exe") -ne $old) { throw 'Installation changed' }
        Write-Host "[$pc] VERIFIED MEDIA | Full Client x64 | $latest"
        $keep=$true
        if ($dual) {
            Assert-TVDual
            $hostCode=$hosts[0].ID
            if ((Get-TVMsiState $hostCode) -ne 5) { throw 'Host registration changed' }
            Write-Host "[$pc] DUAL | Remove Host x86 | Keep Full x64 for migration"
            Invoke-TVMsi 'RemoveHost32' "/x $hostCode"
            for ($i=0; $i -lt 30; $i++) {
                $s=Get-CimInstance -ClassName Win32_Service -Filter "Name='TeamViewer'"
                $gone=(!$s -or $s.PathName -notlike "*$dir32\*")
                if ($gone -and (Get-TVMsiState $hostCode) -eq -1 -and ![IO.File]::Exists("$dir32\TeamViewer.exe") -and ![IO.File]::Exists("$dir32\TeamViewer_Service.exe")) { break }
                Start-Sleep -Seconds 1
            }
            if ($i -eq 30) { throw 'Host x86 removal incomplete' }
            $client=@($full[0])
            $recover=$true
        }
        if ($wrap.Count) {
            $wrapDir=if ($wrap[0].Bits -eq 32) { $dir32 } else { $dir }
            $wrapDll="$wrapDir\tvca.dll"
            $wid=$wrap[0].ID
            if (![IO.File]::Exists($wrapDll)) {
                $source=Get-TVLegacyDll $legacy $wid
                $dllHash=(Get-FileHash -LiteralPath $source).Hash
                $null=[IO.Directory]::CreateDirectory($wrapDir)
                if ([IO.File]::GetAttributes($wrapDir) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected directory' }
                [IO.File]::Copy($source,$wrapDll,$false)
                $copied=$true
                if ((Get-FileHash -LiteralPath $wrapDll).Hash -ne $dllHash) { throw 'DLL mismatch' }
            } else {
                try { Assert-TVSigner $wrapDll }
                catch {
                    $source=Get-TVLegacyDll $legacy $wid
                    if ((Get-FileHash -LiteralPath $wrapDll).Hash -ne (Get-FileHash -LiteralPath $source).Hash) { throw 'Unexpected tvca.dll' }
                }
            }
            $recover=$true
            Invoke-TVMsi 'RemoveWrapper' "/x $wid"
            if ((Get-TVMsiState $wid) -ne -1) { throw 'Wrapper still registered' }
            if ($copied -and [IO.File]::Exists($wrapDll) -and (Get-FileHash -LiteralPath $wrapDll).Hash -eq $dllHash) { [IO.File]::Delete($wrapDll) }
            $copied=$false
        }
        $left=@(Get-TVApps)
        if ($left.Count -gt 1) { throw 'Multiple clients remain' }
        $migrated=$false
        if ($left.Count) {
            $a=$left[0]
            if (!$client.Count -or $a.ID -ne $client[0].ID -or $a.Bits -ne $client[0].Bits -or $a.Role -ne $client[0].Role) { throw 'Client changed' }
            $recover=$true
            if ($a.Type -eq 'MSI') {
                if ((Get-TVMsiState $a.ID) -ne 5) { throw 'Invalid MSI state' }
                Invoke-TVMsi 'RemoveClient' "/x $($a.ID)"
                if ((Get-TVMsiState $a.ID) -ne -1) { throw 'Client still registered' }
            } elseif ($a.Type -eq 'EXE' -and $a.Bits -eq 64) {
                Invoke-TVMsi 'MigrateEXE' $install
                $migrated=$true
            } else { throw 'Unknown client' }
        }
        if (!$migrated) {
            if (@(Get-TVApps).Count) { throw 'Removal incomplete' }
            if ([IO.File]::Exists("$dir32\TeamViewer.exe")) { throw 'Old x86 executable still present' }
            $recover=$true
            Invoke-TVMsi 'InstallFull64' $install
        }
        Confirm-TVInstall
        if (!(Test-TVFull64)) { throw 'Full Client x64 verification failed' }
        $keep=$state.Pending
        Write-Host "[$pc] VERIFIED | Full Client x64 | $latest | RebootRequiredByMSI=$($state.Pending)"
    } catch {
        $failure=$_.Exception.Message
        if ($recover -and !$state.Critical) {
            try {
                Start-Sleep -Seconds 5
                if (![IO.File]::Exists("$dir32\TeamViewer.exe") -and @(Get-TVApps).Count -eq 0 -and (Get-TVMsiState $new.ProductCode) -eq -1) {
                    Write-Warning "$failure | Retrying installation once"
                    Invoke-TVMsi 'Recovery' $install
                    Confirm-TVInstall
                    if (!(Test-TVFull64)) { throw 'Recovery verification failed' }
                    Write-Host "[$pc] RECOVERED | Full Client x64 | $latest"
                    return
                }
            } catch { Write-Warning $_.Exception.Message }
        }
        throw "[$pc] FAILED | $failure"
    } finally {
        if ($copied) {
            try {
                if ([IO.File]::Exists($wrapDll) -and (Get-FileHash -LiteralPath $wrapDll).Hash -eq $dllHash) { [IO.File]::Delete($wrapDll) }
            } catch { Write-Warning "Check $wrapDll" }
        }
        Close-TVCom $wi
        [Net.ServicePointManager]::SecurityProtocol=$savedTLS
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
        if ($work -and $keep) { Write-Warning "Logs and media | $work" }
        elseif ($work) {
            for ($i=1; $i -le 5; $i++) {
                try {
                    if ([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected path' }
                    foreach ($file in [IO.Directory]::GetFiles($work)) { [IO.File]::Delete($file) }
                    [IO.Directory]::Delete($work,$false)
                    break
                } catch {
                    if ($i -eq 5) { Write-Warning "Cleanup pending | $work" } else { Start-Sleep -Seconds 1 }
                }
            }
        }
    }
}
