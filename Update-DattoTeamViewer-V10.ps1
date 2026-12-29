& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $ForceClean = $false
    $MsiDownloadUrl = $env:TV_MSI_URL
    $CustomConfigId = $env:TV_CUSTOMCONFIGID
    $AssignmentId = $env:TV_ASSIGNMENTID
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

        $apps=@(Get-TVApps | Sort-Object ID)
        $wrap=@($apps | Where-Object { $_.Type -eq 'Wrapper' })
        $client=@($apps | Where-Object { $_.Type -ne 'Wrapper' })
        $role=if ($apps.Count) { $apps[0].Role } else { 'Host' }
        $bits=if ($apps.Count) { $apps[0].Bits } elseif ($os64) { 64 } else { 32 }
        if ($wrap.Count -gt 1 -or $client.Count -gt 1 -or @($apps | Where-Object { $_.Role -ne $role -or $_.Bits -ne $bits }).Count) { throw 'Conflicting installations' }
        $dir=if ($bits -eq 64) { "$pf\TeamViewer" } else { "$pf32\TeamViewer" }
        $exe="$dir\TeamViewer.exe"
        $svc="$dir\TeamViewer_Service.exe"
        $dll="$dir\tvca.dll"
        $old=Get-TVVersion $exe
        $service=Get-Service -Name TeamViewer -ErrorAction SilentlyContinue
        $needSvc=($role -eq 'Host' -or [bool]$service)
        foreach ($folder in @("$pf\TeamViewer","$pf32\TeamViewer")) {
            if (![IO.Directory]::Exists($folder)) { continue }
            if ([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected installation directory' }
            if ($folder -ne $dir -and [IO.File]::Exists("$folder\TeamViewer.exe")) { throw 'Second client found' }
        }
        if (!$apps.Count -and ($service -or $old.Major -or [IO.File]::Exists($svc))) { throw 'Unregistered client. Cannot infer edition.' }
        if ($client.Count -and $client[0].Type -eq 'EXE' -and !$old.Major) { throw 'Unknown EXE location' }

        [Net.ServicePointManager]::SecurityProtocol=$savedTLS -bor [Net.SecurityProtocolType]::Tls12
        $work=(New-Item -ItemType Directory -Path $pf -Name "TV-Setup-$([guid]::NewGuid().ToString('N'))").FullName
        $url='https://download.teamviewer.com/download'
        $part=if ($role -eq 'Host') { '_Host' } else { '' }
        $suffix=if ($bits -eq 64) { '_x64' } else { '' }
        $ref="$work\version.exe"
        Write-Host "[$pc] Checking latest $role $bits-bit | Installed $old | $($apps.Type -join '+')"
        Get-TVDownload "$url/TeamViewer${part}_Setup$suffix.exe" $ref
        Assert-TVSigner $ref
        $latest=Get-TVVersion $ref
        if (!$latest.Major) { throw 'Cannot verify current release' }
        Write-Host "[$pc] Installed $old | Vendor $latest"
        if ($old -gt $latest -or (Get-TVVersion $svc) -gt $latest) { throw 'Downgrade blocked' }
        foreach ($a in $apps) {
            if ((Convert-TVVersion $a.Version) -gt $latest) { throw 'Newer version registered' }
        }
        if (!$ForceClean -and !$wrap.Count -and $client.Count -eq 1 -and (Convert-TVVersion $client[0].Version) -eq $latest -and (Test-TVHealth) -and ![IO.File]::Exists($dll)) {
            Assert-TVSigner $exe
            if ($service) { Assert-TVSigner $svc }
            Write-Host "[$pc] UP TO DATE | $role $bits-bit | $latest"
            return
        }
        $family=@{
            Host32='{150798A5-21DE-431E-BDC7-A822769BE9A2}'
            Host64='{82861EC3-25E9-4152-AAA0-BFB2467B60B7}'
            Full32='{98A72954-BC0F-11E8-9CC6-3F794D8C2BDE}'
            Full64='{F0C19578-BC20-4F79-B2C3-EA824DE91F34}'
        }["$role$bits"]
        $wi=New-Object -ComObject WindowsInstaller.Installer
        foreach ($a in $apps) {
            if ($a.Type -eq 'EXE') { continue }
            if ((Get-TVMsiState $a.ID) -ne 5) { throw 'MSI registration invalid' }
            $cache=Get-TVInfo $a.ID 'LocalPackage'
            $meta=Get-TVPackage $cache
            if ($meta.ProductCode -ne $a.ID) { throw 'MSI mismatch' }
            if ($a.Type -eq 'Wrapper') {
                if ($meta.ProductName -notmatch '^TeamViewer.*\(MSI Wrapper\)$') { throw 'Unknown wrapper' }
                $legacy=$cache
            } elseif ($meta.UpgradeCode -ne $family) { throw 'Installed MSI edition mismatch' }
        }
        $leaf="TeamViewer_$role.msi"
        $msi="$work\$leaf"
        if ($MsiDownloadUrl -and $role -eq 'Host') {
            Get-TVDownload $MsiDownloadUrl $msi
        } else {
            $zip="$work\package.zip"
            Get-TVDownload "$url/version_$($latest.Major)x/TeamViewer_MSI$bits.zip" $zip
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $z=[IO.Compression.ZipFile]::OpenRead($zip)
            try {
                $e=@($z.Entries | Where-Object { $_.Name -eq $leaf })
                if ($e.Count -ne 1 -or $e[0].Length -lt 1MB -or $e[0].Length -gt 512MB) { throw 'Invalid ZIP' }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($e[0],$msi)
            } finally { $z.Dispose() }
        }
        $new=Get-TVPackage $msi
        if ($new.UpgradeCode -ne $family -or (Convert-TVVersion $new.ProductVersion) -ne $latest) { throw "MSI mismatch | $($new.ProductVersion) | Expected $role $bits-bit $latest" }
        $hash=(Get-FileHash -LiteralPath $msi).Hash
        $install="/i `"$msi`" ALLUSERS=1"
        if ($needSvc) { $install+=' STARTWITHWINDOWS=1' }
        foreach ($value in $CustomConfigId,$AssignmentId) {
            if ($value -and $value -notmatch '^[A-Za-z0-9_.+/=-]+$') { throw 'Invalid deployment ID' }
        }
        if ($CustomConfigId -and $role -eq 'Host') { $install+=" CUSTOMCONFIGID=$CustomConfigId" }
        if ($AssignmentId) { $install+=" ASSIGNMENTID=$AssignmentId" }
        $now=@(Get-TVApps | Sort-Object ID)
        if (($now | ConvertTo-Json -Compress) -ne ($apps | ConvertTo-Json -Compress) -or (Get-TVVersion $exe) -ne $old) { throw 'Installation changed' }
        if ($state.OneE -or (Get-Service -Name '1EClient','1E Client' -ErrorAction SilentlyContinue)) { throw '1E Client detected' }
        Write-Host "[$pc] VERIFIED MEDIA | $leaf | $latest"
        $keep=$true
        if ($wrap.Count) {
            $wid=$wrap[0].ID
            if (![IO.File]::Exists($dll)) {
                $source=Get-TVLegacyDll $legacy $wid
                $dllHash=(Get-FileHash -LiteralPath $source).Hash
                $null=[IO.Directory]::CreateDirectory($dir)
                if ([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected directory' }
                [IO.File]::Copy($source,$dll,$false)
                $copied=$true
                if ((Get-FileHash -LiteralPath $dll).Hash -ne $dllHash) { throw 'DLL mismatch' }
            } else {
                try { Assert-TVSigner $dll }
                catch {
                    $source=Get-TVLegacyDll $legacy $wid
                    if ((Get-FileHash -LiteralPath $dll).Hash -ne (Get-FileHash -LiteralPath $source).Hash) { throw 'Unexpected tvca.dll' }
                }
            }
            $recover=$true
            Invoke-TVMsi 'RemoveWrapper' "/x $wid"
            if ((Get-TVMsiState $wid) -ne -1) { throw 'Wrapper still registered' }
            if ($copied -and [IO.File]::Exists($dll) -and (Get-FileHash -LiteralPath $dll).Hash -eq $dllHash) { [IO.File]::Delete($dll) }
            $copied=$false
        }
        $left=@(Get-TVApps)
        if ($left.Count -gt 1) { throw 'Multiple clients remain' }
        if ($left.Count -and $left[0].Type -eq 'EXE') {
            if (!$client.Count -or $client[0].Type -ne 'EXE' -or $left[0].Role -ne $role -or $left[0].Bits -ne $bits) { throw 'Unexpected EXE' }
            $recover=$true
            Invoke-TVMsi 'MigrateEXE' $install
            Confirm-TVInstall
            if (!$ForceClean -or $state.Pending) {
                $keep=$state.Pending
                Write-Host "[$pc] VERIFIED MIGRATION | $latest | RebootRequired=$($state.Pending)"
                return
            }
            $left=@(Get-TVApps)
        }
        if ($left.Count) {
            $id=$left[0].ID
            if ($left.Count -ne 1 -or $left[0].Type -ne 'MSI' -or ($id -ne $new.ProductCode -and $id -notin @($client.ID))) { throw 'Unexpected client' }
            if ((Get-TVMsiState $id) -ne 5) { throw 'MSI registration changed' }
            $recover=$true
            Invoke-TVMsi 'RemoveClient' "/x $id"
            if ((Get-TVMsiState $id) -ne -1) { throw 'Client still registered' }
        }
        if (@(Get-TVApps).Count) { throw 'Removal incomplete' }
        $recover=$true
        Invoke-TVMsi 'Install' $install
        Confirm-TVInstall
        $keep=$state.Pending
        Write-Host "[$pc] VERIFIED | $role $bits-bit | $latest | RebootRequired=$($state.Pending)"
    } catch {
        $failure=$_.Exception.Message
        if ($recover -and !$state.Critical) {
            try {
                Start-Sleep -Seconds 5
                if (@(Get-TVApps).Count -eq 0 -and (Get-TVMsiState $new.ProductCode) -eq -1) {
                    Write-Warning "$failure | Retrying installation once"
                    Invoke-TVMsi 'Recovery' $install
                    Confirm-TVInstall
                    Write-Host "[$pc] RECOVERED | $latest"
                    return
                }
            } catch { Write-Warning $_.Exception.Message }
        }
        throw "[$pc] FAILED | $failure"
    } finally {
        if ($copied) {
            try {
                if ([IO.File]::Exists($dll) -and (Get-FileHash -LiteralPath $dll).Hash -eq $dllHash) { [IO.File]::Delete($dll) }
            } catch { Write-Warning "Check $dll" }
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
