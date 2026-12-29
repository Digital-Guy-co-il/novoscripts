& {
    $ErrorActionPreference = 'Stop'

    $id = '{16F2E3D9-B5E0-4462-9928-15852CD8D923}'

    $pf = ${env:ProgramFiles(x86)}

    if (!$pf) { $pf = $env:ProgramFiles }

    $tv = "$pf\TeamViewer"

    Write-Host "Computer | $env:COMPUTERNAME"

    foreach ($f in @(
        'TeamViewer.exe'
        'TeamViewer_Service.exe'
        'tvca.dll'
        'uninstall.exe'
        'Update\update.msi'
    )) {
        $p = "$tv\$f"

        if ([IO.File]::Exists($p)) {
            $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($p).FileVersion
            Write-Host "$f | Present | $v"
        } else {
            Write-Host "$f | Missing"
        }
    }

    function Release-TVCom($o) {
        if ($null -ne $o) {
            $null = [Runtime.InteropServices.Marshal]::FinalReleaseComObject($o)
        }
    }

    function Read-TVField($i,$kind='StringData') {
        $row.GetType().InvokeMember(
            $kind,'GetProperty',$null,$row,@($i)
        )
    }

    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $null

    try {
        $type = $wi.GetType()

        $state = $type.InvokeMember(
            'ProductState','GetProperty',$null,$wi,@($id)
        )

        Write-Host "Wrapper state | $state"

        if ($state -ne 5) { return }

        $msi = $type.InvokeMember(
            'ProductInfo','GetProperty',$null,$wi,@($id,'LocalPackage')
        )

        if (
            !$msi -or
            [IO.Path]::GetDirectoryName($msi) -ne "$env:windir\Installer" -or
            $msi -notlike '*.msi' -or
            ![IO.File]::Exists($msi)
        ) {
            throw 'Wrapper MSI unavailable in local installer cache'
        }

        Write-Host "Wrapper MSI | $msi"

        $db = $wi.OpenDatabase($msi,0)
        $actions = @{}

        foreach ($table in 'CustomAction','InstallExecuteSequence') {

            $sql = if ($table -eq 'CustomAction') {
                'SELECT `Action`,`Type`,`Source`,`Target` FROM `CustomAction`'
            } else {
                'SELECT `Action`,`Condition`,`Sequence` FROM `InstallExecuteSequence` ORDER BY `Sequence`'
            }

            $view = $db.OpenView($sql)

            try {
                $null = $view.Execute()

                while ($null -ne ($row = $view.Fetch())) {

                    try {
                        $name = Read-TVField 1

                        if ($table -eq 'CustomAction') {

                            $flags = Read-TVField 2 IntegerData
                            $src = Read-TVField 3

                            $entry = if (($flags -band 63) -in 1,17) {
                                Read-TVField 4
                            } else {
                                ''
                            }

                            $actions[$name] = "Type=$flags | Source=$src | DLL entry=$entry"

                        } elseif (
                            $actions.ContainsKey($name) -or
                            $name -in 'ForceReboot','ScheduleReboot'
                        ) {

                            $condition = Read-TVField 2
                            $seq = Read-TVField 3 IntegerData

                            Write-Host "$seq | $name | $($actions[$name]) | Condition=$condition"
                        }

                    } finally {
                        Release-TVCom $row
                    }
                }

            } finally {
                try {
                    $null = $view.Close()
                } finally {
                    Release-TVCom $view
                }
            }
        }

    } finally {
        Release-TVCom $db
        Release-TVCom $wi
    }
}
