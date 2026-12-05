#==================================================
# Module-Exchange
#
# Helper functions used by the SSM Automation document that builds the
# Exchange Server SE environment with PowerShell Desired State Configuration.
# Pattern follows Module-AD.psm1 in the Active Directory Quick Start.
#==================================================

# DSC modules installed on every node. Versions are pinned on purpose.
$Script:DscModules = @(
    @{ Name = 'PSDscResources';        Version = '2.12.0.0' },
    @{ Name = 'ComputerManagementDsc'; Version = '10.0.0' },
    @{ Name = 'StorageDsc';            Version = '6.0.1' },
    @{ Name = 'FailoverClusterDsc';    Version = '2.2.0' },
    @{ Name = 'ExchangeDsc';           Version = '2.0.0' }
)

# Windows features for the Exchange SE Mailbox role on Windows Server Core.
# Source: https://learn.microsoft.com/exchange/plan-and-deploy/prerequisites
$Script:MailboxFeatures = @(
    'Server-Media-Foundation', 'NET-Framework-45-Core', 'NET-Framework-45-ASPNET',
    'NET-WCF-HTTP-Activation45', 'NET-WCF-Pipe-Activation45', 'NET-WCF-TCP-Activation45',
    'NET-WCF-TCP-PortSharing45', 'RPC-over-HTTP-proxy', 'Failover-Clustering', 'RSAT-Clustering',
    'RSAT-Clustering-CmdInterface', 'RSAT-Clustering-PowerShell', 'WAS-Process-Model',
    'Web-Asp-Net45', 'Web-Basic-Auth', 'Web-Client-Auth', 'Web-Digest-Auth', 'Web-Dir-Browsing',
    'Web-Dyn-Compression', 'Web-Http-Errors', 'Web-Http-Logging', 'Web-Http-Redirect',
    'Web-Http-Tracing', 'Web-ISAPI-Ext', 'Web-ISAPI-Filter', 'Web-Metabase', 'Web-Mgmt-Service',
    'Web-Net-Ext45', 'Web-Request-Monitor', 'Web-Server', 'Web-Stat-Compression',
    'Web-Static-Content', 'Web-Windows-Auth', 'Web-WMI', 'RSAT-ADDS'
)

Function Install-DscModules {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    Write-Output 'Installing NuGet Package Provider'
    Try {
        $Null = Install-PackageProvider -Name 'NuGet' -MinimumVersion '2.8.5' -Force -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to install NuGet Package Provider $_"
        Exit 1
    }

    Write-Output 'Setting PSGallery Repository to trusted'
    Try {
        Set-PSRepository -Name 'PSGallery' -InstallationPolicy 'Trusted' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to set PSGallery Repository to trusted $_"
        Exit 1
    }

    Write-Output 'Installing the PowerShell DSC modules needed for this Quick Start'
    Foreach ($Module in $Script:DscModules) {
        Try {
            Install-Module -Name $Module.Name -RequiredVersion $Module.Version -Force -AllowClobber -ErrorAction Stop
            Write-Output "Installed $($Module.Name) $($Module.Version)"
        } Catch [System.Exception] {
            Write-Output "Failed to install module $($Module.Name) $($Module.Version) $_"
            Exit 1
        }
    }
}

Function Invoke-PreConfig {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    Write-Output 'Temporarily disabling Windows Firewall. It is re-enabled by Invoke-Cleanup'
    Try {
        Get-NetFirewallProfile -ErrorAction Stop | Set-NetFirewallProfile -Enabled 'False' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to disable Windows Firewall $_"
        Exit 1
    }

    Write-Output 'Creating build directories'
    Try {
        $Null = New-Item -Path 'C:\AWSQuickstart\publickeys' -ItemType 'Directory' -Force -ErrorAction Stop
        $Null = New-Item -Path 'C:\AWSQuickstart\media' -ItemType 'Directory' -Force -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to create build directories $_"
        Exit 1
    }

    $Cert = Get-ChildItem -Path 'cert:\LocalMachine\My' | Where-Object { $_.Subject -eq 'CN=AWSQSDscEncryptCert' } | Select-Object -First 1
    If (-not $Cert) {
        Write-Output 'Creating certificate to encrypt credentials in MOF file'
        Try {
            $Cert = New-SelfSignedCertificate -Type 'DocumentEncryptionCertLegacyCsp' -DnsName 'AWSQSDscEncryptCert' -HashAlgorithm 'SHA256' -ErrorAction Stop
        } Catch [System.Exception] {
            Write-Output "Failed to create certificate to encrypt credentials in MOF file $_"
            Exit 1
        }
    }

    Write-Output 'Exporting the self signed public key certificate'
    Try {
        $Null = $Cert | Export-Certificate -FilePath 'C:\AWSQuickstart\publickeys\AWSQSDscPublicKey.cer' -Force -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to export self signed certificate $_"
        Exit 1
    }
}

Function Invoke-LcmConfig {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    Write-Output 'Getting the DSC certificate thumbprint to secure the MOF file'
    Try {
        $DscCertThumbprint = Get-ChildItem -Path 'cert:\LocalMachine\My' -ErrorAction Stop | Where-Object { $_.Subject -eq 'CN=AWSQSDscEncryptCert' } | Select-Object -First 1 -ExpandProperty 'Thumbprint'
    } Catch [System.Exception] {
        Write-Output "Failed to get DSC certificate thumbprint $_"
        Exit 1
    }

    # Reboots are driven by SSM: DSC reports PendingReboot, the step exits 3010, SSM reboots and re-runs the step.
    # ApplyOnly avoids the LCM re-applying (and correcting) the configuration while the build is still running.
    [DSCLocalConfigurationManager()]
    Configuration LCMConfig {
        Node 'localhost' {
            Settings {
                RefreshMode        = 'Push'
                ActionAfterReboot  = 'StopConfiguration'
                RebootNodeIfNeeded = $false
                ConfigurationMode  = 'ApplyOnly'
                CertificateId      = $DscCertThumbprint
            }
        }
    }

    Write-Output 'Generating MOF file for the DSC LCM'
    LCMConfig -OutputPath 'C:\AWSQuickstart\LCMConfig'

    Write-Output 'Setting the DSC LCM configuration'
    Try {
        Set-DscLocalConfigurationManager -Path 'C:\AWSQuickstart\LCMConfig' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to set LCM configuration $_"
        Exit 1
    }
}

Function Invoke-DscStatusCheck {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    $LCMState = Get-DscLocalConfigurationManager -ErrorAction SilentlyContinue | Select-Object -ExpandProperty 'LCMState'
    If ($LCMState -eq 'PendingConfiguration' -Or $LCMState -eq 'PendingReboot') {
        Write-Output 'DSC is pending a reboot, returning 3010 so SSM reboots and resumes'
        Exit 3010
    }

    $Status = Get-DscConfigurationStatus -ErrorAction SilentlyContinue
    If ($Status -and $Status.Status -eq 'Failure') {
        Write-Output 'DSC configuration failed. Resources not in the desired state:'
        $Status.ResourcesNotInDesiredState | ForEach-Object { Write-Output "$($_.ResourceId): $($_.Error)" }
        Exit 1
    }

    Write-Output 'DSC configuration completed'
}

Function Get-SecretInfo {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][String]$Domain,
        [Parameter(Mandatory = $True)][String]$SecretArn
    )

    #==================================================
    # Main
    #==================================================

    Write-Output "Getting $SecretArn Secret"
    Try {
        $SecretContent = Get-SECSecretValue -SecretId $SecretArn -ErrorAction Stop | Select-Object -ExpandProperty 'SecretString' | ConvertFrom-Json -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to get $SecretArn Secret $_"
        Exit 1
    }

    Write-Output 'Creating PSCredential objects from Secret'
    $Username = $SecretContent.UserName
    $UserPassword = ConvertTo-SecureString ($SecretContent.Password) -AsPlainText -Force
    $DomainCredentials = New-Object -TypeName 'System.Management.Automation.PSCredential' ("$Domain\$Username", $UserPassword)
    $Credentials = New-Object -TypeName 'System.Management.Automation.PSCredential' ($Username, $UserPassword)

    Return [PSCustomObject][Ordered]@{
        'Credentials'       = $Credentials
        'DomainCredentials' = $DomainCredentials
        'Username'          = $Username
        'UserPassword'      = $UserPassword
    }
}

Function Receive-File {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][String]$Source,
        [Parameter(Mandatory = $True)][String]$Destination
    )

    #==================================================
    # Main
    #==================================================

    If (Test-Path -Path $Destination) {
        Write-Output "$Destination already exists, skipping download"
        Return
    }

    $Tries = 5
    While ($Tries -ge 1) {
        Try {
            Write-Output "Downloading $Source"
            Start-BitsTransfer -Source $Source -Destination $Destination -ErrorAction Stop
            Return
        } Catch [System.Exception] {
            $Tries--
            Remove-Item -Path $Destination -Force -ErrorAction SilentlyContinue
            If ($Tries -lt 1) {
                Write-Output "Failed to download $Source $_"
                Exit 1
            }
            Write-Output "Download failed ($_). Retrying in 15 seconds"
            Start-Sleep -Seconds 15
        }
    }
}

Function Receive-ExchangeMedia {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][String]$ExchangeSource,
        [Parameter(Mandatory = $False)][String]$InstallDir = 'C:\Exchangeinstall'
    )

    #==================================================
    # Main
    #==================================================

    If (Test-Path -Path (Join-Path $InstallDir 'Setup.exe')) {
        Write-Output 'Exchange media already extracted'
        Return
    }

    $FileName = $ExchangeSource.Substring($ExchangeSource.LastIndexOf('/') + 1)
    $IsoPath = Join-Path 'C:\AWSQuickstart\media' $FileName
    Receive-File -Source $ExchangeSource -Destination $IsoPath

    Write-Output 'Extracting Exchange media'
    Try {
        $Null = New-Item -Path $InstallDir -ItemType 'Directory' -Force -ErrorAction Stop
        $Image = Mount-DiskImage -ImagePath $IsoPath -PassThru -ErrorAction Stop
        $DriveLetter = ($Image | Get-Volume).DriveLetter
        Copy-Item -Path "${DriveLetter}:\*" -Destination $InstallDir -Recurse -Force -ErrorAction Stop
        Dismount-DiskImage -ImagePath $IsoPath -ErrorAction Stop | Out-Null
    } Catch [System.Exception] {
        Write-Output "Failed to extract Exchange media $_"
        Exit 1
    }
}

Function Receive-Prerequisites {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][String]$VisualC2012Source,
        [Parameter(Mandatory = $True)][String]$VisualC2013Source,
        [Parameter(Mandatory = $True)][String]$UrlRewriteSource
    )

    #==================================================
    # Main
    #==================================================

    Foreach ($Source in @($VisualC2012Source, $VisualC2013Source, $UrlRewriteSource)) {
        $FileName = $Source.Substring($Source.LastIndexOf('/') + 1)
        Receive-File -Source $Source -Destination (Join-Path 'C:\AWSQuickstart\media' $FileName)
    }
}

Function Get-ExchangeDiskIds {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][Int]$DataVolumeSizeGiB,
        [Parameter(Mandatory = $True)][Int]$LogVolumeSizeGiB
    )

    #==================================================
    # Main
    #==================================================

    # The data and log volumes can have different sizes, so they are matched by size rather than by disk order.
    # When both sizes are equal the lower disk number is the data volume.
    $Counter = 0
    Do {
        $Disks = @(Get-Disk -ErrorAction SilentlyContinue | Where-Object { -not $_.IsBoot -and -not $_.IsSystem } | Sort-Object -Property 'Number')
        If ($Disks.Count -lt 2) {
            $Counter++
            Write-Output 'Exchange data and log disks not found yet, sleeping 10 seconds'
            Start-Sleep -Seconds 10
        }
    } Until ($Disks.Count -ge 2 -or $Counter -ge 18)

    If ($Disks.Count -lt 2) {
        Write-Output 'Expected two non-system disks (data and log) but did not find them'
        Exit 1
    }

    If ($DataVolumeSizeGiB -ne $LogVolumeSizeGiB) {
        $DataDisk = $Disks | Where-Object { [Math]::Round($_.Size / 1GB) -eq $DataVolumeSizeGiB } | Select-Object -First 1
        $LogDisk = $Disks | Where-Object { [Math]::Round($_.Size / 1GB) -eq $LogVolumeSizeGiB } | Select-Object -First 1
    } Else {
        $DataDisk = $Disks[0]
        $LogDisk = $Disks[1]
    }

    If (-not $DataDisk -or -not $LogDisk) {
        Write-Output "Could not match disks to the data ($DataVolumeSizeGiB GiB) and log ($LogVolumeSizeGiB GiB) volume sizes"
        Exit 1
    }

    Return [PSCustomObject][Ordered]@{
        'DataDiskId' = $DataDisk.UniqueId
        'LogDiskId'  = $LogDisk.UniqueId
    }
}

Function Get-DscCertificateData {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    Try {
        $DscCertThumbprint = Get-ChildItem -Path 'cert:\LocalMachine\My' -ErrorAction Stop | Where-Object { $_.Subject -eq 'CN=AWSQSDscEncryptCert' } | Select-Object -First 1 -ExpandProperty 'Thumbprint'
    } Catch [System.Exception] {
        Write-Output "Failed to get DSC encryption certificate thumbprint $_"
        Exit 1
    }

    Return @{
        AllNodes = @(
            @{
                NodeName             = '*'
                CertificateFile      = 'C:\AWSQuickstart\publickeys\AWSQSDscPublicKey.cer'
                Thumbprint           = $DscCertThumbprint
                PSDscAllowDomainUser = $true
            },
            @{
                NodeName = 'localhost'
            }
        )
    }
}

Function Set-FileServerDscConfiguration {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][PSCredential]$DaCredentials,
        [Parameter(Mandatory = $True)][String]$DomainDNSName,
        [Parameter(Mandatory = $True)][String]$InstanceNetBIOSName
    )

    #==================================================
    # Main
    #==================================================

    $ConfigurationData = Get-DscCertificateData

    Configuration ConfigInstance {
        Import-DscResource -ModuleName 'PSDesiredStateConfiguration', 'ComputerManagementDsc'
        Node 'localhost' {
            Computer JoinDomain {
                Name       = $InstanceNetBIOSName
                DomainName = $DomainDNSName
                Credential = $DaCredentials
            }
        }
    }

    Write-Output 'Generating MOF file'
    ConfigInstance -OutputPath 'C:\AWSQuickstart\ConfigInstance' -ConfigurationData $ConfigurationData
}

Function Set-MailboxDscConfiguration {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][PSCredential]$DaCredentials,
        [Parameter(Mandatory = $True)][String]$DomainDNSName,
        [Parameter(Mandatory = $True)][String]$InstanceNetBIOSName,
        [Parameter(Mandatory = $True)][Int]$DataVolumeSizeGiB,
        [Parameter(Mandatory = $True)][Int]$LogVolumeSizeGiB,
        [Parameter(Mandatory = $True)][String]$EnableReFSVolumes,
        [Parameter(Mandatory = $True)][String]$VisualC2012Source,
        [Parameter(Mandatory = $True)][String]$VisualC2013Source,
        [Parameter(Mandatory = $True)][String]$UrlRewriteSource
    )

    #==================================================
    # Variables
    #==================================================

    $ConfigurationData = Get-DscCertificateData
    $Features = $Script:MailboxFeatures
    $FeatureDeps = $Features | ForEach-Object { "[WindowsFeature]$_" }
    $DiskIds = Get-ExchangeDiskIds -DataVolumeSizeGiB $DataVolumeSizeGiB -LogVolumeSizeGiB $LogVolumeSizeGiB
    $DataDiskId = $DiskIds.DataDiskId
    $LogDiskId = $DiskIds.LogDiskId
    $UseReFS = ($EnableReFSVolumes -eq 'true')
    $FSFormat = If ($UseReFS) { 'ReFS' } Else { 'NTFS' }
    $MediaDir = 'C:\AWSQuickstart\media'
    $VC2012Path = Join-Path $MediaDir $VisualC2012Source.Substring($VisualC2012Source.LastIndexOf('/') + 1)
    $VC2013Path = Join-Path $MediaDir $VisualC2013Source.Substring($VisualC2013Source.LastIndexOf('/') + 1)
    $UrlRewritePath = Join-Path $MediaDir $UrlRewriteSource.Substring($UrlRewriteSource.LastIndexOf('/') + 1)
    $UcmaPath = 'C:\Exchangeinstall\UCMARedist\UcmaRuntimeSetup.exe'

    #==================================================
    # Main
    #==================================================

    Configuration ConfigInstance {
        Import-DscResource -ModuleName 'PSDesiredStateConfiguration', 'PSDscResources', 'ComputerManagementDsc', 'StorageDsc'
        Node 'localhost' {

            Computer JoinDomain {
                Name       = $InstanceNetBIOSName
                DomainName = $DomainDNSName
                Credential = $DaCredentials
            }

            # Exchange SE requires the Remote Registry service not to be disabled
            Service RemoteRegistry {
                Name        = 'RemoteRegistry'
                StartupType = 'Automatic'
                State       = 'Running'
                DependsOn   = '[Computer]JoinDomain'
            }

            Foreach ($Feature in $Features) {
                WindowsFeature $Feature {
                    Name      = $Feature
                    Ensure    = 'Present'
                    DependsOn = '[Computer]JoinDomain'
                }
            }

            # Exchange data (D:) and transaction log (E:) volumes. 64 KB allocation unit is the Exchange recommendation.
            Disk DataVolume {
                DiskId             = $DataDiskId
                DiskIdType         = 'UniqueId'
                PartitionStyle     = 'GPT'
                DriveLetter        = 'D'
                FSFormat           = $FSFormat
                FSLabel            = 'ExchangeDB'
                AllocationUnitSize = 65536
                DependsOn          = '[Computer]JoinDomain'
            }

            Disk LogVolume {
                DiskId             = $LogDiskId
                DiskIdType         = 'UniqueId'
                PartitionStyle     = 'GPT'
                DriveLetter        = 'E'
                FSFormat           = $FSFormat
                FSLabel            = 'ExchangeLogs'
                AllocationUnitSize = 65536
                DependsOn          = '[Computer]JoinDomain'
            }

            If ($UseReFS) {
                Script DataVolumeIntegrity {
                    GetScript  = { @{ Result = 'DataVolumeIntegrity' } }
                    TestScript = { (Get-FileIntegrity -FileName 'D:\').Enabled -eq $false }
                    SetScript  = { Set-FileIntegrity -FileName 'D:\' -Enable $false }
                    DependsOn  = '[Disk]DataVolume'
                }
                Script LogVolumeIntegrity {
                    GetScript  = { @{ Result = 'LogVolumeIntegrity' } }
                    TestScript = { (Get-FileIntegrity -FileName 'E:\').Enabled -eq $false }
                    SetScript  = { Set-FileIntegrity -FileName 'E:\' -Enable $false }
                    DependsOn  = '[Disk]LogVolume'
                }
            }

            Script VisualC2012 {
                GetScript  = { @{ Result = 'VisualC2012' } }
                TestScript = { (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\VisualStudio\11.0\VC\Runtimes\x64' -ErrorAction SilentlyContinue).Installed -eq 1 }
                SetScript  = {
                    $Process = Start-Process -FilePath $using:VC2012Path -ArgumentList '/install /quiet /norestart' -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "Visual C++ 2012 setup failed with exit code $($Process.ExitCode)" }
                }
                DependsOn  = '[Computer]JoinDomain'
            }

            Script VisualC2013 {
                GetScript  = { @{ Result = 'VisualC2013' } }
                TestScript = { (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\VisualStudio\12.0\VC\Runtimes\x64' -ErrorAction SilentlyContinue).Installed -eq 1 }
                SetScript  = {
                    $Process = Start-Process -FilePath $using:VC2013Path -ArgumentList '/install /quiet /norestart' -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "Visual C++ 2013 setup failed with exit code $($Process.ExitCode)" }
                }
                DependsOn  = '[Script]VisualC2012'
            }

            Script UcmaRuntime {
                GetScript  = { @{ Result = 'UcmaRuntime' } }
                TestScript = {
                    $Keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
                    $Null -ne (Get-ItemProperty -Path $Keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'Microsoft Unified Communications Managed API 4.0*' })
                }
                SetScript  = {
                    $Process = Start-Process -FilePath $using:UcmaPath -ArgumentList '-q' -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "UCMA runtime setup failed with exit code $($Process.ExitCode)" }
                }
                DependsOn  = '[Script]VisualC2013'
            }

            Script UrlRewrite {
                GetScript  = { @{ Result = 'UrlRewrite' } }
                TestScript = { Test-Path -Path 'HKLM:\SOFTWARE\Microsoft\IIS Extensions\URL Rewrite' }
                SetScript  = {
                    $Process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "/i `"$using:UrlRewritePath`" /qn /norestart" -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "URL Rewrite setup failed with exit code $($Process.ExitCode)" }
                }
                DependsOn  = $FeatureDeps
            }

            # Reboot, if needed, before Exchange setup runs
            PendingReboot BeforeExchange {
                Name      = 'BeforeExchange'
                DependsOn = '[Script]UrlRewrite', '[Script]UcmaRuntime', '[Disk]DataVolume', '[Disk]LogVolume', '[Service]RemoteRegistry'
            }
        }
    }

    Write-Output 'Generating MOF file'
    ConfigInstance -OutputPath 'C:\AWSQuickstart\ConfigInstance' -ConfigurationData $ConfigurationData
}

Function Invoke-Cleanup {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    Write-Output 'Removing DSC configuration'
    Try {
        Remove-DscConfigurationDocument -Stage 'Current' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to remove DSC configuration $_"
    }

    Write-Output 'Re-enabling Windows Firewall'
    Try {
        Get-NetFirewallProfile -ErrorAction Stop | Set-NetFirewallProfile -Enabled 'True' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to re-enable Windows Firewall $_"
    }

    Write-Output 'Removing the self signed DSC certificate'
    Try {
        $SelfSignedThumb = Get-ChildItem -Path 'cert:\LocalMachine\My\' -ErrorAction Stop | Where-Object { $_.Subject -eq 'CN=AWSQSDscEncryptCert' } | Select-Object -ExpandProperty 'Thumbprint'
        Remove-Item -Path "cert:\LocalMachine\My\$SelfSignedThumb" -DeleteKey -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to remove self signed certificate $_"
    }

    Write-Output 'Removing Quick Start build files'
    Try {
        Remove-Item -Path 'C:\AWSQuickstart' -Recurse -Force -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to remove Quick Start build files $_"
    }
}
