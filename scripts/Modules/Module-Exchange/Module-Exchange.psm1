#==================================================
# Module-Exchange
#
# Helper functions used by the SSM Automation document that builds the
# Exchange Server SE environment with PowerShell Desired State Configuration.
# Pattern follows Module-AD.psm1 in the Active Directory Quick Start.
#==================================================

# The pinned DSC modules are installed by the bootstrap step of the SSM Automation document
# (templates/exchange.template.yaml) before this module is imported.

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

    # Check for failure first. After a failed run the LCM can stay in PendingConfiguration, and treating that
    # as a pending reboot makes SSM reboot and re-run the step forever.
    $Status = Get-DscConfigurationStatus -ErrorAction SilentlyContinue
    If ($Status -and $Status.Status -eq 'Failure') {
        # The Computer resource first looks for an existing computer object over ADSI. From a workgroup Windows
        # Server 2025 machine that bind fails ("The user name or password is incorrect") as a non-terminating error,
        # but the join and rename that follow succeed. A pending rename always needs a reboot, so reboot and resume.
        # Cannot loop: after the reboot the active and pending names are equal.
        $ActiveName = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').ComputerName
        $PendingName = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName
        If ($ActiveName -ne $PendingName) {
            Write-Output "Computer rename pending ($ActiveName -> $PendingName), returning 3010 so SSM reboots and resumes"
            Exit 3010
        }
        Write-Output 'DSC configuration failed. Resources not in the desired state:'
        $Status.ResourcesNotInDesiredState | ForEach-Object { Write-Output "$($_.ResourceId): $($_.Error)" }
        Exit 1
    }

    $LCMState = Get-DscLocalConfigurationManager -ErrorAction SilentlyContinue | Select-Object -ExpandProperty 'LCMState'
    If ($LCMState -eq 'PendingConfiguration' -Or $LCMState -eq 'PendingReboot') {
        Write-Output 'DSC is pending a reboot, returning 3010 so SSM reboots and resumes'
        Exit 3010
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

    # Both Visual C++ runtimes are published as vcredist_x64.exe, so save them under distinct names
    $UrlRewriteName = $UrlRewriteSource.Substring($UrlRewriteSource.LastIndexOf('/') + 1)
    Receive-File -Source $VisualC2012Source -Destination 'C:\AWSQuickstart\media\vcredist2012_x64.exe'
    Receive-File -Source $VisualC2013Source -Destination 'C:\AWSQuickstart\media\vcredist2013_x64.exe'
    Receive-File -Source $UrlRewriteSource -Destination (Join-Path 'C:\AWSQuickstart\media' $UrlRewriteName)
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
        [Parameter(Mandatory = $True)][String]$InstanceNetBIOSName,
        # Make this server the DAG file share witness. Needs the Exchange organization to exist,
        # because the 'Exchange Trusted Subsystem' group is created by /PrepareAD.
        [Parameter(Mandatory = $False)][Switch]$ConfigureWitness,
        [Parameter(Mandatory = $False)][String]$DomainNetBIOSName
    )

    #==================================================
    # Main
    #==================================================

    If ($ConfigureWitness -and -not $DomainNetBIOSName) {
        Write-Output 'DomainNetBIOSName is required with -ConfigureWitness'
        Exit 1
    }

    $ConfigurationData = Get-DscCertificateData
    $TrustedSubsystem = "$DomainNetBIOSName\Exchange Trusted Subsystem"

    Configuration ConfigInstance {
        Import-DscResource -ModuleName 'PSDesiredStateConfiguration', 'ComputerManagementDsc'
        Node 'localhost' {
            Computer JoinDomain {
                Name       = $InstanceNetBIOSName
                DomainName = $DomainDNSName
                Credential = $DaCredentials
            }

            If ($ConfigureWitness) {
                WindowsFeature FileServer {
                    Name      = 'FS-FileServer'
                    Ensure    = 'Present'
                    DependsOn = '[Computer]JoinDomain'
                }

                # Exchange creates the witness share itself, but only if its servers are local administrators
                # of the witness server (replaces Add-ExchangeGroup.ps1)
                Group WitnessAdministrators {
                    GroupName        = 'Administrators'
                    MembersToInclude = $TrustedSubsystem
                    Credential       = $DaCredentials
                    DependsOn        = '[Computer]JoinDomain'
                }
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
        [Parameter(Mandatory = $True)][String]$UrlRewriteSource,
        # Number used for the server's first mailbox database (DB<n> on D:, logs on E:)
        [Parameter(Mandatory = $True)][Int]$ServerIndex,
        # Only on the first node: extend the schema and create the Exchange organization (/PrepareAD)
        [Parameter(Mandatory = $False)][Switch]$PrepareOrganization,
        [Parameter(Mandatory = $False)][String]$OrganizationName = 'Exchange',
        # DAG membership. 'First' creates the DAG and joins it; 'Additional' waits for the DAG, joins it and adds
        # database copies (the first node's database here, and this node's database on the first node).
        [Parameter(Mandatory = $False)][ValidateSet('None', 'First', 'Additional')][String]$DagRole = 'None',
        [Parameter(Mandatory = $False)][String]$DagName = 'DAG',
        [Parameter(Mandatory = $False)][String]$WitnessServer,
        [Parameter(Mandatory = $False)][String]$FirstNodeName,
        [Parameter(Mandatory = $False)][String]$FirstDatabaseName = 'DB1'
    )

    If ($DagRole -eq 'First' -and -not $WitnessServer) {
        Write-Output 'WitnessServer is required with -DagRole First'
        Exit 1
    }
    If ($DagRole -eq 'Additional' -and -not $FirstNodeName) {
        Write-Output 'FirstNodeName is required with -DagRole Additional'
        Exit 1
    }

    #==================================================
    # Variables
    #==================================================

    $ConfigurationData = Get-DscCertificateData
    $DaUserName = $DaCredentials.UserName.Split('\')[-1]
    $SetupPath = 'C:\Exchangeinstall\Setup.exe'
    $DbName = "DB$ServerIndex"
    $MailboxArguments = "/mode:Install /role:Mailbox /MdbName:$DbName /DbFilePath:D:\Databases\$DbName\$DbName.edb /LogFolderPath:E:\Databases\$DbName /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF"
    $PrepareADArguments = "/PrepareAD /OrganizationName:`"$OrganizationName`" /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF"
    $Features = $Script:MailboxFeatures
    $FeatureDeps = $Features | ForEach-Object { "[WindowsFeature]$_" }
    $DiskIds = Get-ExchangeDiskIds -DataVolumeSizeGiB $DataVolumeSizeGiB -LogVolumeSizeGiB $LogVolumeSizeGiB
    $DataDiskId = $DiskIds.DataDiskId
    $LogDiskId = $DiskIds.LogDiskId
    $UseReFS = ($EnableReFSVolumes -eq 'true')
    $FSFormat = If ($UseReFS) { 'ReFS' } Else { 'NTFS' }
    $MediaDir = 'C:\AWSQuickstart\media'
    $VC2012Path = Join-Path $MediaDir 'vcredist2012_x64.exe'
    $VC2013Path = Join-Path $MediaDir 'vcredist2013_x64.exe'
    $UrlRewritePath = Join-Path $MediaDir $UrlRewriteSource.Substring($UrlRewriteSource.LastIndexOf('/') + 1)
    $UcmaPath = 'C:\Exchangeinstall\UCMARedist\Setup.exe'

    #==================================================
    # Main
    #==================================================

    Configuration ConfigInstance {
        # Service, WindowsFeature and Script come from the built-in PSDesiredStateConfiguration module.
        # Do not also import PSDscResources: it defines the same resource names and the import fails.
        Import-DscResource -ModuleName 'PSDesiredStateConfiguration', 'ComputerManagementDsc', 'StorageDsc', 'ExchangeDsc'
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
                TestScript = { $Null -ne (@('HKLM:\SOFTWARE\Microsoft\VisualStudio\11.0\VC\Runtimes\x64', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\11.0\VC\Runtimes\x64') | Where-Object { (Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue).Installed -eq 1 } | Select-Object -First 1) }
                SetScript  = {
                    $Process = Start-Process -FilePath $using:VC2012Path -ArgumentList '/install /quiet /norestart' -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "Visual C++ 2012 setup failed with exit code $($Process.ExitCode)" }
                }
                DependsOn  = '[Computer]JoinDomain'
            }

            Script VisualC2013 {
                GetScript  = { @{ Result = 'VisualC2013' } }
                TestScript = { $Null -ne (@('HKLM:\SOFTWARE\Microsoft\VisualStudio\12.0\VC\Runtimes\x64', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\12.0\VC\Runtimes\x64') | Where-Object { (Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue).Installed -eq 1 } | Select-Object -First 1) }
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

            $InstallDependsOn = '[PendingReboot]BeforeExchange'

            If ($PrepareOrganization) {
                # /PrepareAD extends the schema, so the setup account must be in Schema Admins and Enterprise Admins.
                # Runs as the domain admin; the computer account cannot change these groups.
                Script SetupAccountGroups {
                    GetScript            = { @{ Result = 'SetupAccountGroups' } }
                    TestScript           = {
                        $Member = $true
                        Foreach ($Group in 'Schema Admins', 'Enterprise Admins') {
                            If ((Get-ADGroupMember -Identity $Group | Select-Object -ExpandProperty 'SamAccountName') -notcontains $using:DaUserName) { $Member = $false }
                        }
                        $Member
                    }
                    SetScript            = {
                        $SchemaMaster = (Get-ADForest).SchemaMaster
                        $Added = @()
                        Foreach ($Group in 'Schema Admins', 'Enterprise Admins') {
                            If ((Get-ADGroupMember -Identity $Group -Server $SchemaMaster | Select-Object -ExpandProperty 'SamAccountName') -notcontains $using:DaUserName) {
                                Add-ADGroupMember -Identity $Group -Members $using:DaUserName -Server $SchemaMaster
                                $Added += $Group
                            }
                        }
                        # Record only the groups added here, so Remove-SetupAccountGroups undoes this change and nothing else
                        If ($Added) {
                            $Key = 'HKLM:\SOFTWARE\AWSQuickstart\Exchange'
                            If (-not (Test-Path -Path $Key)) { $Null = New-Item -Path $Key -Force }
                            $Previous = (Get-ItemProperty -Path $Key -Name 'SetupAccountAddedGroups' -ErrorAction SilentlyContinue).SetupAccountAddedGroups
                            $Null = New-ItemProperty -Path $Key -Name 'SetupAccountAddedGroups' -PropertyType 'MultiString' -Value ([String[]](@($Previous) + $Added | Where-Object { $_ } | Select-Object -Unique)) -Force
                        }
                        # Let the change replicate, then reboot. DSC reuses the run-as process for the rest of the run, so
                        # /PrepareAD would still run with the old logon token and fail the Schema Admins check.
                        Start-Sleep -Seconds 30
                        $global:DSCMachineStatus = 1
                    }
                    PsDscRunAsCredential = $DaCredentials
                    DependsOn            = '[PendingReboot]BeforeExchange'
                }

                # Extends the schema and creates the organization. The ExchInstall resource cannot do this on its own
                # because after setup it checks that Exchange is installed on the server.
                Script PrepareAD {
                    GetScript            = { @{ Result = 'PrepareAD' } }
                    TestScript           = {
                        $RootDse = Get-ADRootDSE
                        $SchemaReady = $Null -ne (Get-ADObject -SearchBase $RootDse.schemaNamingContext -Filter "Name -eq 'ms-Exch-Schema-Version-Pt'")
                        $OrgReady = $Null -ne (Get-ADObject -SearchBase $RootDse.configurationNamingContext -Filter "objectClass -eq 'msExchOrganizationContainer'")
                        $SchemaReady -and $OrgReady
                    }
                    SetScript            = {
                        $Process = Start-Process -FilePath $using:SetupPath -ArgumentList $using:PrepareADArguments -Wait -PassThru -NoNewWindow
                        If ($Process.ExitCode -ne 0) {
                            $LogTail = Get-Content -Path 'C:\ExchangeSetupLogs\ExchangeSetup.log' -Tail 40 -ErrorAction SilentlyContinue | Out-String
                            Throw "Exchange /PrepareAD failed with exit code $($Process.ExitCode). Last lines of ExchangeSetup.log: $LogTail"
                        }
                    }
                    PsDscRunAsCredential = $DaCredentials
                    DependsOn            = '[Script]SetupAccountGroups'
                }

                $InstallDependsOn = '[Script]PrepareAD'
            }

            # Installs the Mailbox role. ExchInstall runs setup.exe through a scheduled task as the domain admin
            # and waits for ExSetup to finish.
            ExchInstall InstallMailbox {
                Path       = $SetupPath
                Arguments  = $MailboxArguments
                Credential = $DaCredentials
                DependsOn  = $InstallDependsOn
            }

            PendingReboot AfterExchange {
                Name      = 'AfterExchange'
                DependsOn = '[ExchInstall]InstallMailbox'
            }

            # IP-less DAG (no cluster administrative access point).
            # The DAG has two members; with ThirdAZ=full the third Exchange node is the witness, not a member.
            If ($DagRole -eq 'First') {
                ExchDatabaseAvailabilityGroup DAG {
                    Name                                 = $DagName
                    Credential                           = $DaCredentials
                    AutoDagTotalNumberOfServers          = 2
                    DatabaseAvailabilityGroupIpAddresses = '255.255.255.255'
                    WitnessServer                        = $WitnessServer
                    WitnessDirectory                     = "C:\$DagName"
                    SkipDagValidation                    = $true
                    DependsOn                            = '[PendingReboot]AfterExchange'
                }

                ExchDatabaseAvailabilityGroupMember DAGMember {
                    MailboxServer     = $InstanceNetBIOSName
                    Credential        = $DaCredentials
                    DAGName           = $DagName
                    SkipDagValidation = $true
                    DependsOn         = '[ExchDatabaseAvailabilityGroup]DAG'
                }
            }

            If ($DagRole -eq 'Additional') {
                ExchWaitForDAG WaitForDAG {
                    Identity         = $DagName
                    Credential       = $DaCredentials
                    RetryIntervalSec = 60
                    RetryCount       = 30
                    DependsOn        = '[PendingReboot]AfterExchange'
                }

                ExchDatabaseAvailabilityGroupMember DAGMember {
                    MailboxServer     = $InstanceNetBIOSName
                    Credential        = $DaCredentials
                    DAGName           = $DagName
                    SkipDagValidation = $true
                    DependsOn         = '[ExchWaitForDAG]WaitForDAG'
                }

                # Database copies use a Script resource instead of ExchMailboxDatabaseCopy: through the remote Exchange
                # session, DatabaseCopies comes back as 'DB\SERVER' strings, so ExchangeDsc never finds an existing copy
                # and calls Add-MailboxDatabaseCopy again on every run (which then fails with "already has a copy").
                Foreach ($Copy in @(
                        @{ Name = 'CopyOfFirstDatabase'; Database = $FirstDatabaseName; Server = $InstanceNetBIOSName },
                        @{ Name = 'CopyOfThisDatabase'; Database = $DbName; Server = $FirstNodeName }
                    )) {
                    $CopyName = $Copy.Name
                    $CopyDatabase = $Copy.Database
                    $CopyServer = $Copy.Server
                    Script $CopyName {
                        GetScript            = { @{ Result = 'DatabaseCopy' } }
                        TestScript           = {
                            $Database = $using:CopyDatabase
                            $Server = $using:CopyServer
                            $Fqdn = ([System.Net.Dns]::GetHostByName($env:COMPUTERNAME)).HostName
                            $Session = New-PSSession -ConfigurationName 'Microsoft.Exchange' -ConnectionUri "http://$Fqdn/PowerShell/" -Authentication 'Kerberos'
                            Try {
                                # The Exchange endpoint runs in NoLanguage mode: import the cmdlets and keep the logic local
                                $Null = Import-PSSession -Session $Session -CommandName 'Get-MailboxDatabase' -DisableNameChecking -AllowClobber
                                $Copies = (Get-MailboxDatabase -Identity $Database).DatabaseCopies
                                [bool](@($Copies | ForEach-Object { [String]$_ }) -contains "$Database\$Server")
                            } Finally {
                                Remove-PSSession -Session $Session
                            }
                        }
                        SetScript            = {
                            $Database = $using:CopyDatabase
                            $Server = $using:CopyServer
                            $Fqdn = ([System.Net.Dns]::GetHostByName($env:COMPUTERNAME)).HostName
                            $Session = New-PSSession -ConfigurationName 'Microsoft.Exchange' -ConnectionUri "http://$Fqdn/PowerShell/" -Authentication 'Kerberos'
                            Try {
                                $Null = Import-PSSession -Session $Session -CommandName 'Add-MailboxDatabaseCopy' -DisableNameChecking -AllowClobber
                                Add-MailboxDatabaseCopy -Identity $Database -MailboxServer $Server -ActivationPreference 2 -ErrorAction Stop
                            } Finally {
                                Remove-PSSession -Session $Session
                            }
                        }
                        PsDscRunAsCredential = $DaCredentials
                        DependsOn            = '[ExchDatabaseAvailabilityGroupMember]DAGMember'
                    }
                }
            }
        }
    }

    Write-Output 'Generating MOF file'
    ConfigInstance -OutputPath 'C:\AWSQuickstart\ConfigInstance' -ConfigurationData $ConfigurationData
}

Function Set-EdgeDscConfiguration {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][SecureString]$AdministratorPassword,
        [Parameter(Mandatory = $True)][String]$DomainDNSName,
        [Parameter(Mandatory = $True)][String]$InstanceNetBIOSName,
        [Parameter(Mandatory = $True)][String]$VisualC2012Source
    )

    #==================================================
    # Variables
    #==================================================

    $ConfigurationData = Get-DscCertificateData
    $LaCredentials = New-Object -TypeName 'System.Management.Automation.PSCredential' ("$InstanceNetBIOSName\Administrator", $AdministratorPassword)
    $SetupPath = 'C:\Exchangeinstall\Setup.exe'
    $EdgeArguments = '/mode:Install /role:EdgeTransport /IAcceptExchangeServerLicenseTerms_DiagnosticDataOFF'
    $VC2012Path = 'C:\AWSQuickstart\media\vcredist2012_x64.exe'

    #==================================================
    # Main
    #==================================================

    Configuration ConfigInstance {
        Import-DscResource -ModuleName 'PSDesiredStateConfiguration', 'ComputerManagementDsc', 'ExchangeDsc'
        Node 'localhost' {

            # Edge Transport servers stay in a workgroup. 
            Computer Rename {
                Name = $InstanceNetBIOSName
            }

            # Primary DNS suffix, so the server's FQDN matches its DNS record (replaces Set-PrimaryDNSSuffix.ps1)
            Registry PrimaryDnsSuffix {
                Key       = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
                ValueName = 'NV Domain'
                ValueData = $DomainDNSName
                ValueType = 'String'
                Ensure    = 'Present'
                Force     = $true
            }

            Service RemoteRegistry {
                Name        = 'RemoteRegistry'
                StartupType = 'Automatic'
                State       = 'Running'
            }

            WindowsFeature ADLDS {
                Name   = 'ADLDS'
                Ensure = 'Present'
            }

            Script VisualC2012 {
                GetScript  = { @{ Result = 'VisualC2012' } }
                TestScript = { $Null -ne (@('HKLM:\SOFTWARE\Microsoft\VisualStudio\11.0\VC\Runtimes\x64', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\11.0\VC\Runtimes\x64') | Where-Object { (Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue).Installed -eq 1 } | Select-Object -First 1) }
                SetScript  = {
                    $Process = Start-Process -FilePath $using:VC2012Path -ArgumentList '/install /quiet /norestart' -Wait -PassThru
                    If ($Process.ExitCode -notin 0, 1638, 3010) { Throw "Visual C++ 2012 setup failed with exit code $($Process.ExitCode)" }
                }
            }

            # Replaces Reset-LocalAdminPassword.ps1
            User LocalAdministrator {
                UserName               = 'Administrator'
                Password               = $LaCredentials
                PasswordNeverExpires   = $true
                Disabled               = $false
                Ensure                 = 'Present'
            }

            PendingReboot BeforeExchange {
                Name      = 'BeforeExchange'
                DependsOn = '[Computer]Rename', '[Registry]PrimaryDnsSuffix', '[Service]RemoteRegistry', '[WindowsFeature]ADLDS', '[Script]VisualC2012', '[User]LocalAdministrator'
            }

            ExchInstall InstallEdge {
                Path       = $SetupPath
                Arguments  = $EdgeArguments
                Credential = $LaCredentials
                DependsOn  = '[PendingReboot]BeforeExchange'
            }

            PendingReboot AfterExchange {
                Name      = 'AfterExchange'
                DependsOn = '[ExchInstall]InstallEdge'
            }
        }
    }

    Write-Output 'Generating MOF file'
    ConfigInstance -OutputPath 'C:\AWSQuickstart\ConfigInstance' -ConfigurationData $ConfigurationData
}

Function Add-EdgeDnsRecord {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][PSCredential]$DaCredentials,
        [Parameter(Mandatory = $True)][String]$DomainDNSName,
        [Parameter(Mandatory = $True)][String]$EdgeNetBIOSName,
        [Parameter(Mandatory = $True)][String]$EdgePrivateIP
    )

    #==================================================
    # Main
    #==================================================

    # The Edge servers are not domain joined and cannot register themselves in the AD-integrated zone, so a
    # domain member creates their A records on a domain controller (replaces Configure-EdgeDnsRecord.ps1)
    Try {
        $DomainController = (Get-ADDomain -ErrorAction Stop).PDCEmulator
    } Catch [System.Exception] {
        Write-Output "Failed to find a domain controller $_"
        Exit 1
    }

    For ($Attempt = 1; $Attempt -le 4; $Attempt++) {
        Try {
            $Result = Invoke-Command -ComputerName $DomainController -Credential $DaCredentials -ErrorAction Stop -ArgumentList $EdgeNetBIOSName, $EdgePrivateIP, $DomainDNSName -ScriptBlock {
                Param ($Name, $Address, $Zone)
                $Existing = Get-DnsServerResourceRecord -ZoneName $Zone -Name $Name -RRType 'A' -ErrorAction SilentlyContinue
                If ($Existing | Where-Object { $_.RecordData.IPv4Address.IPAddressToString -eq $Address }) {
                    "A record $Name.$Zone -> $Address already exists"
                } Else {
                    Add-DnsServerResourceRecordA -ZoneName $Zone -Name $Name -IPv4Address $Address -ErrorAction Stop
                    "Created A record $Name.$Zone -> $Address"
                }
            }
            Write-Output $Result
            Return
        } Catch [System.Exception] {
            Write-Output "Attempt $Attempt to create the DNS record for $EdgeNetBIOSName failed: $_"
            If ($Attempt -eq 4) { Exit 1 }
            Start-Sleep -Seconds (30 * $Attempt)
        }
    }
}

Function Remove-SetupAccountGroups {
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $True)][PSCredential]$DaCredentials
    )

    #==================================================
    # Main
    #==================================================

    # Undo the SetupAccountGroups resource: remove the setup account only from the groups that resource added
    # (recorded on the server that ran /PrepareAD). Membership the account had before the build is left alone.
    $Key = 'HKLM:\SOFTWARE\AWSQuickstart\Exchange'
    $Groups = (Get-ItemProperty -Path $Key -Name 'SetupAccountAddedGroups' -ErrorAction SilentlyContinue).SetupAccountAddedGroups
    If (-not $Groups) {
        Write-Output 'The build did not add the setup account to any group, nothing to remove'
        Return
    }

    $UserName = $DaCredentials.UserName.Split('\')[-1]
    Try {
        $SchemaMaster = (Get-ADForest -Credential $DaCredentials -ErrorAction Stop).SchemaMaster
    } Catch [System.Exception] {
        Write-Output "Failed to find the schema master $_"
        Exit 1
    }

    Foreach ($Group in $Groups) {
        Try {
            $Members = Get-ADGroupMember -Identity $Group -Server $SchemaMaster -Credential $DaCredentials -ErrorAction Stop | Select-Object -ExpandProperty 'SamAccountName'
            If ($Members -contains $UserName) {
                Remove-ADGroupMember -Identity $Group -Members $UserName -Server $SchemaMaster -Credential $DaCredentials -Confirm:$false -ErrorAction Stop
                Write-Output "Removed $UserName from $Group"
            } Else {
                Write-Output "$UserName is not a member of $Group"
            }
        } Catch [System.Exception] {
            Write-Output "Failed to remove $UserName from $Group $_"
            Exit 1
        }
    }

    Remove-Item -Path $Key -Recurse -Force -ErrorAction SilentlyContinue
    $Parent = Get-Item -Path 'HKLM:\SOFTWARE\AWSQuickstart' -ErrorAction SilentlyContinue
    If ($Parent -and $Parent.SubKeyCount -eq 0 -and $Parent.ValueCount -eq 0) {
        Remove-Item -Path 'HKLM:\SOFTWARE\AWSQuickstart' -Force -ErrorAction SilentlyContinue
    }
}

Function Invoke-Cleanup {
    [CmdletBinding()]
    Param ()

    #==================================================
    # Main
    #==================================================

    # Puts back the Windows settings the build changed. Runs on every instance at the end of the automation.

    Write-Output 'Removing DSC configuration documents'
    Foreach ($Stage in 'Current', 'Pending', 'Previous') {
        Try {
            Remove-DscConfigurationDocument -Stage $Stage -Force -ErrorAction Stop
        } Catch [System.Exception] {
            Write-Output "Failed to remove the $Stage DSC configuration $_"
        }
    }

    # Invoke-LcmConfig set ApplyOnly, StopConfiguration and the build certificate. Put back the Windows defaults.
    [DSCLocalConfigurationManager()]
    Configuration LCMDefault {
        Node 'localhost' {
            Settings {
                RefreshMode        = 'Push'
                ConfigurationMode  = 'ApplyAndMonitor'
                ActionAfterReboot  = 'ContinueConfiguration'
                RebootNodeIfNeeded = $false
            }
        }
    }

    Write-Output 'Resetting the DSC LCM to the Windows defaults'
    Try {
        $Null = LCMDefault -OutputPath 'C:\AWSQuickstart\LCMDefault' -ErrorAction Stop
        Set-DscLocalConfigurationManager -Path 'C:\AWSQuickstart\LCMDefault' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to reset the DSC LCM $_"
    }

    Write-Output 'Re-enabling Windows Firewall'
    Try {
        Get-NetFirewallProfile -ErrorAction Stop | Set-NetFirewallProfile -Enabled 'True' -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to re-enable Windows Firewall $_"
    }

    Write-Output 'Setting the PSGallery repository back to untrusted'
    Try {
        If ((Get-PSRepository -Name 'PSGallery' -ErrorAction Stop).InstallationPolicy -ne 'Untrusted') {
            Set-PSRepository -Name 'PSGallery' -InstallationPolicy 'Untrusted' -ErrorAction Stop
        }
    } Catch [System.Exception] {
        Write-Output "Failed to set the PSGallery repository to untrusted $_"
    }

    Write-Output 'Removing the self signed DSC certificate'
    Try {
        Get-ChildItem -Path 'cert:\LocalMachine\My\' -ErrorAction Stop | Where-Object { $_.Subject -eq 'CN=AWSQSDscEncryptCert' } | ForEach-Object {
            Remove-Item -Path "cert:\LocalMachine\My\$($_.Thumbprint)" -DeleteKey -ErrorAction Stop
        }
    } Catch [System.Exception] {
        Write-Output "Failed to remove self signed certificate $_"
    }

    Write-Output 'Removing the extracted Exchange media'
    Try {
        If (Test-Path -Path 'C:\Exchangeinstall') {
            Remove-Item -Path 'C:\Exchangeinstall' -Recurse -Force -ErrorAction Stop
        }
    } Catch [System.Exception] {
        Write-Output "Failed to remove the extracted Exchange media $_"
    }

    Write-Output 'Removing Quick Start build files'
    Try {
        Remove-Item -Path 'C:\AWSQuickstart' -Recurse -Force -ErrorAction Stop
    } Catch [System.Exception] {
        Write-Output "Failed to remove Quick Start build files $_"
    }
}
