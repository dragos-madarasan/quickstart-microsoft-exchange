[CmdletBinding()]

param(

    [Parameter(Mandatory=$false)]
    [string]
    $EnableReFSVolumes,

    # Size (GiB) of the Exchange data volume (D:)
    [Parameter(Mandatory=$false)]
    [int]
    $DataVolumeSize,

    # Size (GiB) of the Exchange transaction log volume (E:)
    [Parameter(Mandatory=$false)]
    [int]
    $LogVolumeSize

)

try {
    Start-Transcript -Path C:\cfn\log\Initialize-Disks.ps1.txt -Append
    $ErrorActionPreference = "Stop"

    # Let the OS report deleted blocks to EBS (TRIM). Required for gp3a/io2a volumes to be billed on used storage.
    fsutil behavior set DisableDeleteNotify NTFS 0
    fsutil behavior set DisableDeleteNotify ReFS 0

    $rawDisks = @(Get-Disk | Where-Object PartitionStyle -eq 'raw' | Sort-Object Number)

    # The data and log volumes can have different sizes, so match them by size rather than by disk order.
    # When both sizes are equal (or not supplied) fall back to disk order: first disk is D:, second is E:.
    if ($DataVolumeSize -and $LogVolumeSize -and ($DataVolumeSize -ne $LogVolumeSize)) {
        $dataDisk = $rawDisks | Where-Object { [math]::Round($_.Size / 1GB) -eq $DataVolumeSize } | Select-Object -First 1
        $logDisk = $rawDisks | Where-Object { [math]::Round($_.Size / 1GB) -eq $LogVolumeSize } | Select-Object -First 1
        if (-not $dataDisk -or -not $logDisk) {
            throw "Could not find raw disks of $DataVolumeSize GiB (data) and $LogVolumeSize GiB (log)."
        }
        $orderedDisks = @($dataDisk, $logDisk)
    }
    else {
        $orderedDisks = $rawDisks
    }

    $driveLetters = @('D', 'E')
    $index = 0

    foreach ($d in $orderedDisks) {
        $disknum = $d.Number
        Initialize-Disk -Number $disknum -PartitionStyle GPT
        Set-Disk -Number $disknum -IsReadOnly $False

        if ($index -lt $driveLetters.Count) {
            $partition = New-Partition -DiskNumber $disknum -UseMaximumSize -DriveLetter $driveLetters[$index]
        }
        else {
            $partition = New-Partition -DiskNumber $disknum -UseMaximumSize -AssignDriveLetter
        }
        $index++

        if($EnableReFSVolumes -eq $true) {
        Format-Volume -Partition $partition -FileSystem ReFS -SetIntegrityStreams $false -Confirm:$false
        }

        elseif($EnableReFSVolumes -eq $false) {
        Format-Volume -Partition $partition -FileSystem NTFS -Confirm:$false
        }
    }
}
catch {
    $_ | Write-AWSQuickStartException
}
