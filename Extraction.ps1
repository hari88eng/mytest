#Requires -Version 5.1
<#
.SYNOPSIS
    VulnWatch — Windows Server Inventory Scanner

.DESCRIPTION
    Connects to a list of Windows servers from a CSV file and collects:
      - Hostname, FQDN, Domain
      - IP addresses (all adapters)
      - OS name, version, build, architecture
      - OS version tag  (2008 / 2012 / 2016 / 2019 / 2022 / 2025)
      - End-of-Life flag
      - Last boot time and uptime (days)
      - RAM (GB), CPU name, core count
      - Disk free space per drive
      - Scan timestamp, scan status

    Results are written to a single CSV file ready for Excel / Power BI.

.PARAMETER CsvPath
    Path to input CSV containing at minimum a "ComputerName" column.
    Optional columns: Environment, Datacenter, OwnerTeam
    Example file:  servers.csv  (included in this pack)

.PARAMETER OutputFolder
    Folder where the result CSV is saved.
    Default: .\VulnWatch-Output

.PARAMETER OutputFile
    Override the output filename.
    Default: WinInventory_<timestamp>.csv

.PARAMETER Credential
    PSCredential to use for remote connections.
    If omitted, the current Windows session credentials are used.

.PARAMETER MaxParallel
    Maximum number of simultaneous remote connections.
    Default: 20  —  reduce if you hit WinRM throttling.

.PARAMETER TimeoutSeconds
    Per-host connection timeout in seconds.
    Default: 30

.EXAMPLE
    # Basic run — uses current credentials
    .\Get-WindowsInventory.ps1 -CsvPath .\servers.csv

.EXAMPLE
    # Run with explicit credentials and custom output folder
    $cred = Get-Credential
    .\Get-WindowsInventory.ps1 -CsvPath .\servers.csv -Credential $cred -OutputFolder C:\Reports

.EXAMPLE
    # Limit parallel jobs for slow networks
    .\Get-WindowsInventory.ps1 -CsvPath .\servers.csv -MaxParallel 10

.NOTES
    Requirements:
      - PowerShell 5.1 or later  (built into Windows Server 2008 R2+)
      - WinRM must be enabled on each target server
      - Run this script as a user with admin rights on the remote servers

    To enable WinRM on a target server (run once on that server):
        Enable-PSRemoting -Force
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ Test-Path $_ -PathType Leaf })]
    [string]  $CsvPath,

    [string]  $OutputFolder   = '.\VulnWatch-Output',

    [string]  $OutputFile     = '',          # auto-generated if blank

    [System.Management.Automation.PSCredential]
              $Credential,

    [ValidateRange(1,100)]
    [int]     $MaxParallel    = 20,

    [ValidateRange(5,300)]
    [int]     $TimeoutSeconds = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

# ── Console helpers ───────────────────────────────────────────────────────────
function Write-Banner {
    Write-Host ''
    Write-Host '  ┌─────────────────────────────────────────────────────┐' -ForegroundColor Cyan
    Write-Host '  │      VulnWatch  —  Windows Inventory Scanner        │' -ForegroundColor Cyan
    Write-Host '  │                    v1.0.0                           │' -ForegroundColor Cyan
    Write-Host '  └─────────────────────────────────────────────────────┘' -ForegroundColor Cyan
    Write-Host ''
}

function Write-Step  { param([string]$m) Write-Host "  ► $m"        -ForegroundColor Cyan   }
function Write-OK    { param([string]$m) Write-Host "  ✔  $m"       -ForegroundColor Green  }
function Write-Warn  { param([string]$m) Write-Host "  ⚠  $m"       -ForegroundColor Yellow }
function Write-Fail  { param([string]$m) Write-Host "  ✖  $m"       -ForegroundColor Red    }
function Write-Info  { param([string]$m) Write-Host "     $m"        -ForegroundColor Gray   }

# ── Script block that runs on each remote host ────────────────────────────────
$RemoteCollector = {

    $ErrorActionPreference = 'SilentlyContinue'
    $row = [ordered]@{}

    # ── 1. Hostname & identity ────────────────────────────────────────────────
    $cs  = Get-CimInstance -ClassName Win32_ComputerSystem  -ErrorAction Stop
    $os  = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop

    $row['Hostname']        = $env:COMPUTERNAME
    $row['FQDN']            = try { [System.Net.Dns]::GetHostEntry('').HostName } catch { "$env:COMPUTERNAME" }
    $row['Domain']          = $cs.Domain
    $row['Workgroup']       = if ($cs.PartOfDomain) { '' } else { $cs.Workgroup }

    # ── 2. Operating System ───────────────────────────────────────────────────
    $row['OS_Caption']      = $os.Caption
    $row['OS_Version']      = $os.Version
    $row['OS_Build']        = $os.BuildNumber
    $row['OS_Architecture'] = $os.OSArchitecture
    $row['OS_Language']     = $os.MUILanguages -join ','

    # Friendly version tag used in the dashboard
    $tag = switch -Wildcard ($os.Caption) {
        '*2025*'    { 'WS 2025'    }
        '*2022*'    { 'WS 2022'    }
        '*2019*'    { 'WS 2019'    }
        '*2016*'    { 'WS 2016'    }
        '*2012 R2*' { 'WS 2012 R2' }
        '*2012*'    { 'WS 2012'    }
        '*2008 R2*' { 'WS 2008 R2' }
        '*2008*'    { 'WS 2008'    }
        default     { $os.Version  }
    }
    $row['OS_Tag']          = $tag

    # End-of-life detection (Microsoft EOS dates)
    $eolTags = @('WS 2008','WS 2008 R2','WS 2012','WS 2012 R2')
    $row['Is_EOL']          = ($tag -in $eolTags).ToString()
    $row['EOL_Risk']        = if ($tag -in $eolTags) { 'HIGH — No security updates' } else { 'OK' }

    # ── 3. Uptime & boot ─────────────────────────────────────────────────────
    $row['Last_Boot']       = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss')
    $row['Install_Date']    = $os.InstallDate.ToString('yyyy-MM-dd')
    $uptimeDays             = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 2)
    $row['Uptime_Days']     = $uptimeDays
    $row['Uptime_Status']   = if ($uptimeDays -gt 180) { 'WARN — Needs reboot (>180 days)' }
                              elseif ($uptimeDays -gt 90)  { 'NOTE — Consider reboot (>90 days)' }
                              else                          { 'OK' }

    # ── 4. IP addresses ───────────────────────────────────────────────────────
    $adapters = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.InterfaceAlias -notmatch 'Loopback' -and
                                $_.IPAddress     -ne '127.0.0.1' }

    $row['IP_Primary']      = ($adapters | Sort-Object InterfaceIndex | Select-Object -First 1).IPAddress
    $row['IP_All']          = ($adapters | Select-Object -ExpandProperty IPAddress) -join ' | '
    $row['NIC_Count']       = $adapters.Count

    # ── 5. Hardware ───────────────────────────────────────────────────────────
    $row['RAM_GB']          = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
    $row['RAM_Status']      = if ($cs.TotalPhysicalMemory / 1GB -lt 4) { 'WARN — Less than 4 GB' } else { 'OK' }

    $cpu                    = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue |
                              Select-Object -First 1
    $row['CPU_Name']        = $cpu.Name
    $row['CPU_Cores']       = $cpu.NumberOfCores
    $row['CPU_LogicalProcs']= $cpu.NumberOfLogicalProcessors
    $row['CPU_MaxMHz']      = $cpu.MaxClockSpeed

    $bios                   = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $row['Manufacturer']    = $cs.Manufacturer
    $row['Model']           = $cs.Model
    $row['BIOS_Version']    = $bios.SMBIOSBIOSVersion
    $row['Serial_Number']   = $bios.SerialNumber

    # ── 6. Disk space ─────────────────────────────────────────────────────────
    $disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue
    $diskParts = @()
    foreach ($d in $disks) {
        $totalGB = [math]::Round($d.Size      / 1GB, 1)
        $freeGB  = [math]::Round($d.FreeSpace / 1GB, 1)
        $freePct = if ($totalGB -gt 0) { [math]::Round(($freeGB / $totalGB) * 100, 0) } else { 0 }
        $status  = if ($freePct -lt 10) { 'CRITICAL' } elseif ($freePct -lt 20) { 'WARN' } else { 'OK' }
        $diskParts += "$($d.DeviceID) $($freeGB)GB free / $($totalGB)GB [$status]"
    }
    $row['Disks']           = $diskParts -join '  |  '
    $row['OS_Drive_Free_GB']= $disks | Where-Object { $_.DeviceID -eq $env:SystemDrive } |
                              ForEach-Object { [math]::Round($_.FreeSpace / 1GB, 1) }

    # ── 7. Pending updates (count only — fast) ───────────────────────────────
    try {
        $session   = New-Object -ComObject Microsoft.Update.Session
        $searcher  = $session.CreateUpdateSearcher()
        $results   = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
        $row['Updates_Pending']    = $results.Updates.Count
        $critCount = @($results.Updates | Where-Object { $_.MsrcSeverity -eq 'Critical' }).Count
        $row['Updates_Critical']   = $critCount
        $row['Update_Status']      = if ($critCount -gt 0) { "CRITICAL — $critCount critical update(s) pending" }
                                     elseif ($results.Updates.Count -gt 0) { "WARN — $($results.Updates.Count) update(s) pending" }
                                     else { 'OK — Up to date' }
    } catch {
        $row['Updates_Pending']  = 'N/A'
        $row['Updates_Critical'] = 'N/A'
        $row['Update_Status']    = "WUA Error: $($_.Exception.Message)"
    }

    # Last installed hotfix date
    try {
        $lastHF                  = Get-HotFix -ErrorAction Stop |
                                   Sort-Object InstalledOn -Descending |
                                   Select-Object -First 1
        $row['Last_Patch_Date']  = if ($lastHF.InstalledOn) { $lastHF.InstalledOn.ToString('yyyy-MM-dd') } else { 'Unknown' }
        $row['Last_Patch_KB']    = $lastHF.HotFixID
    } catch {
        $row['Last_Patch_Date']  = 'N/A'
        $row['Last_Patch_KB']    = 'N/A'
    }

    # ── 8. Scan timestamp ─────────────────────────────────────────────────────
    $row['Scan_Time']       = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $row['Scan_Status']     = 'Success'

    return $row
}

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
Write-Banner

# ── Validate and read the input CSV ──────────────────────────────────────────
Write-Step "Reading server list: $CsvPath"
$inputRows = Import-Csv -Path $CsvPath -ErrorAction Stop

if (-not ($inputRows | Get-Member -Name 'ComputerName' -ErrorAction SilentlyContinue)) {
    Write-Fail 'Input CSV must have a "ComputerName" column.'
    exit 1
}

# Deduplicate
$servers = $inputRows | Sort-Object ComputerName -Unique
Write-OK "$($servers.Count) server(s) loaded from CSV"

# ── Create output folder ──────────────────────────────────────────────────────
if (-not (Test-Path $OutputFolder)) {
    New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
}

if (-not $OutputFile) {
    $ts         = (Get-Date).ToString('yyyyMMdd_HHmmss')
    $OutputFile = "WinInventory_${ts}.csv"
}
$outputPath = Join-Path $OutputFolder $OutputFile

# ── Scan ──────────────────────────────────────────────────────────────────────
Write-Step "Starting scan (MaxParallel=$MaxParallel, Timeout=${TimeoutSeconds}s)..."
Write-Host ''

$results    = [System.Collections.Generic.List[PSCustomObject]]::new()
$jobs       = [System.Collections.Generic.List[hashtable]]::new()
$queue      = [System.Collections.Queue]::new()
foreach ($s in $servers) { $queue.Enqueue($s) }

$totalCount   = $servers.Count
$doneCount    = 0
$successCount = 0
$failCount    = 0
$startTime    = Get-Date

while ($queue.Count -gt 0 -or $jobs.Count -gt 0) {

    # ── Start new jobs up to MaxParallel ─────────────────────────────────────
    while ($queue.Count -gt 0 -and $jobs.Count -lt $MaxParallel) {
        $row     = $queue.Dequeue()
        $target  = $row.ComputerName.Trim()
        $isLocal = $target -in @($env:COMPUTERNAME, 'localhost', '127.0.0.1', '.')

        if ($isLocal) {
            # Run inline — no job overhead for local
            try {
                $data = & $RemoteCollector
                $data['ComputerName'] = $target
                $data['Environment']  = if ($row.PSObject.Properties['Environment']) { $row.Environment } else { '' }
                $data['Datacenter']   = if ($row.PSObject.Properties['Datacenter'])  { $row.Datacenter  } else { '' }
                $data['OwnerTeam']    = if ($row.PSObject.Properties['OwnerTeam'])   { $row.OwnerTeam   } else { '' }
                $results.Add([PSCustomObject]$data)
                $successCount++
                Write-OK "$target  [$($data['OS_Tag'])]  Uptime: $($data['Uptime_Days'])d  IP: $($data['IP_Primary'])  Updates: $($data['Updates_Pending'])"
            } catch {
                $results.Add([PSCustomObject][ordered]@{
                    ComputerName = $target; Scan_Status = "FAILED: $($_.Exception.Message)"; Scan_Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                })
                $failCount++
                Write-Fail "$target  —  $($_.Exception.Message)"
            }
            $doneCount++

        } else {
            # Remote job
            $icmParams = @{
                ComputerName = $target
                ScriptBlock  = $RemoteCollector
                AsJob        = $true
                ErrorAction  = 'Stop'
            }
            if ($Credential) { $icmParams['Credential'] = $Credential }

            try {
                $job = Invoke-Command @icmParams
                $jobs.Add(@{ Job=$job; Row=$row; Target=$target; Started=(Get-Date) })
            } catch {
                $results.Add([PSCustomObject][ordered]@{
                    ComputerName = $target; Scan_Status = "CONNECT FAILED: $($_.Exception.Message)"; Scan_Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                })
                $failCount++
                $doneCount++
                Write-Fail "$target  —  $($_.Exception.Message)"
            }
        }
    }

    # ── Harvest completed or timed-out jobs ───────────────────────────────────
    $toRemove = [System.Collections.Generic.List[hashtable]]::new()

    foreach ($item in $jobs) {
        $age       = ((Get-Date) - $item.Started).TotalSeconds
        $timedOut  = ($age -gt $TimeoutSeconds)
        $completed = ($item.Job.State -in 'Completed','Failed')

        if ($completed -or $timedOut) {
            try {
                if ($timedOut -and -not $completed) {
                    Stop-Job $item.Job -ErrorAction SilentlyContinue
                    throw "Timed out after ${TimeoutSeconds}s"
                }
                $data = Receive-Job $item.Job -ErrorAction Stop
                $data['ComputerName'] = $item.Target
                $data['Environment']  = if ($item.Row.PSObject.Properties['Environment']) { $item.Row.Environment } else { '' }
                $data['Datacenter']   = if ($item.Row.PSObject.Properties['Datacenter'])  { $item.Row.Datacenter  } else { '' }
                $data['OwnerTeam']    = if ($item.Row.PSObject.Properties['OwnerTeam'])   { $item.Row.OwnerTeam   } else { '' }
                $results.Add([PSCustomObject]$data)
                $successCount++
                Write-OK "$($item.Target)  [$($data['OS_Tag'])]  Uptime: $($data['Uptime_Days'])d  IP: $($data['IP_Primary'])  Updates: $($data['Updates_Pending'])"
            } catch {
                $results.Add([PSCustomObject][ordered]@{
                    ComputerName = $item.Target; Scan_Status = "FAILED: $($_.Exception.Message)"; Scan_Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                })
                $failCount++
                Write-Fail "$($item.Target)  —  $($_.Exception.Message)"
            } finally {
                Remove-Job $item.Job -Force -ErrorAction SilentlyContinue
            }

            $doneCount++
            $toRemove.Add($item)

            # Progress bar
            $pct = [math]::Round(($doneCount / $totalCount) * 100)
            Write-Progress -Activity 'VulnWatch — Scanning Windows servers' `
                           -Status   "$doneCount of $totalCount complete  ($successCount ok, $failCount failed)" `
                           -PercentComplete $pct
        }
    }

    foreach ($item in $toRemove) { $jobs.Remove($item) | Out-Null }

    # Don't spin the CPU
    if ($jobs.Count -ge $MaxParallel -or ($queue.Count -eq 0 -and $jobs.Count -gt 0)) {
        Start-Sleep -Milliseconds 400
    }
}

Write-Progress -Activity 'VulnWatch — Scanning Windows servers' -Completed

# ── Write CSV ─────────────────────────────────────────────────────────────────
Write-Host ''
Write-Step "Writing CSV..."

# Define a consistent, human-friendly column order
$columnOrder = @(
    'ComputerName','Hostname','FQDN','Domain','Workgroup',
    'Environment','Datacenter','OwnerTeam',
    'IP_Primary','IP_All','NIC_Count',
    'OS_Tag','OS_Caption','OS_Version','OS_Build','OS_Architecture','OS_Language',
    'Is_EOL','EOL_Risk',
    'Last_Boot','Install_Date','Uptime_Days','Uptime_Status',
    'RAM_GB','RAM_Status',
    'CPU_Name','CPU_Cores','CPU_LogicalProcs','CPU_MaxMHz',
    'Manufacturer','Model','BIOS_Version','Serial_Number',
    'OS_Drive_Free_GB','Disks',
    'Updates_Pending','Updates_Critical','Update_Status',
    'Last_Patch_Date','Last_Patch_KB',
    'Scan_Time','Scan_Status'
)

# Reorder columns and fill missing fields with empty string
$csvRows = $results | ForEach-Object {
    $r   = $_
    $obj = [ordered]@{}
    foreach ($col in $columnOrder) {
        $obj[$col] = if ($r.PSObject.Properties[$col]) { $r.$col } else { '' }
    }
    [PSCustomObject]$obj
}

$csvRows | Export-Csv -Path $outputPath -NoTypeInformation -Encoding UTF8 -Force

$elapsed = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1)

# ── Summary ───────────────────────────────────────────────────────────────────
Write-Host ''
Write-Host '  ─────────────────────────────────────────────' -ForegroundColor DarkGray
Write-Host '  SCAN COMPLETE' -ForegroundColor Cyan
Write-Host "  Total servers   : $totalCount"   -ForegroundColor White
Write-Host "  Successful      : $successCount" -ForegroundColor Green
if ($failCount -gt 0) {
    Write-Host "  Failed / Offline: $failCount"  -ForegroundColor Red
}
Write-Host "  Elapsed         : ${elapsed}s"   -ForegroundColor Gray

# Quick stats from successful results
$successful = @($results | Where-Object { $_.Scan_Status -eq 'Success' })
if ($successful.Count -gt 0) {
    Write-Host ''
    $eolCount  = @($successful | Where-Object { $_.Is_EOL -eq 'True' }).Count
    $critUpd   = @($successful | Where-Object { $_.Updates_Critical -gt 0 }).Count
    $highUptime= @($successful | Where-Object { [double]($_.Uptime_Days) -gt 180 }).Count
    $lowDisk   = @($successful | Where-Object { [double]($_.OS_Drive_Free_GB) -lt 10 }).Count

    Write-Host '  ── Fleet summary ─────────────────────────────' -ForegroundColor DarkGray
    if ($eolCount  -gt 0) { Write-Warn "EOL hosts (no patches)    : $eolCount" }   else { Write-OK "EOL hosts: 0" }
    if ($critUpd   -gt 0) { Write-Warn "Hosts with critical updates: $critUpd" }   else { Write-OK "No hosts with critical updates" }
    if ($highUptime -gt 0){ Write-Warn "Hosts uptime > 180 days   : $highUptime" } else { Write-OK "All hosts rebooted < 180 days" }
    if ($lowDisk   -gt 0) { Write-Warn "Hosts with <10 GB OS disk : $lowDisk" }    else { Write-OK "Disk space OK on all hosts" }

    # OS version breakdown
    Write-Host ''
    Write-Host '  ── OS version breakdown ──────────────────────' -ForegroundColor DarkGray
    $successful | Group-Object OS_Tag | Sort-Object Count -Descending | ForEach-Object {
        $eolMark = if ($_.Name -match '2008|2012') { '  ⚠ EOL' } else { '' }
        Write-Host ("  {0,-14} {1,4} host(s){2}" -f $_.Name, $_.Count, $eolMark) -ForegroundColor $(if ($eolMark) { 'Yellow' } else { 'Gray' })
    }
}

Write-Host ''
Write-OK "Results saved  →  $outputPath"
Write-Host ''
