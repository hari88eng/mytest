#Requires -Version 5.1
<#
.SYNOPSIS
    Reports March 2026 KB articles and OS build numbers per Windows Server
    version using the MSRC CVRF API v3.0 (JSON).

.DESCRIPTION
    Fetches https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Mar as JSON,
    then pivots on Remediation nodes where Type=2 (VendorFix) to produce a
    patch report grouped by Windows Server version showing:
        - KB Article
        - OS Build number after patching (FixedBuild)
        - Update sub-type  (Security Update, Cumulative Update, SSU…)
        - Superseded KB
        - Restart required
        - Number of CVEs addressed
        - Support / catalog URL

.PARAMETER OutputDir
    Folder for CSV and JSON exports. Default = current directory.

.PARAMETER Month
    MSRC month ID in YYYY-Mon format. Default = 2026-Mar.
    Change to test against published months e.g. "2026-Mar".

.EXAMPLE
    .\Get-MSRCKBReport.ps1

.EXAMPLE
    # Test against a published month first
    .\Get-MSRCKBReport.ps1 -Month 2026-Mar -OutputDir C:\Reports

.NOTES
    Remediation Type codes (Microsoft CVRF spec):
        0 = Workaround
        1 = Mitigation
        2 = VendorFix   ← this is the one carrying KB + FixedBuild
        3 = NoneAvailable
        4 = WillNotFix
#>

[CmdletBinding()]
param (
    [string] $OutputDir = ".",
    [string] $Month     = "2026-Mar"
)

# ── Bootstrap ──────────────────────────────────────────────────────────────────
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ErrorActionPreference = "Stop"

$ApiUrl    = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$Month"
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$CsvPath   = Join-Path $OutputDir "MSRC_${Month}_KBReport_$Timestamp.csv"
$JsonPath  = Join-Path $OutputDir "MSRC_${Month}_KBReport_$Timestamp.json"

# Target OS match strings — ORDER MATTERS: more specific (Core) entries must come before generic
# Value = friendly OS version label used in grouping/display
$TargetOS = [ordered]@{
    "Windows Server 2025 (Server Core installation)"    = "Windows Server 2025"
    "Windows Server 2025"                               = "Windows Server 2025"
    "Windows Server 2022 (Server Core installation)"    = "Windows Server 2022"
    "Windows Server 2022"                               = "Windows Server 2022"
    "Windows Server 2019 (Server Core installation)"    = "Windows Server 2019"
    "Windows Server 2019"                               = "Windows Server 2019"
    "Windows Server 2016 (Server Core installation)"    = "Windows Server 2016"
    "Windows Server 2016"                               = "Windows Server 2016"
    "Windows Server 2012 R2 (Server Core installation)" = "Windows Server 2012 R2"
    "Windows Server 2012 R2"                            = "Windows Server 2012 R2"
    "Windows Server 2012 (Server Core installation)"    = "Windows Server 2012"
    "Windows Server 2012"                               = "Windows Server 2012"
}

# Helper: derive installation type from the full product name string
function Get-InstallationType ([string]$ProductName) {
    if ($ProductName -like "*(Server Core installation)*") { return "Server Core" }
    else { return "Desktop Experience" }
}

# ── Banner ─────────────────────────────────────────────────────────────────────
Write-Host ""
Write-Host "╔════════════════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║  MSRC CVRF API v3.0  |  KB + Build Number Patch Report       ║" -ForegroundColor Cyan
Write-Host "╚════════════════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host "  Month : $Month"
Write-Host "  API   : $ApiUrl"
Write-Host "  Out   : $OutputDir"
Write-Host ""

# ── 1. Fetch JSON ──────────────────────────────────────────────────────────────
Write-Host "[1/4] Fetching MSRC feed ($Month) ..." -ForegroundColor Yellow

try {
    $response = Invoke-RestMethod -Uri $ApiUrl -Method Get -TimeoutSec 90 `
                                  -Headers @{ "Accept" = "application/json" }
    Write-Host "      OK — feed retrieved." -ForegroundColor Green
}
catch {
    $statusCode = $_.Exception.Response.StatusCode.value__
    if ($statusCode -eq 404) {
        Write-Warning "HTTP 404 — The '$Month' MSRC feed has not been published yet."
        Write-Warning "Use -Month with an already-published month to test (e.g. -Month 2026-Mar)."
        exit 0
    }
    Write-Error "Failed to fetch feed: $_"
    exit 1
}

# ── 2. Build ProductID → FullProductName map ───────────────────────────────────
Write-Host "[2/4] Building product map ..." -ForegroundColor Yellow

$productMap = @{}
foreach ($branch in $response.ProductTree.Branch) {
    foreach ($item in $branch.Items) {
        # Items can be nested (Branch > Items > Items)
        if ($item.Items) {
            foreach ($child in $item.Items) {
                $productMap[$child.ProductID] = $child.Value
            }
        }
        else {
            $productMap[$item.ProductID] = $item.Value
        }
    }
}

# Also grab FullProductName list if present (flat list in some responses)
if ($response.ProductTree.FullProductName) {
    foreach ($fpn in $response.ProductTree.FullProductName) {
        if (-not $productMap.Contains($fpn.ProductID)) {
            $productMap[$fpn.ProductID] = $fpn.Value
        }
    }
}

# Map each ProductID to a friendly OS label
$productOSLabel = @{}
foreach ($kv in $productMap.GetEnumerator()) {
    foreach ($osKey in $TargetOS.Keys) {
        if ($kv.Value -like "*$osKey*") {
            $productOSLabel[$kv.Key] = $osKey
            break
        }
    }
}

Write-Host "      Total products in feed   : $($productMap.Count)"
Write-Host "      Matched target server IDs: $($productOSLabel.Count)"

if ($productOSLabel.Count -eq 0) {
    Write-Warning "No Windows Server product IDs matched. Exiting."
    exit 0
}

# ── 3. Walk Vulnerabilities → Remediations (Type=2 VendorFix only) ────────────
Write-Host "[3/4] Extracting KB / build-number records ..." -ForegroundColor Yellow

# Key = "OSLabel||KBnumber"  → accumulates CVEs + keeps richest FixedBuild
$kbTable = [ordered]@{}

foreach ($vuln in $response.Vulnerability) {
    $cveId = $vuln.CVE

    foreach ($rem in $vuln.Remediations) {

        # Type 2 = VendorFix — only these have KB + FixedBuild
        if ($rem.Type -ne 2) { continue }

        $kbRaw      = "$($rem.Description.Value)".Trim()
        if ($kbRaw -notmatch '^\d{6,7}$') { continue }   # skip non-KB descriptions
        $kbArticle  = "KB$kbRaw"

        $fixedBuild = if ($rem.FixedBuild)   { $rem.FixedBuild }              else { "" }
        $supercedes = if ($rem.Supercedence) { "KB$($rem.Supercedence)" }     else { "" }
        $subType    = if ($rem.SubType)      { $rem.SubType }                 else { "Security Update" }
        $restart    = if ($rem.RestartRequired.Value) { $rem.RestartRequired.Value } else { "Unknown" }
        $url        = if ($rem.URL)          { $rem.URL }                     else { "" }

        # ProductIDs this remediation applies to
        $remPids = @()
        if ($rem.ProductID)        { $remPids += $rem.ProductID }
        if ($rem.ProductStatuses)  {
            foreach ($ps in $rem.ProductStatuses) {
                $remPids += $ps.ProductID
            }
        }

        foreach ($remPid in $remPids) {
            if (-not $productOSLabel.Contains($remPid)) { continue }

            $osLabel      = $productOSLabel[$remPid]
            $prodName     = $productMap[$remPid]
            $installType  = Get-InstallationType $prodName
            $tableKey     = "$osLabel||$installType||$kbArticle"

            if (-not $kbTable.Contains($tableKey)) {
                $kbTable[$tableKey] = [PSCustomObject]@{
                    OSVersion        = $osLabel
                    InstallationType = $installType
                    ProductName      = $prodName
                    KBArticle        = $kbArticle
                    FixedBuild       = $fixedBuild
                    SubType          = $subType
                    SupersedesKB     = $supercedes
                    RestartRequired  = $restart
                    SupportURL       = $url
                    CVEs             = [System.Collections.Generic.List[string]]::new()
                }
            }

            # Prefer non-empty FixedBuild
            if ($fixedBuild -and -not $kbTable[$tableKey].FixedBuild) {
                $kbTable[$tableKey].FixedBuild = $fixedBuild
            }

            # Accumulate CVEs addressed by this KB
            if ($cveId -and -not $kbTable[$tableKey].CVEs.Contains($cveId)) {
                $kbTable[$tableKey].CVEs.Add($cveId) | Out-Null
            }
        }
    }
}

# Flatten to export-friendly objects
$report = $kbTable.Values | ForEach-Object {
    [PSCustomObject]@{
        OSVersion        = $_.OSVersion
        InstallationType = $_.InstallationType
        ProductName      = $_.ProductName
        KBArticle        = $_.KBArticle
        FixedBuild       = $_.FixedBuild
        SubType          = $_.SubType
        SupersedesKB     = $_.SupersedesKB
        RestartRequired  = $_.RestartRequired
        CVECount         = $_.CVEs.Count
        CVEsAddressed    = ($_.CVEs | Sort-Object) -join "; "
        SupportURL       = $_.SupportURL
    }
} | Sort-Object OSVersion, InstallationType, KBArticle

Write-Host "      Total KB records : $($report.Count)" -ForegroundColor Green

# ── 4. Console output ──────────────────────────────────────────────────────────
Write-Host ""
Write-Host "══════════════════════════  PATCH REPORT — $Month  ═══════════════════════════" -ForegroundColor Cyan

if ($report.Count -eq 0) {
    Write-Host ""
    Write-Host "  No VendorFix KB records found for the targeted Windows Server versions." -ForegroundColor Red
    Write-Host ""
    Write-Host "  Diagnostic — showing ALL Remediation Type values present in this feed:" -ForegroundColor Yellow
    $typeFreq = @{}
    foreach ($vuln in $response.Vulnerability) {
        foreach ($rem in $vuln.Remediations) {
            $t = "$($rem.Type)"
            $typeFreq[$t] = ($typeFreq[$t] -as [int]) + 1
        }
    }
    $typeFreq.GetEnumerator() | Sort-Object Name |
        ForEach-Object { Write-Host ("    Type {0,2}  =  {1} occurrences" -f $_.Name, $_.Value) }

    Write-Host ""
    Write-Host "  Diagnostic — first 5 ProductIDs in feed:" -ForegroundColor Yellow
    $productMap.GetEnumerator() | Select-Object -First 5 |
        ForEach-Object { Write-Host "    $($_.Key)  →  $($_.Value)" }
}
else {
    # Unique OS versions in feed order
    $osVersionsInOrder = $TargetOS.Values | Select-Object -Unique

    foreach ($osKey in $osVersionsInOrder) {
        $osGroup = @($report | Where-Object { $_.OSVersion -eq $osKey })
        if ($osGroup.Count -eq 0) { continue }

        Write-Host ""
        Write-Host "  ╔═  $osKey" -ForegroundColor Cyan

        # Sub-group by installation type: Desktop Experience first, then Server Core
        foreach ($installType in @("Desktop Experience", "Server Core")) {
            $typeGroup = @($osGroup | Where-Object { $_.InstallationType -eq $installType })
            if ($typeGroup.Count -eq 0) { continue }

            $typeColor = if ($installType -eq "Server Core") { "Magenta" } else { "Yellow" }
            Write-Host ""
            Write-Host "    ├─ $installType  ($($typeGroup.Count) KB(s))" -ForegroundColor $typeColor
            Write-Host ""

            $typeGroup | Format-Table `
                @{L="KB Article";  E={$_.KBArticle};        W=12},
                @{L="Fixed Build"; E={$_.FixedBuild};        W=26},
                @{L="Type";        E={$_.SubType};           W=20},
                @{L="Supersedes";  E={$_.SupersedesKB};      W=13},
                @{L="Restart";     E={$_.RestartRequired};   W=8 },
                @{L="CVEs";        E={$_.CVECount};          W=5 },
                @{L="Support URL"; E={$_.SupportURL};        W=55} `
                -AutoSize
        }
    }

    # Summary
    Write-Host "══════════════════════════  SUMMARY  ════════════════════════════" -ForegroundColor Cyan
    Write-Host ""
    $summaryRows = foreach ($osKey in ($osVersionsInOrder)) {
        foreach ($installType in @("Desktop Experience", "Server Core")) {
            $g = @($report | Where-Object { $_.OSVersion -eq $osKey -and $_.InstallationType -eq $installType })
            if ($g.Count -eq 0) { continue }
            [PSCustomObject]@{
                "OS Version"           = $osKey
                "Installation Type"    = $installType
                "KB Count"             = $g.Count
                "Total CVEs"           = ($g | Measure-Object CVECount -Sum).Sum
                "Fixed Build(s)"       = ($g.FixedBuild | Where-Object { $_ } | Select-Object -Unique) -join " / "
                "KB Articles"          = ($g.KBArticle) -join ", "
            }
        }
    }
    $summaryRows | Format-Table -AutoSize

    # Export
    $report | Export-Csv     -Path $CsvPath  -NoTypeInformation -Encoding UTF8
    #$report | ConvertTo-Json -Depth 5 | Out-File -FilePath $JsonPath -Encoding UTF8

    Write-Host "  [+] CSV  saved : $CsvPath"  -ForegroundColor Green
    #Write-Host "  [+] JSON saved : $JsonPath" -ForegroundColor Green
}

Write-Host ""
Write-Host "Done." -ForegroundColor Cyan