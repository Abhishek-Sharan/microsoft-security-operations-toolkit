<#
.SYNOPSIS
Assesses Microsoft Sentinel content for migration to the Integrated Security Operations Center (ISOC) model.

.DESCRIPTION
Inventories Sentinel analytics rules, workbooks, Logic App playbooks,
automation rules, data connectors, summary rules, and data collection rules.
It identifies query references to Defender XDR tables and produces action-oriented findings
for manual/automatic custom-detection migration.

It also validates the scriptable prerequisites from the Microsoft Learn guide
"Transition an existing Microsoft Sentinel deployment to ISOC":
table retention alignment, dedicated cluster and commitment-tier billing impact,
saved/hunting queries, Sentinel repository (CI/CD) connections, Sentinel role assignments,
playbook identities, and 30-day Defender table ingestion per workspace.
Portal-only and commercial steps are listed in a manual prerequisites checklist.

The script is read-only. It only issues GET requests and read-only Log Analytics queries.

Run this script in Azure Cloud Shell (PowerShell) while authenticated to Azure.

.PARAMETER OutputDirectory
Directory for the consolidated report and supporting data. Defaults to the current directory.

.PARAMETER SkipIngestionQuery
Skips the 30-day Usage query per workspace (requires Az.OperationalInsights and Log Analytics read access).

.NOTES
SOC optimization portal recommendations are refreshed periodically and may not be visible
through ARM APIs. Use this report together with the Defender portal SOC optimization page.
Preview behavior is subject to change.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string] $OutputDirectory = (Get-Location),

    [Parameter()]
    [switch] $SkipIngestionQuery
)

$ErrorActionPreference = 'Stop'

# ================== DISCLAIMER ==================
$disclaimer = @"
DISCLAIMER:
The author of this script provides it "as is" without any guarantees or warranties of any kind.
By using this script, you acknowledge that you are solely responsible for any damage, data loss,
or other issues that may arise from its execution.
It is your responsibility to thoroughly test the script in a controlled environment before
deploying it in a production setting.
The author will not be held liable for any consequences resulting from the use of this script.
Use at your own risk.
"@

Write-Host $disclaimer -ForegroundColor Yellow

$consent = Read-Host 'Do you consent to scan all accessible Azure subscriptions and their Sentinel-enabled workspaces? (Y/N)'
if ($consent -notmatch '(?i)^(Y|Yes)$') {
    Write-Host 'Assessment cancelled. No subscription data was scanned.' -ForegroundColor Cyan
    exit 0
}

$knownDefenderTables = @(
    'AlertEvidence','AlertInfo','AzureActivity',
    'BehaviorEntities','BehaviorInfo',
    'CloudStorageEvents','CloudStorageAggregatedEventsV2','CloudPolicyEnforcementEvents',
    'CloudKeyVaultEvents','CloudKeyVaultRawEvents','CloudHttpIncomingEvents','CloudProcessEvents',
    'CloudStorageAggregatedEvents','CloudAuditEvents','CloudDnsEvents',
    'CloudAppEvents','OAuthAppInfo',
    'DeviceEvents','DeviceFileCertificateInfo','DeviceFileEvents','DeviceImageLoadEvents','DeviceInfo',
    'DeviceLogonEvents','DeviceNetworkEvents','DeviceNetworkInfo','DeviceProcessEvents',
    'DeviceRegistryEvents','DisruptionAndResponseEvents',
    'IdentityAccountInfo','IdentityDirectoryEvents','IdentityEvents','IdentityInfo',
    'IdentityLogonEvents','IdentityQueryEvents',
    'CallActivityEvents','CampaignInfo','EmailAttachmentInfo','EmailEvents','EmailPostDeliveryEvents',
    'EmailUrlInfo','FileMaliciousContentInfo','MessageEvents','MessagePostDeliveryEvents',
    'MessageUrlInfo','UrlClickEvents',
    'AADSignInEventsBeta','AADSpnSignInEventsBeta','AADUserRiskEvents',
    'ExposureGraphEdges','ExposureGraphNodes'
)

$jsonTableColumns = @{
    'DeviceNetworkInfo' = @('ConnectedNetworks','DefaultGateways','DnsAddresses','IPAddresses')
    'DeviceNetworkEvents' = @('AdditionalFields')
    'DeviceProcessEvents' = @('AdditionalFields')
    'DeviceInfo' = @('AdditionalFields','LoggedOnUsers')
    'DeviceFileEvents' = @('AdditionalFields')
    'DeviceLogonEvents' = @('AdditionalFields')
    'DeviceEvents' = @('AdditionalFields')
    'AlertEvidence' = @('AdditionalFields')
    'EmailEvents' = @('AdditionalFields')
}

$directTableAliases = @{
    'SecurityAlert' = @('AlertInfo','AlertEvidence')
    'SigninLogs' = @('AADSignInEventsBeta')
    'AuditLogs' = @('CloudAppEvents')
    'OfficeActivity' = @('CloudAppEvents')
}

$artifacts = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$inventory = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$workspaceProfiles = [System.Collections.Generic.List[object]]::new()
$roleDefinitionNames = @{}
$ingestionQueryAvailable = (-not $SkipIngestionQuery) -and [bool](Get-Command Invoke-AzOperationalInsightsQuery -ErrorAction SilentlyContinue)
if (-not $SkipIngestionQuery -and -not $ingestionQueryAvailable) {
    Write-Host 'Az.OperationalInsights is not available; 30-day ingestion checks will be skipped.' -ForegroundColor Yellow
}

function Invoke-ArmList {
    param(
        [Parameter(Mandatory)] [string] $Uri
    )

    $results = [System.Collections.Generic.List[object]]::new()
    $nextUri = $Uri
    while ($nextUri) {
        try {
            $response = Invoke-AzRestMethod -Uri $nextUri -Method GET
            $payload = $response.Content | ConvertFrom-Json -Depth 100
            if ($payload.value) {
                foreach ($item in @($payload.value)) { $results.Add($item) }
            }
            elseif ($payload.id) {
                $results.Add($payload)
            }
            $nextUri = $payload.nextLink
        }
        catch {
            $script:errors.Add([pscustomobject]@{
                Area = 'ARM API'
                Target = $nextUri
                Error = $_.Exception.Message
            })
            break
        }
    }
    return $results
}

function Add-Finding {
    param(
        [ValidateSet('Critical','High','Medium','Low','Info')]
        [string] $Severity,
        [string] $Area,
        [string] $Artifact,
        [string] $Table,
        [string] $Recommendation,
        [string] $Evidence,
        [string] $ResourceId,
        [string] $Phase,
        [string] $Owner,
        [string] $Validation
    )
    if (-not $Phase) {
        $Phase = switch -Regex ($Area) {
            'Analytic|Detection|Hunting|Summary|Table|KQL|NRT|Multi-workspace' { '2. Remediate detections'; break }
            'Workbook|Playbook|Automation|DCR|KQL|ingestion|Table' { '3. Update dependent content'; break }
            default { '1. Establish prerequisites' }
        }
    }
    if (-not $Owner) {
        $Owner = switch -Regex ($Area) {
            'Analytic|Hunting|Summary|Detection|Table|KQL|NRT|Multi-workspace' { 'Detection Engineering'; break }
            'Workbook' { 'SOC Reporting'; break }
            'Playbook|Automation' { 'SOAR Engineering'; break }
            'DCR|Table|ingestion' { 'Data Engineering'; break }
            default { 'SOC Platform Owner' }
        }
    }
    if (-not $Validation) {
        $Validation = 'Complete the recommended update, test in the Defender portal, and document evidence before closing this finding.'
    }
    $script:findings.Add([pscustomobject]@{
        Severity = $Severity
        Area = $Area
        Artifact = $Artifact
        Table = $Table
        Recommendation = $Recommendation
        Evidence = $Evidence
        ResourceId = $ResourceId
        Phase = $Phase
        Owner = $Owner
        Validation = $Validation
    })
}

function Get-TableReferences {
    param([AllowNull()][string] $Text)
    if (-not $Text) { return @() }
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $candidateNames = @($knownDefenderTables) + @($directTableAliases.Keys) +
        @('SecurityAlert','SecurityIncident','BehaviorAnalytics','ADAssessmentRecommendation',
          'ThreatIntelIndicators','CommonSecurityLog','Syslog','AzureActivity')
    $patterns = @($candidateNames | ForEach-Object { [regex]::Escape($_) })
    $patterns += '_Im_[A-Za-z0-9_]+','_Im[A-Za-z0-9_]+','[A-Za-z]+_CL'
    foreach ($pattern in $patterns) {
        foreach ($match in [regex]::Matches($Text, "(?<![A-Za-z0-9_])$pattern(?![A-Za-z0-9_])")) {
            $names.Add($match.Value) | Out-Null
        }
    }
    return @($names)
}

function Get-MarkdownTableName {
    param([string] $Text)
    if ($Text.Length -gt 120) { return $Text.Substring(0,120).Replace('|','\|') }
    return $Text.Replace('|','\|')
}

function Get-RoleDefinitionName {
    param([string] $RoleDefinitionId)
    if (-not $script:roleDefinitionNames.ContainsKey($RoleDefinitionId)) {
        $name = ''
        try {
            $response = Invoke-AzRestMethod -Uri "https://management.azure.com$($RoleDefinitionId)?api-version=2022-04-01" -Method GET
            $name = [string](($response.Content | ConvertFrom-Json).properties.roleName)
        }
        catch {
            $name = ''
        }
        $script:roleDefinitionNames[$RoleDefinitionId] = $name
    }
    return $script:roleDefinitionNames[$RoleDefinitionId]
}

function ConvertTo-XmlSafeText {
    param([AllowNull()] $Value, [int] $MaxLength = 32000)
    if ($null -eq $Value) { return '' }
    $text = if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { @($Value) -join ';' } else { [string]$Value }
    $text = [regex]::Replace($text, '[^\x09\x0A\x0D\x20-\uD7FF\uE000-\uFFFD]', '')
    if ($text.Length -gt $MaxLength) { $text = $text.Substring(0, $MaxLength - 15) + ' ...[truncated]' }
    $escaped = [System.Security.SecurityElement]::Escape($text)
    if ($null -eq $escaped) { return '' }
    return $escaped
}

function Get-ExcelColumnName {
    param([int] $Index)
    $name = ''
    $n = $Index + 1
    while ($n -gt 0) {
        $remainder = ($n - 1) % 26
        $name = "$([char](65 + $remainder))$name"
        $n = [int][math]::Floor(($n - 1) / 26)
    }
    return $name
}

# Writes a dependency-free .xlsx (one sheet per entry, bold header, frozen header row, filter).
function Export-SimpleXlsx {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Sheets
    )

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    $relNs = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $xmlHeader = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'

    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($Path, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        $writeEntry = {
            param([string] $Name, [string] $Content)
            $entry = $zip.CreateEntry($Name)
            $writer = [System.IO.StreamWriter]::new($entry.Open(), $utf8)
            try { $writer.Write($Content) } finally { $writer.Dispose() }
        }

        $sheetNames = @($Sheets.Keys | ForEach-Object { (($_ -replace '[\[\]:*?/\\]', '_')).Substring(0, [math]::Min(31, $_.Length)) })
        $contentTypes = [System.Text.StringBuilder]::new()
        $workbookSheets = [System.Text.StringBuilder]::new()
        $workbookRels = [System.Text.StringBuilder]::new()

        $sheetIndex = 0
        foreach ($key in @($Sheets.Keys)) {
            $sheetIndex++
            $rows = @($Sheets[$key])
            $columns = [System.Collections.Generic.List[string]]::new()
            foreach ($row in $rows) {
                foreach ($propertyName in $row.PSObject.Properties.Name) {
                    if (-not $columns.Contains($propertyName)) { $columns.Add($propertyName) }
                }
            }

            $sb = [System.Text.StringBuilder]::new()
            [void]$sb.Append("$xmlHeader<worksheet xmlns=""$ns"">")
            if ($rows.Count -eq 0 -or $columns.Count -eq 0) {
                [void]$sb.Append('<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>No data</t></is></c></row></sheetData>')
            }
            else {
                [void]$sb.Append('<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>')
                for ($c = 0; $c -lt $columns.Count; $c++) {
                    $maxLength = $columns[$c].Length
                    foreach ($sample in @($rows | Select-Object -First 200)) {
                        $length = ([string]$sample.($columns[$c])).Length
                        if ($length -gt $maxLength) { $maxLength = $length }
                    }
                    $width = [math]::Min([math]::Max($maxLength + 2, 10), 60)
                    [void]$sb.Append("<col min=""$($c + 1)"" max=""$($c + 1)"" width=""$width"" customWidth=""1""/>")
                }
                [void]$sb.Append('</cols><sheetData><row r="1">')
                for ($c = 0; $c -lt $columns.Count; $c++) {
                    [void]$sb.Append("<c r=""$(Get-ExcelColumnName $c)1"" t=""inlineStr"" s=""1""><is><t>$(ConvertTo-XmlSafeText $columns[$c])</t></is></c>")
                }
                [void]$sb.Append('</row>')
                $rowNumber = 1
                foreach ($row in $rows) {
                    $rowNumber++
                    [void]$sb.Append("<row r=""$rowNumber"">")
                    for ($c = 0; $c -lt $columns.Count; $c++) {
                        $value = $row.($columns[$c])
                        if ($null -eq $value -or ($value -is [string] -and $value -eq '')) { continue }
                        $ref = "$(Get-ExcelColumnName $c)$rowNumber"
                        if ($value -is [int] -or $value -is [long] -or $value -is [double] -or $value -is [decimal]) {
                            $number = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $value)
                            [void]$sb.Append("<c r=""$ref"" s=""2""><v>$number</v></c>")
                        }
                        else {
                            [void]$sb.Append("<c r=""$ref"" t=""inlineStr"" s=""2""><is><t xml:space=""preserve"">$(ConvertTo-XmlSafeText $value)</t></is></c>")
                        }
                    }
                    [void]$sb.Append('</row>')
                }
                [void]$sb.Append("</sheetData><autoFilter ref=""A1:$(Get-ExcelColumnName ($columns.Count - 1))$($rows.Count + 1)""/>")
            }
            [void]$sb.Append('</worksheet>')

            & $writeEntry "xl/worksheets/sheet$sheetIndex.xml" $sb.ToString()
            [void]$contentTypes.Append("<Override PartName=""/xl/worksheets/sheet$sheetIndex.xml"" ContentType=""application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml""/>")
            [void]$workbookSheets.Append("<sheet name=""$(ConvertTo-XmlSafeText $sheetNames[$sheetIndex - 1])"" sheetId=""$sheetIndex"" r:id=""rId$sheetIndex""/>")
            [void]$workbookRels.Append("<Relationship Id=""rId$sheetIndex"" Type=""$relNs/worksheet"" Target=""worksheets/sheet$sheetIndex.xml""/>")
        }

        $stylesRelId = $sheetIndex + 1
        [void]$workbookRels.Append("<Relationship Id=""rId$stylesRelId"" Type=""$relNs/styles"" Target=""styles.xml""/>")

        & $writeEntry '[Content_Types].xml' ("$xmlHeader<Types xmlns=""http://schemas.openxmlformats.org/package/2006/content-types""><Default Extension=""rels"" ContentType=""application/vnd.openxmlformats-package.relationships+xml""/><Default Extension=""xml"" ContentType=""application/xml""/><Override PartName=""/xl/workbook.xml"" ContentType=""application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml""/><Override PartName=""/xl/styles.xml"" ContentType=""application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml""/>$($contentTypes.ToString())</Types>")
        & $writeEntry '_rels/.rels' "$xmlHeader<Relationships xmlns=""http://schemas.openxmlformats.org/package/2006/relationships""><Relationship Id=""rId1"" Type=""$relNs/officeDocument"" Target=""xl/workbook.xml""/></Relationships>"
        & $writeEntry 'xl/workbook.xml' "$xmlHeader<workbook xmlns=""$ns"" xmlns:r=""$relNs""><sheets>$($workbookSheets.ToString())</sheets></workbook>"
        & $writeEntry 'xl/_rels/workbook.xml.rels' "$xmlHeader<Relationships xmlns=""http://schemas.openxmlformats.org/package/2006/relationships"">$($workbookRels.ToString())</Relationships>"
        & $writeEntry 'xl/styles.xml' ("$xmlHeader<styleSheet xmlns=""$ns""><fonts count=""2""><font><sz val=""11""/><name val=""Calibri""/></font><font><b/><color rgb=""FFFFFFFF""/><sz val=""11""/><name val=""Calibri""/></font></fonts><fills count=""3""><fill><patternFill patternType=""none""/></fill><fill><patternFill patternType=""gray125""/></fill><fill><patternFill patternType=""solid""><fgColor rgb=""FF0078D4""/><bgColor indexed=""64""/></patternFill></fill></fills><borders count=""1""><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count=""1""><xf numFmtId=""0"" fontId=""0"" fillId=""0"" borderId=""0""/></cellStyleXfs><cellXfs count=""3""><xf numFmtId=""0"" fontId=""0"" fillId=""0"" borderId=""0"" xfId=""0""/><xf numFmtId=""0"" fontId=""1"" fillId=""2"" borderId=""0"" xfId=""0"" applyFont=""1"" applyFill=""1""/><xf numFmtId=""0"" fontId=""0"" fillId=""0"" borderId=""0"" xfId=""0"" applyAlignment=""1""><alignment vertical=""top"" wrapText=""1""/></xf></cellXfs><cellStyles count=""1""><cellStyle name=""Normal"" xfId=""0"" builtinId=""0""/></cellStyles></styleSheet>")
    }
    finally {
        $zip.Dispose()
    }
}

try {
    $context = Get-AzContext -ErrorAction Stop
}
catch {
    throw 'Azure login context was not found. Run Connect-AzAccount before executing this script.'
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$runStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportBase = Join-Path $OutputDirectory ("Sentinel-ISOC-Assessment-$runStamp")

$subscriptions = @(Get-AzSubscription -ErrorAction Stop |
    Where-Object { $_.State -eq 'Enabled' } |
    Sort-Object Name,Id)
if ($subscriptions.Count -eq 0) {
    throw 'No enabled Azure subscriptions are available to the authenticated identity.'
}

$scannedSubscriptions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$sentinelWorkspaceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$scannedResourceGroups = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($subscription in $subscriptions) {
    $subscriptionId = [string]$subscription.Id
    Write-Host "Scanning subscription: $($subscription.Name) [$subscriptionId]" -ForegroundColor Cyan
    Set-AzContext -SubscriptionId $subscriptionId -ErrorAction Stop | Out-Null
    $scannedSubscriptions.Add($subscriptionId) | Out-Null

    $resourceGroups = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourcegroups?api-version=2021-04-01"

    foreach ($resourceGroup in $resourceGroups) {
        $resourceGroupName = [string]$resourceGroup.name
        $workspaces = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$resourceGroupName/providers/Microsoft.OperationalInsights/workspaces?api-version=2022-10-01"
        if ($workspaces.Count -eq 0) { continue }

        $solutions = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$resourceGroupName/providers/Microsoft.OperationsManagement/solutions?api-version=2015-11-01-preview"
        $solutionWorkspaceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($solution in $solutions) {
            $solutionName = [string]$solution.name
            $planName = if ($solution.plan -and $solution.plan.name) { [string]$solution.plan.name } else { '' }
            $isSentinelSolution = ($solutionName -match '(?i)securityinsights|sentinel') -or
                                  ($planName -match '(?i)securityinsights|sentinel')
            if ($isSentinelSolution -and $solution.properties -and $solution.properties.workspaceResourceId) {
                $solutionWorkspaceIds.Add([string]$solution.properties.workspaceResourceId) | Out-Null
            }
        }

        $rgHasSentinel = $false
        foreach ($workspace in $workspaces) {
        $workspaceId = $workspace.id
        $workspaceName = $workspace.name

        $sentinelEnabled = $solutionWorkspaceIds.Contains($workspaceId)
        if (-not $sentinelEnabled) {
            try {
                $onboarding = Invoke-AzRestMethod -Uri "$workspaceId/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2023-11-01" -Method GET
                $sentinelEnabled = $onboarding.StatusCode -eq 200
            }
            catch {
                $sentinelEnabled = $false
            }
        }
        if (-not $sentinelEnabled) {
            try {
                $sentinelContent = Invoke-AzRestMethod -Uri "$workspaceId/providers/Microsoft.SecurityInsights/alertRules?api-version=2023-11-01" -Method GET
                $sentinelEnabled = $sentinelContent.StatusCode -eq 200
            }
            catch {
                $sentinelEnabled = $false
            }
        }
        if (-not $sentinelEnabled) { continue }
        $sentinelWorkspaceIds.Add($workspaceId) | Out-Null
        $rgHasSentinel = $true
        Write-Host "  Sentinel workspace: $workspaceName" -ForegroundColor Green

        $inventory.Add([pscustomobject]@{
            SubscriptionId = $subscriptionId
            ResourceId = $workspaceId
            Type = 'Log Analytics workspace'
            Name = $workspaceName
            Enabled = $true
            Location = $workspace.location
        })

        $base = "$workspaceId/providers/Microsoft.SecurityInsights"
        $baseApi = '2023-11-01'

        $analyticRules = Invoke-ArmList -Uri "https://management.azure.com$base/alertRules?api-version=$baseApi"
        foreach ($rule in $analyticRules) {
            $properties = $rule.properties
            $query = [string]$properties.query
            $kind = [string]$rule.kind
            $enabled = [bool]$properties.enabled
            $frequency = [string]$properties.queryFrequency
            $period = [string]$properties.queryPeriod
            $refs = Get-TableReferences -Text $query
            $affectedRuleTables = @($refs | Where-Object { $_ -in $knownDefenderTables })

            $crossWorkspace = ($query -match 'workspace\s*\(') -or ($query -match 'union\s+workspace')
            $nestedFunction = ($query -match '_[A-Za-z0-9]+\s*\(') -and ($query -match 'let\s+[A-Za-z0-9_]+')
            $nrt = ($kind -ieq 'NRT') -or ($frequency -ieq 'PT5M')
            $unsupportedSchedule = $false
            $frequencyMinutes = 0
            if ($frequency -match 'PT([0-9]+)M') { $frequencyMinutes = [int]$Matches[1] }
            elseif ($frequency -match 'PT([0-9]+)H') { $frequencyMinutes = [int]$Matches[1] * 60 }
            elseif ($frequency -match 'P([0-9]+)D') { $frequencyMinutes = [int]$Matches[1] * 1440 }
            if ($frequencyMinutes -ne 0 -and $frequencyMinutes -notin @(60,180,720,1440) -and -not $nrt) {
                $unsupportedSchedule = $true
            }

            $eligible = $enabled -and -not $crossWorkspace -and -not $unsupportedSchedule
            $status = if ($affectedRuleTables.Count -eq 0) {
                'No affected Defender XDR table detected - portal/tenant review required'
            }
            elseif ($nrt) {
                'Manual review - NRT/continuous constraints'
            }
            elseif ($eligible) {
                'Potentially eligible for automatic migration'
            }
            else {
                'Manual conversion likely'
            }

            $artifact = [pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Analytic rule'
                Name = $rule.name
                ResourceId = $rule.id
                Enabled = $enabled
                Status = $status
                Tables = (@($refs) -join ';')
                Query = $query
                Frequency = $frequency
                Period = $period
                Severity = $properties.severity
                Kind = $kind
            }
            $artifacts.Add($artifact)
            $inventory.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                ResourceId = $rule.id
                Type = 'Analytic rule'
                Name = $rule.name
                Enabled = $enabled
                Location = $rule.location
            })

            if ($crossWorkspace) {
                if ($affectedRuleTables.Count -gt 0) {
                    Add-Finding 'Critical' 'Analytic rule' $rule.name (@($affectedRuleTables) -join ';') 'Do not rely on automatic migration; redesign for one local Defender XDR tenant or retain the Sentinel rule.' 'Query contains workspace() or a cross-workspace union and references an affected Defender XDR table.' $rule.id
                }
            }
            elseif ($unsupportedSchedule -and $affectedRuleTables.Count -gt 0) {
                Add-Finding 'High' 'Analytic rule' $rule.name '' "Map the query to the closest custom-detection frequency (Continuous/NRT, hourly, 3-hour, 12-hour, or 24-hour)." "Current frequency $frequency is not represented directly by custom detections." $rule.id
            }
            elseif ($nrt -and $affectedRuleTables.Count -gt 0) {
                Add-Finding 'High' 'Analytic rule' $rule.name '' 'Validate limited Continuous (NRT) operators and single-table constraints; otherwise use a scheduled custom detection.' 'Rule is NRT or uses a short query frequency.' $rule.id
            }
            elseif ($eligible -and $affectedRuleTables.Count -gt 0) {
                Add-Finding 'Medium' 'Analytic rule' $rule.name '' 'Evaluate using the SOC optimization migration tool, compare alerts and automation, then complete migration only after validation.' 'Heuristic checks found no cross-workspace dependency or unsupported scheduling; this is not a confirmed portal eligibility result.' $rule.id
            }

            foreach ($table in $refs) {
                if ($table -in $knownDefenderTables) {
                    Add-Finding 'Info' 'Table dependency' $rule.name $table 'Plan to validate the query against the corresponding Advanced Hunting table and update JSON/field references.' 'Analytic rule query directly references a Defender XDR table.' $rule.id
                }
            }
            foreach ($table in $affectedRuleTables) {
                if ($jsonTableColumns.ContainsKey($table)) {
                    $matchingColumns = @($jsonTableColumns[$table] | Where-Object { $query -match "(?i)\b$_\b" })
                    if ($matchingColumns.Count -gt 0) {
                        Add-Finding 'Medium' 'KQL conversion' $rule.name $table "Parse JSON-string columns with todynamic(); use tostring() for text comparisons. Affected columns: $($matchingColumns -join ', ')." "The affected table $table is referenced and the rule query contains JSON-sensitive columns." $rule.id
                    }
                }
            }
        }


        $summaryRules = Invoke-ArmList -Uri "https://management.azure.com$base/summaryRules?api-version=$baseApi"
        foreach ($rule in $summaryRules) {
            $query = [string]$rule.properties.query
            $affectedSummaryTables = @((Get-TableReferences -Text $query) | Where-Object { $_ -in $knownDefenderTables })
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Summary rule'
                Name = $rule.name
                ResourceId = $rule.id
                Enabled = [bool]$rule.properties.enabled
                Status = if ($affectedSummaryTables.Count -gt 0) { 'Review affected Defender XDR tables for an Advanced Hunting equivalent' } else { 'No script-detected affected Defender XDR table; manual dependency review only'}
                Tables = (@($affectedSummaryTables) -join ';')
                Query = $query
                Frequency = [string]$rule.properties.ruleFrequency
                Period = ''
                Severity = ''
                Kind = ''
            })
            if ($affectedSummaryTables.Count -gt 0) {
                Add-Finding 'Medium' 'Summary rule' $rule.name (@($affectedSummaryTables) -join ';') 'Document the aggregation output and validate whether an Advanced Hunting workflow or retained ingestion is required.' 'Summary rule explicitly references affected Defender XDR table(s).' $rule.id
            }
        }

        $automationRules = Invoke-ArmList -Uri "https://management.azure.com$base/automationRules?api-version=$baseApi"
        foreach ($rule in $automationRules) {
            $props = $rule.properties
            $triggeringLogic = $props.triggeringLogic
            $conditions = @($triggeringLogic.conditions)
            $conditionTypes = @($conditions | ForEach-Object {
                if ($_.conditionType) { [string]$_.conditionType }
            } | Sort-Object -Unique)
            $propertyNames = @($conditions | ForEach-Object {
                $properties = $_.conditionProperties
                if ($properties.propertyName) { [string]$properties.propertyName }
                if ($properties.propertyValues) {
                    @($properties.propertyValues)
                }
            } | Sort-Object -Unique)
            $analyticConditionEvidence = @($conditionTypes + $propertyNames | Where-Object {
                $_ -match '(?i)AnalyticRule|AlertRule'
            } | Sort-Object -Unique)
            $triggersOn = [string]$triggeringLogic.triggersOn
            $triggersWhen = [string]$triggeringLogic.triggersWhen

            $analyticRuleDependency = if ($analyticConditionEvidence.Count -gt 0) {
                'Direct analytic-rule condition'
            } elseif ($triggersOn -match '(?i)Alert') {
                'Alert-triggered; no direct analytic-rule condition'
            } elseif ($triggersOn -match '(?i)Incident') {
                'Incident-triggered; no direct analytic-rule condition'
            } else {
                'Trigger type unavailable'
            }

            $automationStatus = if ($analyticConditionEvidence.Count -gt 0) {
                'Direct analytic-rule dependency detected; review only rules using this automation condition during migration'
            }
            elseif ($triggersOn -match '(?i)Alert') {
                'Alert-triggered automation; no direct analytic-rule condition detected'
            }
            elseif ($triggersOn -match '(?i)Incident') {
                'Incident-triggered automation; no direct analytic-rule condition detected'
            }
            elseif ($triggersOn) {
                "Automation triggered on $triggersOn; no direct analytic-rule condition detected"
            }
            else {
                'Trigger type unavailable; review automation rule properties manually'
            }

            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Automation rule'
                Name = $rule.name
                ResourceId = $rule.id
                Enabled = [bool]$triggeringLogic.isEnabled
                Status = $automationStatus
                Tables = ''
                TriggerOn = $triggersOn
                TriggersWhen = $triggersWhen
                ConditionTypes = (@($conditionTypes) -join ';')
                AnalyticRuleDependency = $analyticRuleDependency
                AnalyticRuleEvidence = (@($analyticConditionEvidence) -join ';')
                Query = ''
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = ''
            })
        }

        $dataConnectors = Invoke-ArmList -Uri "https://management.azure.com$base/dataConnectors?api-version=$baseApi"
        foreach ($connector in $dataConnectors) {
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Data connector'
                Name = $connector.name
                ResourceId = $connector.id
                Enabled = $true
                Status = 'Determine whether ingestion is still required outside supported Defender XDR tables'
                Tables = ''
                Query = ''
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = [string]$connector.kind
            })
        }

        # ---- ISOC transition prerequisite checks (read-only) ----
        $workspaceProps = $workspace.properties
        $clusterId = if ($workspaceProps.features -and $workspaceProps.features.clusterResourceId) { [string]$workspaceProps.features.clusterResourceId } else { '' }
        $skuName = if ($workspaceProps.sku -and $workspaceProps.sku.name) { [string]$workspaceProps.sku.name } else { '' }
        $commitmentGb = if ($workspaceProps.sku -and $workspaceProps.sku.capacityReservationLevel) { [int]$workspaceProps.sku.capacityReservationLevel } else { 0 }
        $workspaceRetentionDays = if ($workspaceProps.retentionInDays) { [int]$workspaceProps.retentionInDays } else { 0 }

        if ($clusterId) {
            Add-Finding 'Medium' 'Billing - Dedicated cluster' $workspaceName '' 'ISOC usage is billed separately and does not count toward the dedicated cluster commitment; you continue to be charged for any unused cluster commitment. Review the cluster commitment with your Microsoft account team before transitioning.' "Workspace is linked to dedicated cluster $clusterId." $workspaceId -Phase '1. Establish prerequisites' -Owner 'FinOps / SOC Platform Owner' -Validation 'Account team has reviewed the cluster commitment impact and the decision is documented.'
        }
        if ($commitmentGb -gt 0) {
            Add-Finding 'Medium' 'Billing - Commitment tier' $workspaceName '' 'ISOC does not offer commitment-tier pricing and Microsoft Sentinel discounts do not carry over. Review pricing and discounts with your Microsoft account team before transitioning.' "Workspace SKU '$skuName' has a $commitmentGb GB/day capacity reservation. Verify the Sentinel pricing tier in the portal as well." $workspaceId -Phase '1. Establish prerequisites' -Owner 'FinOps / SOC Platform Owner' -Validation 'Account team has reviewed pricing and discounts and the decision is documented.'
        }

        $unsupportedRetentionCount = 0
        $tableList = Invoke-ArmList -Uri "https://management.azure.com$workspaceId/tables?api-version=2022-10-01"
        foreach ($tbl in $tableList) {
            $tableProps = $tbl.properties
            $interactiveDays = if ([int]$tableProps.retentionInDays -gt 0) { [int]$tableProps.retentionInDays } else { $workspaceRetentionDays }
            $totalDays = if ([int]$tableProps.totalRetentionInDays -gt 0) { [int]$tableProps.totalRetentionInDays } else { $interactiveDays }
            $unsupportedValues = @($interactiveDays, $totalDays | Where-Object { $_ -gt 90 -and $_ -lt 180 } | Sort-Object -Unique)
            if ($unsupportedValues.Count -eq 0) { continue }

            $unsupportedRetentionCount++
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Table retention'
                Name = $tbl.name
                ResourceId = $tbl.id
                Enabled = $true
                Status = "Unsupported ISOC retention value(s): $($unsupportedValues -join ', ') days"
                Tables = [string]$tbl.name
                Query = ''
                Frequency = ''
                Period = "interactive=$interactiveDays;total=$totalDays"
                Severity = ''
                Kind = ''
            })
            Add-Finding 'Medium' 'Table retention' "$workspaceName/$($tbl.name)" ([string]$tbl.name) 'Update the table retention to a supported value (90 days, or 180 days and beyond) before transitioning to ISOC to avoid unexpected billing changes.' "Interactive retention is $interactiveDays days and total retention is $totalDays days; values between 91 and 179 days are not supported by ISOC." $tbl.id -Phase '1. Establish prerequisites' -Owner 'Data Engineering' -Validation 'Table retention shows a supported value in the Tables page for every Sentinel workspace.'
        }

        $savedQueryCount = 0
        $savedSearches = Invoke-ArmList -Uri "https://management.azure.com$workspaceId/savedSearches?api-version=2020-08-01"
        foreach ($search in $savedSearches) {
            $searchProps = $search.properties
            $searchQuery = [string]$searchProps.query
            $affectedSearchTables = @((Get-TableReferences -Text $searchQuery) | Where-Object { $_ -in $knownDefenderTables })
            if ($affectedSearchTables.Count -eq 0) { continue }

            $savedQueryCount++
            $searchName = if ($searchProps.displayName) { [string]$searchProps.displayName } else { [string]$search.name }
            $isHuntingQuery = ([string]$searchProps.category) -match '(?i)hunting'
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Saved or hunting query'
                Name = $searchName
                ResourceId = $search.id
                Enabled = $true
                Status = 'Affected Defender XDR table reference detected; Advanced Hunting review required'
                Tables = (@($affectedSearchTables) -join ';')
                Query = $searchQuery
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = [string]$searchProps.category
            })
            $searchSeverity = if ($isHuntingQuery) { 'High' } else { 'Medium' }
            Add-Finding $searchSeverity 'Saved or hunting query' $searchName (@($affectedSearchTables) -join ';') 'Update this query to use the corresponding Defender XDR Advanced Hunting table and validate results before ingestion is reduced.' 'Saved or hunting query explicitly references an affected Defender XDR table.' $search.id -Phase '3. Update dependent content' -Owner 'Detection Engineering'
        }

        $sourceControls = Invoke-ArmList -Uri "https://management.azure.com$base/sourcecontrols?api-version=$baseApi"
        foreach ($sourceControl in $sourceControls) {
            $scProps = $sourceControl.properties
            $scName = if ($scProps.displayName) { [string]$scProps.displayName } else { [string]$sourceControl.name }
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Repository connection (CI/CD)'
                Name = $scName
                ResourceId = $sourceControl.id
                Enabled = $true
                Status = 'Review repository content and pipelines for references to affected Defender XDR tables'
                Tables = ''
                Query = ''
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = [string]$scProps.repoType
            })
            Add-Finding 'Medium' 'CI/CD repository' $scName '' 'Review the connected repository and deployment pipelines for analytics rules, workbooks, playbooks, and queries that reference affected Defender XDR tables or schemas, and update them before ingestion changes.' "Sentinel repository connection detected (type: $([string]$scProps.repoType))." $sourceControl.id -Phase '3. Update dependent content' -Owner 'DevOps / Detection Engineering' -Validation 'Pipelines deploy updated content successfully and reference the correct tables and schemas.'
        }

        $sentinelRoleCount = 0
        $roleAssignments = Invoke-ArmList -Uri "https://management.azure.com$workspaceId/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=atScope()"
        foreach ($assignment in $roleAssignments) {
            $assignmentProps = $assignment.properties
            $roleName = Get-RoleDefinitionName -RoleDefinitionId ([string]$assignmentProps.roleDefinitionId)
            if ($roleName -notmatch '(?i)sentinel') { continue }

            $sentinelRoleCount++
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = $workspaceName
                Type = 'Sentinel role assignment'
                Name = "$roleName - $([string]$assignmentProps.principalType) $([string]$assignmentProps.principalId)"
                ResourceId = $assignment.id
                Enabled = $true
                Status = 'Import into Defender RBAC (primary workspace) or assign manually (secondary workspace)'
                Tables = ''
                Query = ''
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = [string]$assignmentProps.scope
            })
        }
        if ($sentinelRoleCount -gt 0) {
            Add-Finding 'Medium' 'RBAC' $workspaceName '' 'Import Sentinel roles into Defender RBAC during ISOC onboarding (primary workspace), activate Defender RBAC workloads, and manually assign roles for any secondary workspace that contains Defender tables.' "$sentinelRoleCount Sentinel role assignment(s) found at or above this workspace scope. Role assignments do not transfer automatically." $workspaceId -Phase '1. Establish prerequisites' -Owner 'Identity / Defender Platform' -Validation 'Key users, groups, and automation identities retain the expected access after Defender RBAC activation.'
        }

        $totalBillableGb = $null
        $defenderBillableGb = $null
        if ($ingestionQueryAvailable -and $workspaceProps.customerId) {
            try {
                $usageQuery = 'Usage | where TimeGenerated > ago(30d) | where IsBillable == true | summarize BillableGB = round(sum(Quantity) / 1024.0, 3) by DataType'
                $usage = Invoke-AzOperationalInsightsQuery -WorkspaceId ([string]$workspaceProps.customerId) -Query $usageQuery -ErrorAction Stop
                $totalBillableGb = 0.0
                $defenderBillableGb = 0.0
                foreach ($row in @($usage.Results)) {
                    $gb = [double]$row.BillableGB
                    $dataType = [string]$row.DataType
                    $totalBillableGb += $gb
                    if ($dataType -in $knownDefenderTables -and $dataType -ne 'AzureActivity' -and $gb -gt 0) {
                        $defenderBillableGb += $gb
                        $artifacts.Add([pscustomobject]@{
                            SubscriptionId = $subscriptionId
                            Workspace = $workspaceName
                            Type = 'Defender table ingestion (30d)'
                            Name = $dataType
                            ResourceId = $workspaceId
                            Enabled = $true
                            Status = "Ingesting $gb billable GB in 30 days; stop only after dependent content is validated"
                            Tables = $dataType
                            Query = ''
                            Frequency = ''
                            Period = 'P30D'
                            Severity = ''
                            Kind = ''
                        })
                    }
                }
            }
            catch {
                $errors.Add([pscustomobject]@{
                    Area = 'Log Analytics usage query'
                    Target = $workspaceId
                    Error = $_.Exception.Message
                })
            }
        }

        $workspaceProfiles.Add([pscustomobject]@{
            Workspace = $workspaceName
            SubscriptionId = $subscriptionId
            Location = $workspace.location
            Sku = $skuName
            CommitmentTierGBPerDay = $commitmentGb
            DedicatedCluster = [bool]$clusterId
            WorkspaceRetentionDays = $workspaceRetentionDays
            TablesWithUnsupportedRetention = $unsupportedRetentionCount
            SentinelRoleAssignments = $sentinelRoleCount
            AffectedSavedOrHuntingQueries = $savedQueryCount
            RepositoryConnections = @($sourceControls).Count
            BillableGB30d = if ($null -ne $totalBillableGb) { [math]::Round($totalBillableGb, 2) } else { 'n/a' }
            DefenderTableBillableGB30d = if ($null -ne $defenderBillableGb) { [math]::Round($defenderBillableGb, 2) } else { 'n/a' }
            ResourceId = $workspaceId
        })
    }

        if ($rgHasSentinel) {
        $rgName = $resourceGroupName

        $workbooks = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$rgName/providers/Microsoft.Insights/workbooks?api-version=2022-04-01"
        foreach ($workbook in $workbooks) {
            $text = [string]($workbook.properties | ConvertTo-Json -Depth 100 -Compress)
            $refs = Get-TableReferences -Text $text
            $affectedWorkbookTables = @($refs | Where-Object { $_ -in $knownDefenderTables })
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = ''
                Type = 'Workbook'
                Name = $workbook.name
                ResourceId = $workbook.id
                Enabled = $true
                Status = if ($affectedWorkbookTables.Count -gt 0) { 'Affected Defender XDR table reference detected; Advanced Hunting review required' } else { 'No affected Defender XDR table detected; no script-based change inferred'}
                Tables = (@($affectedWorkbookTables) -join ';')
                Query = $text
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = ''
            })
            foreach ($table in $affectedWorkbookTables) {
                Add-Finding 'High' 'Workbook table dependency' $workbook.name $table 'Update this workbook query to the corresponding Defender XDR Advanced Hunting table and validate the tile, filters, parameters, and RBAC.' 'Workbook JSON explicitly references an affected Defender XDR table.' $workbook.id
            }
            if ($affectedWorkbookTables.Count -eq 0 -and $text -match 'workspace\s*\(') {
                Add-Finding 'Low' 'Workbook' $workbook.name '' 'Verify manually whether the workbook queries an affected Defender XDR table. Workspace/Log Analytics use alone is not sufficient evidence of impact.' 'Workbook contains workspace KQL but no script-detected affected Defender XDR table.' $workbook.id
            }
        }

        $playbooks = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$rgName/providers/Microsoft.Logic/workflows?api-version=2019-05-01"
        foreach ($playbook in $playbooks) {
            $text = [string]($playbook.properties | ConvertTo-Json -Depth 100 -Compress)
            $refs = Get-TableReferences -Text $text
            $affectedPlaybookTables = @($refs | Where-Object { $_ -in $knownDefenderTables })
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = ''
                Type = 'Logic App playbook'
                Name = $playbook.name
                ResourceId = $playbook.id
                Enabled = ([string]$playbook.properties.state -eq 'Enabled')
                Status = if ($affectedPlaybookTables.Count -gt 0) { 'Affected Defender XDR table reference detected; query migration review required' } else { 'No affected Defender XDR table detected; no script-based change inferred'}
                Tables = (@($affectedPlaybookTables) -join ';')
                Query = $text
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = ''
            })
            foreach ($table in $affectedPlaybookTables) {
                Add-Finding 'High' 'Playbook table dependency' $playbook.name $table 'If this playbook queries the table through Log Analytics or Azure Monitor Logs, replace the query action with Microsoft Graph Advanced Hunting and validate parsing and downstream actions.' 'Playbook explicitly references an affected Defender XDR table.' $playbook.id
            }
            if ($affectedPlaybookTables.Count -gt 0) {
                $identityType = if ($playbook.identity -and $playbook.identity.type) { [string]$playbook.identity.type } else { 'None' }
                Add-Finding 'Medium' 'Playbook identity' $playbook.name (@($affectedPlaybookTables) -join ';') 'Confirm the managed identity or API connection account used by this playbook can read Defender advanced hunting data (for example Microsoft Graph ThreatHunting.Read.All for managed identities) and keeps any Sentinel access it still needs.' "Playbook identity type: $identityType." $playbook.id -Phase '3. Update dependent content' -Owner 'SOAR Engineering' -Validation 'The playbook runs end to end with its identity against Defender data.'
            }
        }

        $dcrs = Invoke-ArmList -Uri "https://management.azure.com/subscriptions/$subscriptionId/resourceGroups/$rgName/providers/Microsoft.Insights/dataCollectionRules?api-version=2022-06-01"
        foreach ($dcr in $dcrs) {
            $text = [string]($dcr.properties | ConvertTo-Json -Depth 100 -Compress)
            $dcrRefs = @(Get-TableReferences -Text $text)
            $affectedDcrTables = @($dcrRefs | Where-Object { $_ -in $knownDefenderTables })
            $artifacts.Add([pscustomobject]@{
                SubscriptionId = $subscriptionId
                Workspace = ''
                Type = 'Data collection rule'
                Name = $dcr.name
                ResourceId = $dcr.id
                Enabled = $true
                Status = if ($affectedDcrTables.Count -gt 0) { 'Review affected table transformations and retention before stopping ingestion' } else { 'No script-detected affected Defender XDR table reference; manually confirm target streams'}
                Tables = (@($affectedDcrTables) -join ';')
                Query = $text
                Frequency = ''
                Period = ''
                Severity = ''
                Kind = ''
            })
            foreach ($table in $affectedDcrTables) {
                Add-Finding 'High' 'DCR/transformation' $dcr.name $table 'Before stopping ingestion, verify whether this DCR uses the table for transformations or routing. Keep it at 180+ days if it must continue, or move the logic to Defender.' 'DCR content explicitly references an affected Defender XDR table.' $dcr.id
            }
        }
        }
    }
}

$summaryMd = "$reportBase-report.md"
$consolidatedXlsx = "$reportBase-report.xlsx"

$critical = @($findings | Where-Object Severity -eq 'Critical').Count
$high = @($findings | Where-Object Severity -eq 'High').Count
$medium = @($findings | Where-Object Severity -eq 'Medium').Count
$eligibleRules = @($artifacts | Where-Object { $_.Type -eq 'Analytic rule' -and $_.Status -match 'Potentially eligible' }).Count
$manualRules = @($artifacts | Where-Object { $_.Type -eq 'Analytic rule' -and $_.Status -match 'Manual' }).Count
$unsupportedRetentionTotal = @($findings | Where-Object Area -eq 'Table retention').Count

$cutoverStatus = if ($critical -gt 0) {
    'BLOCKED - critical migration blockers remain'
} elseif ($high -gt 0) {
    'CONDITIONAL - high-risk dependencies require validation'
} elseif ($errors.Count -gt 0) {
    'CONDITIONAL - API collection errors require manual confirmation'
} else {
    'READY FOR PORTAL VALIDATION'
}

$readinessScore = 100 -
    ($critical * 15) -
    ($high * 5) -
    ($medium * 2) -
    ($errors.Count * 3)
if ($readinessScore -lt 0) { $readinessScore = 0 }
if ($readinessScore -gt 100) { $readinessScore = 100 }

$readinessBand = if ($readinessScore -ge 80) {
    'READY FOR FINAL PORTAL VALIDATION'
} elseif ($readinessScore -ge 50) {
    'CONDITIONALLY READY - VALIDATION REQUIRED'
} else {
    'NOT READY - MIGRATION BLOCKERS OR RISK'
}

$severityRank = @{
    Critical = 1
    High = 2
    Medium = 3
    Low = 4
    Info = 5
}
$topPriorities = @(
    $findings |
        Where-Object Severity -in @('Critical','High','Medium') |
        Sort-Object @{
            Expression = { $severityRank[$_.Severity] }
        },Phase,Area,Artifact |
        Select-Object -First 5 Severity,Phase,Owner,Area,Artifact,Table,Recommendation,Validation
)

$actionPlan = @(
    [pscustomobject]@{ Step=1; Gate='Discovery'; Owner='SOC Platform Owner'; Action='Complete Defender portal SOC optimization review for every Sentinel-enabled workspace and resolve the billing and table-retention prerequisites flagged by this report (dedicated cluster, commitment tier, unsupported retention).'; ExitCriteria='Every workspace and affected table has an identified owner and migration status.' }
    [pscustomobject]@{ Step=2; Gate='Access and governance'; Owner='Identity / Defender Platform'; Action='Validate Microsoft Defender Unified RBAC, permissions, and automation identities.'; ExitCriteria='Users, groups, and automation identities can read and operate the required Defender workloads.' }
    [pscustomobject]@{ Step=3; Gate='Detection migration'; Owner='Detection Engineering'; Action='Migrate eligible rules, manually recreate unavailable rules, and keep original rules enabled during validation.'; ExitCriteria='Custom detections pass alert, entity, timing, severity, and automation comparisons.' }
    [pscustomobject]@{ Step=4; Gate='Dependent content'; Owner='SOC Reporting / SOAR / Data Engineering'; Action='Update workbooks, hunting queries, playbooks, automation, DCRs, CI/CD, and external integrations.'; ExitCriteria='Affected content runs against Defender data and passes end-to-end testing.' }
    [pscustomobject]@{ Step=5; Gate='Cutover'; Owner='SOC Change Manager'; Action='Complete migrations, resolve or dismiss portal recommendations, and stop table ingestion only after approval.'; ExitCriteria='No critical/high dependency remains and the cutover plan is approved.' }
)

$manualChecklist = @(
    [pscustomobject]@{ Item='Confirm ISOC eligibility and workspace requirements, including the Microsoft Sentinel data lake onboarding date restriction.'; Owner='SOC Platform Owner'; Notes='Not detectable from ARM. Review the ISOC overview and the current preview limitations.' }
    [pscustomobject]@{ Item='Confirm tenant-wide scope: all Sentinel workspaces convert together and the transition cannot be undone.'; Owner='SOC Platform Owner'; Notes='This script only sees subscriptions available to the signed-in identity; confirm no Sentinel workspaces exist elsewhere in the tenant.' }
    [pscustomobject]@{ Item='Choose the primary workspace.'; Owner='SOC Platform Owner'; Notes='See the workspace profile table for ingestion volumes; the selection is a design decision.' }
    [pscustomobject]@{ Item='Connect every Sentinel workspace to the Defender portal (System > Settings > Microsoft Sentinel).'; Owner='SOC Platform Owner'; Notes='Portal action; requires the permissions listed in the Microsoft Learn onboarding guide.' }
    [pscustomobject]@{ Item='Review negotiated discounts, the loss of commitment tiers, and the Microsoft 365 data benefit (5 MB per user per day) with your Microsoft account team.'; Owner='FinOps / Account team'; Notes='Commercial decision; technical findings for clusters and commitment tiers are in the findings table.' }
    [pscustomobject]@{ Item='Use Import roles and Activate workloads during ISOC onboarding; assign roles manually for secondary workspaces.'; Owner='Identity / Defender Platform'; Notes='Portal action. The role assignment inventory in this report lists the principals to verify.' }
    [pscustomobject]@{ Item='Review MSSP and delegation considerations if the deployment is managed by a service provider.'; Owner='SOC Platform Owner'; Notes='See Transition MSSP-managed deployments to Microsoft Defender.' }
    [pscustomobject]@{ Item='Review SOC optimization Lower Defender data costs recommendations table by table, and validate alerts, workbooks, playbooks, access, and pipelines.'; Owner='Detection Engineering / SOC Reporting / SOAR Engineering'; Notes='Portal-based recommendations and validation testing cannot be performed by this script.' }
    [pscustomobject]@{ Item='Stop duplicate Defender ingestion (Configure workspace) only after validation is complete.'; Owner='SOC Change Manager'; Notes='Intentionally not automated by this read-only script.' }
)

$primaryCandidate = @($workspaceProfiles | Where-Object { $_.DefenderTableBillableGB30d -ne 'n/a' } |
    Sort-Object DefenderTableBillableGB30d -Descending | Select-Object -First 1)

$assessment = [pscustomobject]@{
    GeneratedAt = (Get-Date).ToString('o')
    UserConsent = $true
    CutoverStatus = $cutoverStatus
    ReadinessScore = $readinessScore
    ReadinessBand = $readinessBand
    ReadinessScoreMethod = 'Start 100: subtract 15 per Critical, 5 per High, 2 per Medium, and 3 per API collection error; score is capped from 0 to 100.'
    Subscriptions = @($scannedSubscriptions)
    SentinelWorkspaceCount = $sentinelWorkspaceIds.Count
    SentinelWorkspaces = @($inventory | Where-Object Type -eq 'Log Analytics workspace')
    Summary = [pscustomobject]@{
        ArtifactCount = $artifacts.Count
        FindingCount = $findings.Count
        ActionableFindingCount = @($findings | Where-Object Severity -in @('Critical','High','Medium')).Count
        Critical = @($findings | Where-Object Severity -eq 'Critical').Count
        High = @($findings | Where-Object Severity -eq 'High').Count
        Medium = @($findings | Where-Object Severity -eq 'Medium').Count
        Low = @($findings | Where-Object Severity -eq 'Low').Count
        Info = @($findings | Where-Object Severity -eq 'Info').Count
    }
    Artifacts = @($artifacts)
    Findings = @($findings)
    ActionPlan = @($actionPlan)
    ManualPrerequisites = @($manualChecklist)
    WorkspaceProfiles = @($workspaceProfiles)
    PrimaryWorkspaceCandidate = if ($primaryCandidate.Count -gt 0) { $primaryCandidate[0].Workspace } else { $null }
    TopPriorities = @($topPriorities)
    Errors = @($errors)
}

$md = @()
$md += '# Microsoft Sentinel to ISOC migration assessment'
$md += ''
$md += "**Generated:** $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
$md += ''
$md += '## Executive summary'
$md += ''
$md += "- Sentinel-enabled workspaces discovered: **$($sentinelWorkspaceIds.Count)**"
$md += "- Artifacts inventoried: **$($artifacts.Count)**"
$md += "- Critical findings: **$critical**"
$md += "- High findings: **$high**"
$md += "- Medium findings: **$medium**"
$md += "- Analytic rules with potential automatic-migration fit: **$eligibleRules**"
$md += "- Analytic rules needing manual/NRT review: **$manualRules**"
$md += "- Tables with unsupported ISOC retention values: **$unsupportedRetentionTotal**"
$md += ''
$md += '> This script is an assessment aid, not the SOC optimization portal. It cannot confirm portal recommendations or migration eligibility. Use it together with Defender portal SOC optimization.'
$md += '> A Log Analytics or Azure Monitor dependency is only actionable when it explicitly uses an affected Defender XDR table or a cross-workspace design that blocks custom-detection migration.'
$md += ''
$md += '## Migration readiness'
$md += ''
$md += "**Cutover status:** **$cutoverStatus**"
$md += ''
$md += "**Readiness score:** **$readinessScore/100 - $readinessBand**"
$md += ''
$md += '> Score method: Start at 100. Subtract 15 per Critical, 5 per High, 2 per Medium, and 3 per API collection error. The score is capped at 0–100 and does not replace SOC optimization validation.'
$md += ''
$md += '## Top priorities'
$md += ''
$md += '| Severity | Phase | Owner | Area | Artifact | Table | Required action |'
$md += '|---|---|---|---|---|---|---|'
foreach ($priority in $topPriorities) {
    $md += "| $($priority.Severity) | $(Get-MarkdownTableName $priority.Phase) | $(Get-MarkdownTableName $priority.Owner) | $(Get-MarkdownTableName $priority.Area) | $(Get-MarkdownTableName $priority.Artifact) | $(Get-MarkdownTableName $priority.Table) | $(Get-MarkdownTableName $priority.Recommendation) |"
}
if ($topPriorities.Count -eq 0) {
    $md += '| - | - | - | - | - | - | No Critical, High, or Medium priorities were detected by the script. Complete Defender portal and RBAC validation. |'
}
$md += ''
$md += 'Do not stop ingestion until the cutover gate is cleared and all affected workspace content has been validated.'
$md += ''
$md += '## Action plan'
$md += ''
$md += '| Step | Gate | Owner | Required action | Exit criteria |'
$md += '|---:|---|---|---|---|'
foreach ($action in $actionPlan) {
    $md += "| $($action.Step) | $(Get-MarkdownTableName $action.Gate) | $(Get-MarkdownTableName $action.Owner) | $(Get-MarkdownTableName $action.Action) | $(Get-MarkdownTableName $action.ExitCriteria) |"
}
$md += ''
$md += '## Workspace profile'
$md += ''
$md += '| Workspace | Subscription | SKU | Commitment (GB/day) | Dedicated cluster | Unsupported-retention tables | Sentinel role assignments | Affected queries | Repositories | Billable GB (30d) | Defender table GB (30d) |'
$md += '|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|'
foreach ($ws in $workspaceProfiles) {
    $md += "| $(Get-MarkdownTableName $ws.Workspace) | $($ws.SubscriptionId) | $($ws.Sku) | $($ws.CommitmentTierGBPerDay) | $($ws.DedicatedCluster) | $($ws.TablesWithUnsupportedRetention) | $($ws.SentinelRoleAssignments) | $($ws.AffectedSavedOrHuntingQueries) | $($ws.RepositoryConnections) | $($ws.BillableGB30d) | $($ws.DefenderTableBillableGB30d) |"
}
if ($primaryCandidate.Count -gt 0) {
    $md += ''
    $md += "Primary workspace candidate by Defender table ingestion: **$($primaryCandidate[0].Workspace)**. This is a suggestion only; the primary workspace choice is a design decision."
}
$md += ''
$md += '## Manual prerequisites checklist'
$md += ''
$md += 'These steps are portal-only or commercial decisions and cannot be validated by this read-only script.'
$md += ''
$md += '| Item | Owner | Notes |'
$md += '|---|---|---|'
foreach ($check in $manualChecklist) {
    $md += "| $($check.Item.Replace('|','\|')) | $($check.Owner.Replace('|','\|')) | $($check.Notes.Replace('|','\|')) |"
}
$md += ''
$md += '## Recommended migration sequence'
$md += ''
$md += '1. In the Defender portal, connect every Sentinel workspace and review SOC optimization **Lower Defender data costs** recommendations.'
$md += '2. Update Microsoft Defender Unified RBAC before changing ingestion.'
$md += '3. Update analytics rules: use automatic migration for eligible rules, manually recreate blockers, and keep originals enabled during validation.'
$md += '4. Update workbooks, saved/hunting queries, Logic App playbooks, DCR transformations, automation rules, and CI/CD deployments.'
$md += '5. Compare custom-detection alert volume, timing, severity, entities, #EVAL evaluation alerts, and downstream automation.'
$md += '6. Complete migration for validated detections. After all recommendations are resolved, stop ingestion for supported Defender XDR tables.'
$md += '7. Preserve 180+ days of retention for tables that must keep an existing DCR/filter/split rule working.'
$md += ''
$md += '## Findings'
$md += ''
$md += '| Severity | Phase | Owner | Area | Artifact | Table | Required action | Validation / exit evidence |'
$md += '|---|---|---|---|---|---|---|---|'
foreach ($finding in ($findings | Sort-Object Severity,Area,Artifact)) {
    if ($finding.Severity -notin @('Critical','High','Medium')) { continue }
    $md += "| $($finding.Severity) | $(Get-MarkdownTableName $finding.Phase) | $(Get-MarkdownTableName $finding.Owner) | $(Get-MarkdownTableName $finding.Area) | $(Get-MarkdownTableName $finding.Artifact) | $(Get-MarkdownTableName $finding.Table) | $(Get-MarkdownTableName $finding.Recommendation) | $(Get-MarkdownTableName $finding.Validation) |"
}
if (@($findings | Where-Object Severity -in @('Critical','High','Medium')).Count -eq 0) {
    $md += '| - | - | - | - | - | - | No Critical, High, or Medium findings were generated. Review the Defender portal and inventory before cutover. | - |'
}

$md += ''
$md += '## Artifact summary'
$md += ''
$md += '| Type | Count |'
$md += '|---|---:|'
$artifactCounts = $artifacts | Group-Object Type | Sort-Object Name
foreach ($group in $artifactCounts) {
    $md += "| $(Get-MarkdownTableName $group.Name) | $($group.Count) |"
}

$md += ''
$md += '## Defender portal steps still required'
$md += ''
$md += '- Review and validate the SOC optimization recommendation status for each table and workspace.'
$md += '- Use the migration tool to migrate one rule, selected rules, or all eligible rules.'
$md += '- Download migration reports for **Migration unavailable** rules and follow Microsoft migration-blocker guidance.'
$md += '- Configure alert tuning for #EVAL alerts only if temporary evaluation alerts should be auto-resolved.'
$md += '- Cancel/delete a custom detection if validation fails; the original analytics rule remains enabled until migration completion.'
$md += ''
$md += '## Reports'
$md += ''
$md += "- Excel workbook: [$(Split-Path $consolidatedXlsx -Leaf)]($(Split-Path $consolidatedXlsx -Leaf)) (all findings, full artifact inventory, workspace profile, and checklist)"

$md -join "`r`n" | Set-Content -Path $summaryMd -Encoding UTF8

$consolidatedHtml = "$reportBase-report.html"
$head = @"
<style>
body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #242424; }
h1 { color: #0078d4; }
h2 { border-bottom: 1px solid #ddd; padding-bottom: 6px; }
.readiness { border: 2px solid #0078d4; border-radius: 8px; padding: 16px; margin: 16px 0; background: #eff6fc; }
.readiness strong.score { font-size: 28px; color: #0078d4; }
.scope { background: #f3f2f1; padding: 12px 16px; border-radius: 6px; }
.kpis { display: flex; flex-wrap: wrap; gap: 12px; }
.kpi { border: 1px solid #ddd; border-radius: 6px; padding: 12px 16px; min-width: 150px; }
.kpi strong { display: block; font-size: 24px; }
.critical { color: #a80000; } .high { color: #d83b01; } .medium { color: #ffb900; }
.recommendation { background: #eff6fc; border-left: 4px solid #0078d4; padding: 12px 16px; }
.blocked { background: #fde7e9; border-left: 4px solid #a80000; padding: 12px 16px; }
.conditional { background: #fff4ce; border-left: 4px solid #ffb900; padding: 12px 16px; }
.ready { background: #dff6dd; border-left: 4px solid #107c10; padding: 12px 16px; }
table { border-collapse: collapse; width: 100%; margin: 10px 0 24px; }
th { background: #0078d4; color: white; text-align: left; }
th, td { border: 1px solid #ddd; padding: 8px; vertical-align: top; }
tr:nth-child(even) { background: #f8f8f8; }
.footer { color: #666; font-size: 12px; }
</style>
"@

$scopeHtml = [pscustomobject]@{
    ScannedSubscriptions = $scannedSubscriptions.Count
    SentinelWorkspaces = $sentinelWorkspaceIds.Count
    GeneratedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    ReportScope = 'All accessible enabled Azure subscriptions; Sentinel-enabled Log Analytics workspaces'
} | ConvertTo-Html -Fragment

$findingView = $findings |
    Where-Object Severity -in @('Critical','High','Medium') |
    Sort-Object Severity,Area,Artifact |
    Select-Object Severity,Phase,Owner,Area,Artifact,Table,Recommendation,Validation,Evidence,ResourceId
$findingHtml = if ($findingView.Count -gt 0) {
    $findingView | ConvertTo-Html -Fragment
} else {
    '<p>No Critical, High, or Medium findings were generated. Low and informational observations are retained in JSON/CSV but excluded from this prioritized findings table.</p>'
}

$artifactView = $artifacts |
    Sort-Object Type,Workspace,Name |
    Select-Object SubscriptionId,Workspace,Type,Name,Enabled,Status,Tables,TriggerOn,TriggersWhen,ConditionTypes,AnalyticRuleDependency,AnalyticRuleEvidence,Frequency,Period,Severity,Kind,ResourceId
$artifactHtml = if ($artifactView.Count -gt 0) {
    $artifactView | ConvertTo-Html -Fragment
} else {
    '<p>No matching Sentinel or dependent content was found in the discovered Sentinel workspaces.</p>'
}

$artifactCounts = $artifacts | Group-Object Type | Sort-Object Name |
    Select-Object @{Name='Artifact type';Expression={$_.Name}},Count
$artifactCountHtml = $artifactCounts | ConvertTo-Html -Fragment
$actionPlanHtml = $actionPlan | ConvertTo-Html -Fragment
$workspaceProfileHtml = if ($workspaceProfiles.Count -gt 0) {
    $workspaceProfiles | Select-Object Workspace,SubscriptionId,Sku,CommitmentTierGBPerDay,DedicatedCluster,WorkspaceRetentionDays,TablesWithUnsupportedRetention,SentinelRoleAssignments,AffectedSavedOrHuntingQueries,RepositoryConnections,BillableGB30d,DefenderTableBillableGB30d | ConvertTo-Html -Fragment
} else {
    '<p>No Sentinel workspace profiles were collected.</p>'
}
$primaryCandidateHtml = if ($primaryCandidate.Count -gt 0) {
    "<p>Primary workspace candidate by Defender table ingestion: <strong>$($primaryCandidate[0].Workspace)</strong>. This is a suggestion only; the primary workspace choice is a design decision.</p>"
} else {
    ''
}
$manualChecklistHtml = $manualChecklist | ConvertTo-Html -Fragment
$topPrioritiesHtml = if ($topPriorities.Count -gt 0) {
    $topPriorities | ConvertTo-Html -Fragment
} else {
    '<p>No Critical, High, or Medium priorities were detected. Complete Defender portal and RBAC validation before cutover.</p>'
}

$errorHtml = if ($errors.Count -gt 0) {
    $errors | ConvertTo-Html -Fragment
} else {
    '<p>No API collection errors were reported.</p>'
}

$body = @()
$body += '<h1>Microsoft Sentinel to ISOC migration assessment</h1>'
$body += '<div class="scope"><strong>Assessment scope</strong>' + $scopeHtml + '</div>'
$body += '<h2>Executive summary</h2>'
$body += '<div class="kpis">'
$body += "<div class='kpi'><strong>$($sentinelWorkspaceIds.Count)</strong>Sentinel workspaces discovered</div>"
$body += "<div class='kpi'><strong>$($artifacts.Count)</strong>Artifacts inventoried</div>"
$body += "<div class='kpi critical'><strong>$critical</strong>Critical findings</div>"
$body += "<div class='kpi high'><strong>$high</strong>High findings</div>"
$body += "<div class='kpi medium'><strong>$medium</strong>Medium findings</div>"
$body += "<div class='kpi'><strong>$eligibleRules</strong>Potential automatic-migration candidates</div>"
$body += "<div class='kpi'><strong>$manualRules</strong>Manual/NRT review cases</div>"
$body += "<div class='kpi'><strong>$unsupportedRetentionTotal</strong>Tables with unsupported retention</div>"
$body += '</div>'
$readinessClass = if ($cutoverStatus -like 'BLOCKED*') { 'blocked' } elseif ($cutoverStatus -like 'CONDITIONAL*') { 'conditional' } else { 'ready' }
$body += "<div class='$readinessClass'><strong>Cutover status:</strong> $cutoverStatus. Do not stop ingestion until the cutover gate is cleared.</div>"
$body += "<div class='readiness'><strong class='score'>$readinessScore/100</strong><br/><strong>$readinessBand</strong><br/><span>Penalty-based score: 15 per Critical, 5 per High, 2 per Medium, 3 per API collection error. This is a readiness indicator, not a Microsoft support determination.</span></div>"
$body += '<div class="recommendation"><strong>Important:</strong> This script is an assessment aid, not the SOC optimization portal. It does not confirm portal migration eligibility or ingestion recommendations. Complete the portal validation and stop ingestion only after every affected dependency is updated and tested.</div>'
$body += '<div class="recommendation"><strong>Recommendation accuracy:</strong> Log Analytics and Azure Monitor dependencies remain usable unless they consume a Defender XDR table whose ingestion is stopped. Generic connector or query use is therefore reported only as a low-severity manual review or omitted when no table dependency is detected.</div>'

$body += '<h2>Top priorities</h2>'
$body += $topPrioritiesHtml
$body += '<h2>Migration action plan</h2>'
$body += $actionPlanHtml
$body += '<h2>Workspace profile</h2>'
$body += $workspaceProfileHtml
$body += $primaryCandidateHtml
$body += '<h2>Manual prerequisites checklist</h2>'
$body += '<p>These steps are portal-only or commercial decisions and cannot be validated by this read-only script.</p>'
$body += $manualChecklistHtml
$body += '<h2>Recommended migration sequence</h2>'
$body += '<ol>'
$body += '<li>Open Defender portal SOC optimization and review all <strong>Lower Defender data costs</strong> recommendations for the selected workspace.</li>'
$body += '<li>Before changing ingestion, update Microsoft Defender Unified RBAC for users, groups, and automation identities.</li>'
$body += '<li>Start with eligible analytic rules. In the portal migration tool, validate alert volume, timing, severity, entities, titles, #EVAL alerts, and downstream automation before completing migration.</li>'
$body += '<li>For ineligible rules, manually recreate them as custom detections, redesigning cross-workspace queries and unsupported scheduling or correlation behavior.</li>'
$body += '<li>Update workbooks, saved and hunting queries, Logic App playbooks, automation rules, DCR transformations, CI/CD code, and external integrations.</li>'
$body += '<li>Keep original analytics rules enabled during validation. Complete migration only for detections that passed evaluation.</li>'
$body += '<li>Keep tables with active DCR/filter/split requirements at 180+ days, or move the transformation logic to Defender. Stop ingestion only after all recommendations are resolved.</li>'
$body += '</ol>'

$body += '<h2>Action findings</h2>'
$body += $findingHtml
$body += '<h2>Inventory by artifact type</h2>'
$body += $artifactCountHtml
$body += '<h2>Consolidated artifact inventory</h2>'
$body += $artifactHtml
$body += '<h2>API collection errors</h2>'
$body += $errorHtml
$body += '<h2>Defender portal steps still required</h2>'
$body += '<ul>'
$body += '<li>Confirm the SOC optimization table/workspace recommendation status.</li>'
$body += '<li>For migration-unavailable rules, download the migration report and follow Microsoft blocker guidance.</li>'
$body += '<li>Use alert tuning only for temporary #EVAL evaluation alerts, with the scope matching both Custom detection and title contains #EVAL.</li>'
$body += '<li>Cancel and delete a custom detection that is not ready; the original analytics rule remains enabled.</li>'
$body += '<li>After validation, complete migrations and then set the SOC optimization recommendation to Completed or Dismissed.</li>'
$body += '</ul>'
$body += "<p class='footer'>Supporting files: $([System.IO.Path]::GetFileName($consolidatedXlsx)) (all findings and the full artifact inventory) and $([System.IO.Path]::GetFileName($summaryMd)).</p>"

ConvertTo-Html -Head $head -Body ($body -join "`n") |
    Set-Content -Path $consolidatedHtml -Encoding UTF8

$excelSheets = [ordered]@{}
$excelSheets['Summary'] = @(
    [pscustomobject]@{ Metric = 'Generated'; Value = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
    [pscustomobject]@{ Metric = 'Cutover status'; Value = $cutoverStatus }
    [pscustomobject]@{ Metric = 'Readiness score (0-100)'; Value = $readinessScore }
    [pscustomobject]@{ Metric = 'Readiness band'; Value = $readinessBand }
    [pscustomobject]@{ Metric = 'Readiness score method'; Value = $assessment.ReadinessScoreMethod }
    [pscustomobject]@{ Metric = 'Subscriptions scanned'; Value = $scannedSubscriptions.Count }
    [pscustomobject]@{ Metric = 'Sentinel workspaces discovered'; Value = $sentinelWorkspaceIds.Count }
    [pscustomobject]@{ Metric = 'Artifacts inventoried'; Value = $artifacts.Count }
    [pscustomobject]@{ Metric = 'Critical findings'; Value = $critical }
    [pscustomobject]@{ Metric = 'High findings'; Value = $high }
    [pscustomobject]@{ Metric = 'Medium findings'; Value = $medium }
    [pscustomobject]@{ Metric = 'Low findings'; Value = $assessment.Summary.Low }
    [pscustomobject]@{ Metric = 'Info findings'; Value = $assessment.Summary.Info }
    [pscustomobject]@{ Metric = 'Analytic rules - potential automatic-migration fit'; Value = $eligibleRules }
    [pscustomobject]@{ Metric = 'Analytic rules - manual/NRT review'; Value = $manualRules }
    [pscustomobject]@{ Metric = 'Tables with unsupported ISOC retention'; Value = $unsupportedRetentionTotal }
    [pscustomobject]@{ Metric = 'Primary workspace candidate (suggestion only)'; Value = $assessment.PrimaryWorkspaceCandidate }
    [pscustomobject]@{ Metric = 'Important'; Value = 'This is an assessment aid, not the SOC optimization portal. It cannot confirm portal recommendations or migration eligibility. Do not stop ingestion until the cutover gate is cleared.' }
)
$excelSheets['Top priorities'] = @($topPriorities)
$excelSheets['Action plan'] = @($actionPlan)
$excelSheets['Findings'] = @($findings | Sort-Object @{ Expression = { $severityRank[$_.Severity] } },Area,Artifact)
$excelSheets['Artifacts'] = @($artifacts | Sort-Object Type,Workspace,Name | ForEach-Object {
    $row = $_.PSObject.Copy()
    if ($row.Query -and ([string]$row.Query).Length -gt 3000) { $row.Query = ([string]$row.Query).Substring(0, 3000) + ' ...[truncated]' }
    $row
})
$excelSheets['Workspace profile'] = @($workspaceProfiles)
$excelSheets['Manual prerequisites'] = @($manualChecklist)
$excelSheets['API errors'] = @($errors)
Export-SimpleXlsx -Path $consolidatedXlsx -Sheets $excelSheets

$packageZip = "$reportBase.zip"
$packageFiles = @(
    $consolidatedHtml
    $summaryMd
    $consolidatedXlsx
)

if (Test-Path -LiteralPath $packageZip) {
    Remove-Item -LiteralPath $packageZip -Force
}
Compress-Archive -Path $packageFiles -DestinationPath $packageZip -CompressionLevel Optimal

foreach ($packageFile in $packageFiles) {
    if (Test-Path -LiteralPath $packageFile) {
        Remove-Item -LiteralPath $packageFile -Force
    }
}

Write-Host ''
Write-Host "Assessment complete." -ForegroundColor Green
Write-Host "ZIP package:       $packageZip"
Write-Host "The individual report files were removed after successful ZIP creation."

[pscustomobject]@{
    Summary = $assessment.Summary
    Scope = "All accessible subscriptions; $($sentinelWorkspaceIds.Count) Sentinel-enabled workspaces"
    PackageZip = $packageZip
    TemporaryReportFilesRemoved = $true
    Errors = @($errors)
} | Format-List
