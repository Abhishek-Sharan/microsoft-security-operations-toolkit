<#
.SYNOPSIS
Assesses Microsoft Sentinel content for migration to the Integrated Security Operations Center (ISOC) model.

.DESCRIPTION
Inventories Sentinel analytics rules, workbooks, Logic App playbooks,
automation rules, data connectors, summary rules, and data collection rules.
It identifies query references to Defender XDR tables and produces action-oriented findings
for manual/automatic custom-detection migration.

Run this script in Azure Cloud Shell (PowerShell) while authenticated to Azure.

.PARAMETER OutputDirectory
Directory for the consolidated report and supporting data. Defaults to the current directory.

.NOTES
SOC optimization portal recommendations are refreshed periodically and may not be visible
through ARM APIs. Use this report together with the Defender portal SOC optimization page.
Preview behavior is subject to change.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string] $OutputDirectory = (Get-Location)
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
                Enabled = [bool]$playbook.properties.state -eq 'Enabled'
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

$artifactCsv = "$reportBase-artifacts.csv"
$artifactJson = "$reportBase-artifacts.json"
$findingCsv = "$reportBase-findings.csv"
$findingJson = "$reportBase-findings.json"
$summaryMd = "$reportBase-report.md"

$artifacts | Sort-Object Type,Workspace,Name | Export-Csv -Path $artifactCsv -NoTypeInformation -Encoding UTF8
$findings | Sort-Object Severity,Area,Artifact | Export-Csv -Path $findingCsv -NoTypeInformation -Encoding UTF8

$critical = @($findings | Where-Object Severity -eq 'Critical').Count
$high = @($findings | Where-Object Severity -eq 'High').Count
$medium = @($findings | Where-Object Severity -eq 'Medium').Count
$eligibleRules = @($artifacts | Where-Object { $_.Type -eq 'Analytic rule' -and $_.Status -match 'Potentially eligible' }).Count
$manualRules = @($artifacts | Where-Object { $_.Type -eq 'Analytic rule' -and $_.Status -match 'Manual' }).Count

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
    [pscustomobject]@{ Step=1; Gate='Discovery'; Owner='SOC Platform Owner'; Action='Complete Defender portal SOC optimization review for every Sentinel-enabled workspace.'; ExitCriteria='Every workspace and affected table has an identified owner and migration status.' }
    [pscustomobject]@{ Step=2; Gate='Access and governance'; Owner='Identity / Defender Platform'; Action='Validate Microsoft Defender Unified RBAC, permissions, and automation identities.'; ExitCriteria='Users, groups, and automation identities can read and operate the required Defender workloads.' }
    [pscustomobject]@{ Step=3; Gate='Detection migration'; Owner='Detection Engineering'; Action='Migrate eligible rules, manually recreate unavailable rules, and keep original rules enabled during validation.'; ExitCriteria='Custom detections pass alert, entity, timing, severity, and automation comparisons.' }
    [pscustomobject]@{ Step=4; Gate='Dependent content'; Owner='SOC Reporting / SOAR / Data Engineering'; Action='Update workbooks, hunting queries, playbooks, automation, DCRs, CI/CD, and external integrations.'; ExitCriteria='Affected content runs against Defender data and passes end-to-end testing.' }
    [pscustomobject]@{ Step=5; Gate='Cutover'; Owner='SOC Change Manager'; Action='Complete migrations, resolve or dismiss portal recommendations, and stop table ingestion only after approval.'; ExitCriteria='No critical/high dependency remains and the cutover plan is approved.' }
)

$fullJson = [pscustomobject]@{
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
    TopPriorities = @($topPriorities)
    Errors = @($errors)
}
$fullJson | ConvertTo-Json -Depth 100 | Set-Content -Path $artifactJson -Encoding UTF8
$findings | ConvertTo-Json -Depth 100 | Set-Content -Path $findingJson -Encoding UTF8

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
$md += "- Full JSON: [$(Split-Path $artifactJson -Leaf)]($(Split-Path $artifactJson -Leaf))"
$md += "- Artifacts CSV: [$(Split-Path $artifactCsv -Leaf)]($(Split-Path $artifactCsv -Leaf))"
$md += "- Findings CSV: [$(Split-Path $findingCsv -Leaf)]($(Split-Path $findingCsv -Leaf))"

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
$body += "<p class='footer'>Supporting files: $([System.IO.Path]::GetFileName($artifactJson)), $([System.IO.Path]::GetFileName($artifactCsv)), $([System.IO.Path]::GetFileName($findingCsv)), and $([System.IO.Path]::GetFileName($summaryMd)).</p>"

ConvertTo-Html -Head $head -Body ($body -join "`n") |
    Set-Content -Path $consolidatedHtml -Encoding UTF8

$packageZip = "$reportBase.zip"
$packageFiles = @(
    $consolidatedHtml
    $summaryMd
    $artifactCsv
    $findingCsv
    $artifactJson
    $findingJson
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
    Summary = $fullJson.Summary
    Scope = "All accessible subscriptions; $($sentinelWorkspaceIds.Count) Sentinel-enabled workspaces"
    PackageZip = $packageZip
    TemporaryReportFilesRemoved = $true
    Errors = @($errors)
} | Format-List
