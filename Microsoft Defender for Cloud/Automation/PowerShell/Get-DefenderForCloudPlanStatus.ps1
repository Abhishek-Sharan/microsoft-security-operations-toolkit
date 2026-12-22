<#
.SYNOPSIS
    Reports the Microsoft Defender for Cloud plan status for every subscription under a management group.

.DESCRIPTION
    Read-only. Enumerates subscriptions under the given management group (including nested
    management groups) and reads all Defender for Cloud pricing plans (for example
    VirtualMachines, StorageAccounts, KeyVaults, Containers, CloudPosture, Api, AI).
    Requires the Az.Resources and Az.Security modules and Reader access (Azure Cloud Shell works).

.PARAMETER ManagementGroupId
    The management group ID (not the display name).

.PARAMETER PlanName
    Optional. One or more plan names to report (for example "StorageAccounts", "KeyVaults").
    When omitted, all plans are reported.

.PARAMETER AcceptDisclaimer
    Optional. Skips the interactive disclaimer prompt (for non-interactive use).

.EXAMPLE
    ./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>"

.EXAMPLE
    ./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>" -PlanName StorageAccounts, KeyVaults
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ManagementGroupId,

    [string[]]$PlanName,

    [switch]$AcceptDisclaimer
)

$disclaimer = @"
Disclaimer:
The author of this script provides it "as is" without any guarantees or warranties of any kind.
By using this script, you acknowledge that you are solely responsible for any damage, data loss, or other issues that may arise from its execution.
It is your responsibility to thoroughly test the script in a controlled environment before deploying it in a production setting.
The author will not be held liable for any consequences resulting from the use of this script. Use at your own risk.
"@

Write-Host $disclaimer -ForegroundColor Yellow
Write-Host ""

if (-not $AcceptDisclaimer) {
    $confirmation = Read-Host "Do you accept the disclaimer and wish to proceed? (Y/N)"
    if ($confirmation -notmatch '^[Yy]$') {
        Write-Host "Operation cancelled by user." -ForegroundColor Red
        exit 1
    }
}

# Recursively collect subscriptions from nested management groups
function Get-MgSubscriptions($children) {
    foreach ($child in $children) {
        if ($child.Type -like "*subscriptions") { $child }
        elseif ($child.Children) { Get-MgSubscriptions $child.Children }
    }
}

$mg = Get-AzManagementGroup -GroupName $ManagementGroupId -Expand -Recurse
$subs = @(Get-MgSubscriptions $mg.Children)
Write-Host "Found $($subs.Count) subscription(s) under $ManagementGroupId"

$results = foreach ($sub in $subs) {
    $subId = $sub.Name

    try {
        Set-AzContext -SubscriptionId $subId -ErrorAction Stop | Out-Null

        $plans = Get-AzSecurityPricing -ErrorAction Stop
        if ($PlanName) { $plans = $plans | Where-Object { $PlanName -contains $_.Name } }

        foreach ($plan in $plans) {
            [PSCustomObject]@{
                SubscriptionId     = $subId
                Plan               = $plan.Name
                PricingTier        = $plan.PricingTier
                SubPlan            = $plan.SubPlan
                FreeTrialRemaining = $plan.FreeTrialRemainingTime
            }
        }
    }
    catch {
        [PSCustomObject]@{
            SubscriptionId     = $subId
            Plan               = "Error"
            PricingTier        = "Error"
            SubPlan            = $null
            FreeTrialRemaining = $_.Exception.Message
        }
    }
}

$results | Format-Table -AutoSize
