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

.EXAMPLE
    ./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>"

.EXAMPLE
    ./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>" -PlanName StorageAccounts, KeyVaults
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ManagementGroupId,

    [string[]]$PlanName
)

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
