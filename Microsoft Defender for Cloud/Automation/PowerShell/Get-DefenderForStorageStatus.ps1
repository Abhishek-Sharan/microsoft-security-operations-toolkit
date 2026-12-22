<#
.SYNOPSIS
    Reports the Microsoft Defender for Storage plan status for every subscription under a management group.

.DESCRIPTION
    Read-only. Enumerates subscriptions under the given management group (including nested
    management groups) and reads the "StorageAccounts" Defender for Cloud pricing plan.
    Requires the Az.Resources and Az.Security modules and Reader access (Azure Cloud Shell works).

.PARAMETER ManagementGroupId
    The management group ID (not the display name).

.EXAMPLE
    ./Get-DefenderForStorageStatus.ps1 -ManagementGroupId "<management-group-id>"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$ManagementGroupId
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

        $pricing = Get-AzSecurityPricing -Name "StorageAccounts" -ErrorAction Stop

        [PSCustomObject]@{
            SubscriptionId     = $subId
            PricingTier        = $pricing.PricingTier
            FreeTrialRemaining = $pricing.FreeTrialRemainingTime
        }
    }
    catch {
        [PSCustomObject]@{
            SubscriptionId     = $subId
            PricingTier        = "Error"
            FreeTrialRemaining = $_.Exception.Message
        }
    }
}

$results | Format-Table -AutoSize
