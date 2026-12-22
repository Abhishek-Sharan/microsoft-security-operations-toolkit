# Microsoft Defender for Cloud

This section contains Microsoft Defender for Cloud queries, scripts, and automation templates.

## ⚠️ Disclaimer
This project is provided for educational and demonstration purposes only.

The software, scripts, workflows, queries, and examples included in this repository are provided "as is", without warranties or guarantees of any kind, express or implied. The authors and contributors make no representations regarding reliability, safety, suitability, security, legality, or fitness for any particular purpose.

By using this project, you acknowledge and agree that:

- 🧑‍💻 You are solely responsible for how you use, modify, deploy, or distribute the software.
- 🧪 You must thoroughly test the project in a controlled and secure environment before using it in production or with sensitive systems/data.
- 🚫 The authors are not responsible for any damage, losses, security incidents, operational failures, legal issues, compliance violations, data loss, financial losses, or other consequences resulting from the use of this project.
- 📜 Users are responsible for ensuring compliance with all applicable laws, regulations, platform policies, licensing requirements, and organizational security practices.

## Folder structure

| Folder | Purpose |
| --- | --- |
| `Queries/` | KQL queries for Defender for Cloud posture and recommendation analysis. |
| `Automation/` | ARM, Logic App, PowerShell, or playbook templates that automate Defender for Cloud workflows. |

## Current content

| File | Description |
| --- | --- |
| `Queries/Posture-Management/ResourcesMovingFromHealthyToUnhealthyState.kql` | Finds resources that recently moved from healthy to unhealthy recommendation state. |
| `Automation/Logic-Apps/ResourcesMovingFromHealthyToUnhealthyState.arm.json` | ARM template for a Logic App that emails a report for resources moving from healthy to unhealthy state. |
| `Automation/PowerShell/Get-DefenderForCloudPlanStatus.ps1` | Read-only script that reports the status (tier, sub-plan, free trial) of all Defender for Cloud plans for every subscription under a management group (`-ManagementGroupId`). Use `-PlanName` to limit the plans. |

Review parameters such as workspace name, resource group, API connections, and email recipient before deployment.

## Get-DefenderForCloudPlanStatus.ps1

Reports the Defender for Cloud plan status (`VirtualMachines`, `StorageAccounts`, `KeyVaults`, `Containers`, `CloudPosture`, `Api`, `AI`, and others returned by `Get-AzSecurityPricing`) for every subscription under a management group, including subscriptions in nested management groups. The script is read-only: it does not change any Defender for Cloud configuration.

### Prerequisites

- Azure Cloud Shell (PowerShell) or a PowerShell session with the `Az.Accounts`, `Az.Resources`, and `Az.Security` modules, signed in with `Connect-AzAccount`.
- Reader access on the management group and its subscriptions.

### Parameters

| Parameter | Required | Description |
| --- | --- | --- |
| `-ManagementGroupId` | Yes | Management group **ID** (not the display name). |
| `-PlanName` | No | One or more plan names to report. Defaults to all plans. |

The script displays the disclaimer and asks for confirmation (`Y/N`) before it queries anything; answering anything other than `Y` exits without running.

### Examples

```powershell
# All plans for all subscriptions under the management group
./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>"

# Only selected plans
./Get-DefenderForCloudPlanStatus.ps1 -ManagementGroupId "<management-group-id>" -PlanName StorageAccounts, KeyVaults
```

### Output

One row per subscription and plan with `SubscriptionId`, `Plan`, `PricingTier` (`Free` or `Standard`), `SubPlan`, and `FreeTrialRemaining`. Subscriptions that cannot be queried are shown with `Error` and the exception message.

If the script reports `Found 0 subscription(s)`, confirm that you used the management group ID and that you have Reader access.

