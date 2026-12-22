# Microsoft Sentinel to ISOC migration assessment

> **Disclaimer:** This project is provided for educational and demonstration purposes only. The scripts and examples are provided **"as is"**, without warranties or guarantees of any kind. The author and contributors are not liable for damage, data loss, or other consequences resulting from execution or use. Test in a controlled environment before production use and validate all Azure permissions, resource changes, report handling, and migration outcomes.
>
> **Incubation status:** This script is currently in incubation and may require further improvements and refinements based on testing and user feedback. Validate every result against the Microsoft Defender portal, SOC optimization recommendations, and your tenant configuration before making migration decisions.

This folder contains read-only and assessment tools for planning a migration from Microsoft Sentinel to the Integrated Security Operations Center (ISOC) model in Microsoft Defender.

The primary tool, `Assess-SentinelISOCMigration.ps1`, inventories Sentinel content and identifies likely migration dependencies across all accessible enabled Azure subscriptions.

> [!IMPORTANT]
> This script is an assessment aid. It does not confirm SOC optimization recommendations or automatically change Azure resources. Use the Microsoft Defender portal's SOC optimization recommendations as the authoritative migration workflow.

## Contents

| File | Purpose |
| --- | --- |
| `Assess-SentinelISOCMigration.ps1` | Discovers Sentinel-enabled workspaces and generates an ISOC migration assessment package. |
| `Convert-SocOptToCsv.ps1` | Converts exported SOC optimization JSON recommendations into detailed and summarized CSV files. |
| `XdrTableUsage30d.kql` | Estimates 30-day billable ingestion for Defender XDR-related tables. |
| `LogicAppsUsingXdrTables.arg.kql` | Finds Logic App workflow definitions that reference Defender XDR table names. |

## Assessment script

`Assess-SentinelISOCMigration.ps1`:

- Asks for consent before scanning Azure.
- Uses the existing Azure PowerShell context.
- Enumerates accessible enabled Azure subscriptions.
- Discovers Sentinel-enabled Log Analytics workspaces.
- Inventories analytics rules and their KQL queries.
- Inventories summary rules, automation rules, and data connectors.
- Inventories workbooks, Logic App playbooks, and data collection rules.
- Validates the scriptable prerequisites from the Microsoft Learn guide [Transition an existing Microsoft Sentinel deployment to ISOC](https://learn.microsoft.com/en-us/azure/sentinel/transition-existing-sentinel-deployment): table retention, dedicated cluster and commitment-tier billing impact, saved and hunting queries, repository (CI/CD) connections, Sentinel role assignments, playbook identities, and 30-day Defender table ingestion. See [ISOC transition prerequisite checks](#isoc-transition-prerequisite-checks).
- Lists portal-only and commercial steps in a manual prerequisites checklist.
- Identifies common Defender XDR table and field dependencies.
- Produces assessment findings for scheduling, cross-workspace queries, NRT detections, automation, workbooks, playbooks, JSON columns, and DCRs.
- Assigns each finding a migration phase, recommended owner, required action, and validation or exit evidence.
- Calculates a cutover readiness status: **BLOCKED**, **CONDITIONAL**, or **READY FOR PORTAL VALIDATION**.
- Calculates a transparent 0–100 readiness score and shows the five highest-priority Critical, High, or Medium findings at the top of the report.
- Provides a five-gate execution plan covering discovery, governance, detection migration, dependent content, and cutover.
- Creates one ZIP package containing an HTML report, a Markdown report, and an Excel workbook.
- Removes the temporary report files after the ZIP is created successfully.

### Readiness score

The HTML and Markdown reports include a 0–100 migration readiness score and the five highest-priority Critical, High, or Medium findings.

The score starts at 100 and applies these penalties:

| Item | Penalty |
| --- | ---: |
| Critical finding | -15 points |
| High finding | -5 points |
| Medium finding | -2 points |
| API collection error | -3 points |

The calculation is:

```text
ReadinessScore =
100
- (Critical findings × 15)
- (High findings × 5)
- (Medium findings × 2)
- (API collection errors × 3)
```

The result is limited to a range of 0–100.

| Score | Readiness band | Meaning |
| --- | --- | --- |
| 80–100 | **READY FOR FINAL PORTAL VALIDATION** | No script-detected blocker or high-risk item remains, or the remaining findings are informational/low priority. Defender portal and RBAC validation are still required. |
| 50–79 | **CONDITIONALLY READY — VALIDATION REQUIRED** | Script-detected findings require investigation, remediation, or proof of no migration impact. |
| 0–49 | **NOT READY — MIGRATION BLOCKERS OR RISK** | Critical or multiple high/medium findings remain. Do not stop ingestion until the issues are resolved or formally accepted. |

The readiness score is a prioritization aid calculated from the script's findings. It is not a Microsoft support determination, migration certification, or proof that ingestion can be stopped. Microsoft Defender SOC optimization recommendations remain the authoritative source for affected tables and workspace content.

### Finding severity classification

| Severity | Script condition | Resulting guidance |
| --- | --- | --- |
| **Critical** | An analytic rule both uses `workspace()` or a cross-workspace union and references a script-detected affected Defender XDR table. | Treat as a likely migration blocker. Redesign the detection for one tenant/local Defender XDR data or retain the Sentinel rule until a supported alternative is validated. |
| **High** | An analytic rule has unsupported scheduling or NRT/Continuous constraints and references an affected Defender XDR table. | Review scheduling, lookback, frequency, operators, and table support. Map to the closest custom-detection frequency or redesign. |
| **High** | A workbook query explicitly references an affected Defender XDR table. | Update the query/data source to Advanced Hunting and validate tiles, filters, parameters, and Defender Unified RBAC. |
| **High** | A playbook explicitly references an affected Defender XDR table. | If the playbook reads that table through Log Analytics or Azure Monitor Logs, replace the query action with Microsoft Graph Advanced Hunting and validate authentication, response parsing, and downstream actions. |
| **High** | A DCR explicitly references an affected Defender XDR table. | Verify DCR streams and transformations. Keep the table at 180+ days if the DCR must continue, or move the transformation logic to Defender. |
| **Medium** | An eligible analytic rule references an affected Defender XDR table and passes the script's basic cross-workspace/schedule checks. | Evaluate the rule with the SOC optimization migration tool and compare alerts, entities, timing, severity, and automation before completing migration. |
| **Medium** | An affected table and matching JSON-sensitive column are referenced in an analytic-rule query. | Add `todynamic()` or `tostring()` conversions where required and validate the rewritten query. |
| **Medium** | A summary rule references an affected Defender XDR table. | Document the aggregation and determine whether an Advanced Hunting workflow or retained ingestion is required. |
| **High** | A hunting query (saved search in the Hunting Queries category) explicitly references an affected Defender XDR table. | Update the query to Advanced Hunting and validate results before ingestion is reduced. |
| **Medium** | A non-hunting saved search or function explicitly references an affected Defender XDR table. | Update the query to Advanced Hunting and validate results before ingestion is reduced. |
| **Medium** | A table has interactive or total retention between 91 and 179 days. | Set a supported retention value (90 days, or 180 days and beyond) before transitioning to avoid unexpected billing changes. |
| **Medium** | A workspace is linked to a dedicated cluster. | ISOC usage is billed separately and does not count toward the cluster commitment. Review with your Microsoft account team. |
| **Medium** | A workspace SKU has a capacity reservation (commitment tier). | ISOC does not offer commitment-tier pricing. Review pricing and discounts with your Microsoft account team. |
| **Medium** | A Sentinel repository (CI/CD) connection exists. | Review the repository and pipelines for references to affected tables and schemas. |
| **Medium** | Sentinel role assignments exist at or above a workspace scope. | Import roles into Defender RBAC (primary workspace), activate Defender RBAC workloads, and manually assign roles for secondary workspaces. |
| **Medium** | A playbook that references an affected Defender XDR table is detected. | Confirm the managed identity or API connection account can read Defender advanced hunting data and keeps required Sentinel access. |
| **Low** | A workbook contains workspace KQL but no script-detected affected Defender XDR table. | Manual verification only. Workspace or Log Analytics use alone is not proof of migration impact. |
| **Info** | An analytic rule directly references a covered Defender XDR table but no higher-severity scheduling, NRT, or cross-workspace condition was detected. | Record as a table dependency and validate it in the Defender portal. It is context, not a confirmed portal recommendation. |

The script does not add Critical, High, or Medium findings for:

- Every analytic rule or every automation rule.
- Every data connector.
- Generic Log Analytics or Azure Monitor usage without an affected table reference.
- Saved-search definitions or system-generated Log Management searches that do not reference an affected Defender XDR table.
- A workbook or playbook that merely uses an incident/alert trigger without a detected affected-table dependency.

Only Critical, High, and Medium findings are displayed in the HTML and Markdown action-finding tables. Low and Informational findings are included in the Excel workbook's **Findings** sheet for audit context, but they are excluded from the prioritized HTML and Markdown view.

### Sentinel workspace detection

The script considers a workspace Sentinel-enabled when any of the following is true:

1. A Microsoft Sentinel onboarding-state resource exists.
2. A Sentinel solution explicitly references the workspace.
3. The Microsoft Sentinel `alertRules` provider endpoint successfully returns data.

A Log Analytics workspace that does not pass these checks is not assessed.

### Defender XDR table names detected by the script

The script uses the following table names as a Defender XDR table-reference heuristic. These names are used to identify possible workbooks, playbooks, analytic rules, hunting queries, DCRs, and other content that may require review before Defender XDR table ingestion is stopped.

| Table category | Table names |
| --- | --- |
| Alerts and evidence | `AlertEvidence`, `AlertInfo` |
| Azure Activity | `AzureActivity` |
| Behavior | `BehaviorEntities`, `BehaviorInfo` |
| Defender for Cloud | `BehaviorInfo`, `BehaviorEntities`, `CloudStorageEvents`, `CloudStorageAggregatedEventsV2`, `CloudPolicyEnforcementEvents`, `CloudKeyVaultEvents`, `CloudKeyVaultRawEvents`, `CloudHttpIncomingEvents`, `CloudProcessEvents`, `CloudStorageAggregatedEvents`, `CloudAuditEvents`, `CloudDnsEvents` |
| Defender for Cloud Apps | `CloudAppEvents`, `OAuthAppInfo` |
| Defender for Endpoint | `DeviceEvents`, `DeviceFileCertificateInfo`, `DeviceFileEvents`, `DeviceImageLoadEvents`, `DeviceInfo`, `DeviceLogonEvents`, `DeviceNetworkEvents`, `DeviceNetworkInfo`, `DeviceProcessEvents`, `DeviceRegistryEvents`, `DisruptionAndResponseEvents` |
| Defender for Identity | `IdentityAccountInfo`, `IdentityDirectoryEvents`, `IdentityEvents`, `IdentityInfo`, `IdentityLogonEvents`, `IdentityQueryEvents`, `AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `AADUserRiskEvents` |
| Defender for Office 365 | `CallActivityEvents`, `CampaignInfo`, `EmailAttachmentInfo`, `EmailEvents`, `EmailPostDeliveryEvents`, `EmailUrlInfo`, `FileMaliciousContentInfo`, `MessageEvents`, `MessagePostDeliveryEvents`, `MessageUrlInfo`, `UrlClickEvents` |
| Exposure and graph | `ExposureGraphEdges`, `ExposureGraphNodes` |

The script also recognizes these Microsoft Sentinel table aliases when identifying possible Defender XDR equivalents:

| Microsoft Sentinel or workspace table | Possible Defender XDR equivalents |
| --- | --- |
| `SecurityAlert` | `AlertInfo`, `AlertEvidence` |
| `SigninLogs` | `AADSignInEventsBeta` |
| `AuditLogs` | `CloudAppEvents` |
| `OfficeActivity` | `CloudAppEvents` |

This is a targeted heuristic list, not a complete list of every Microsoft Sentinel or Defender XDR table. Microsoft updates table availability and schemas based on tenant configuration and licensing. Always confirm the exact affected-table recommendation and Advanced Hunting schema in the Microsoft Defender portal.

### JSON columns with special conversion guidance

The script warns about JSON-string columns on these table and column combinations. Some columns are `dynamic` in Log Analytics but JSON-formatted strings in Advanced Hunting, so queries copied into Advanced Hunting need `todynamic()` before accessing nested values and `tostring()` when comparing extracted values with text.

> **Source:** The table and column list is taken from the Microsoft Learn article [Automatically migrate Microsoft Sentinel analytics rules to custom detections](https://learn.microsoft.com/en-us/azure/sentinel/transition-custom-detections-automatic) (section *Evaluate and edit custom detections*). Microsoft may update this list; check the article for the current set of affected columns.

| Table | Columns that may require `todynamic()` or `tostring()` |
| --- | --- |
| `DeviceNetworkInfo` | `ConnectedNetworks`, `DefaultGateways`, `DnsAddresses`, `IPAddresses` |
| `DeviceNetworkEvents` | `AdditionalFields` |
| `DeviceProcessEvents` | `AdditionalFields` |
| `DeviceInfo` | `AdditionalFields`, `LoggedOnUsers` |
| `DeviceFileEvents` | `AdditionalFields` |
| `DeviceLogonEvents` | `AdditionalFields` |
| `DeviceEvents` | `AdditionalFields` |
| `AlertEvidence` | `AdditionalFields` |
| `EmailEvents` | `AdditionalFields` |

### Artifacts assessed

| Artifact | Migration considerations |
| --- | --- |
| Analytic rules | Automatic migration eligibility, NRT constraints, scheduling, cross-workspace queries, entity mapping, alert behavior, and downstream automation. |
| Summary rules | Whether an equivalent Defender XDR workflow exists. |
| Automation rules | Conversion to Defender alert-triggered or incident-triggered automation where supported. |
| Data connectors | Whether ingestion remains necessary outside supported Defender XDR tables. |
| Workbooks | Replacement of Log Analytics queries with Advanced Hunting queries and validation of tiles, parameters, filters, and RBAC. |
| Logic App playbooks | Replacement of workspace query actions with Microsoft Graph Advanced Hunting API calls where required. |
| Data collection rules | Retention and transformation dependencies before Defender XDR ingestion is stopped. |
| Saved and hunting queries | Only those that reference an affected Defender XDR table; update to Advanced Hunting before ingestion is reduced. |
| Table retention | Tables with retention values that ISOC does not support (91-179 days). |
| Repository connections | Sentinel repositories (CI/CD) that may deploy content referencing affected tables. |
| Sentinel role assignments | Sentinel roles to carry into Defender RBAC and verify after activation. |
| Defender table ingestion | 30-day billable GB per Defender XDR table, to prioritize validation and cutover. |

## ISOC transition prerequisite checks

The script validates the parts of the [Microsoft Learn transition guide](https://learn.microsoft.com/en-us/azure/sentinel/transition-existing-sentinel-deployment) that can be checked with read-only calls.

| Guide step | What the script checks | Source |
| --- | --- | --- |
| Align table retention | Flags tables with interactive or total retention between 91 and 179 days. | Workspace Tables API |
| Billing: dedicated clusters | Detects workspaces linked to a dedicated cluster. | Workspace `features.clusterResourceId` |
| Billing: commitment tiers | Detects workspaces with a capacity reservation. Verify the Sentinel pricing tier in the portal too. | Workspace SKU |
| Update content: queries | Finds saved and hunting queries that reference affected tables. | Saved searches API |
| Update content: CI/CD | Inventories Sentinel repository connections. | Sentinel `sourcecontrols` |
| Import roles into Defender RBAC | Lists Sentinel role assignments at or above each workspace scope. | Azure RBAC role assignments |
| Update content: playbooks | Reports the managed identity type of playbooks that reference affected tables. | Logic App `identity` |
| Stop duplicate ingestion (planning) | Reports 30-day billable GB per workspace and per Defender XDR table, and suggests a primary workspace candidate by Defender table volume. | Log Analytics `Usage` table |

The following steps are portal-only, commercial, or design decisions and are not validated by the script. They are listed in the report's **Manual prerequisites checklist**:

- ISOC eligibility, including the Sentinel data lake onboarding date restriction.
- Confirming the tenant-wide scope and that no Sentinel workspaces exist in subscriptions the identity cannot access.
- Choosing the primary workspace.
- Connecting every workspace to the Defender portal.
- Discounts and the Microsoft 365 data benefit.
- Import roles and Activate workloads during onboarding.
- MSSP considerations.
- SOC optimization recommendations and validation testing.
- Stopping duplicate ingestion (the script never changes ingestion).

## Prerequisites

Run the script from Azure Cloud Shell or a local PowerShell session.

### Required PowerShell modules

- `Az.Accounts`
- `Az.Resources` or Azure CLI-provided identity support used by `Get-AzSubscription`
- `Az.OperationalInsights` (optional; used for the 30-day ingestion query. Without it, or with `-SkipIngestionQuery`, those checks are skipped.)

Install or update the modules if needed:

```powershell
Install-Module Az.Accounts, Az.Resources, Az.OperationalInsights -Scope CurrentUser -Force
```

### Azure authentication

Authenticate before running the script:

```powershell
Connect-AzAccount
```

In Azure Cloud Shell, authentication is usually inherited from the Cloud Shell session. Confirm the available subscriptions:

```powershell
Get-AzSubscription
```

### Recommended Azure permissions

The identity must be able to read:

- Azure subscriptions and resource groups.
- Log Analytics workspaces.
- Microsoft Sentinel workspace content.
- Microsoft Sentinel solutions and data connectors.
- Workbooks and data collection rules.
- Logic App workflows.
- Workspace tables, saved searches, and Sentinel repository connections.
- Azure RBAC role assignments at workspace scope.
- Log Analytics data (read-only query against the `Usage` table), unless `-SkipIngestionQuery` is used.

The script is read-oriented, but Azure RBAC still determines whether each collection endpoint is accessible. Missing permissions are recorded in the report when collection fails.

## Running the assessment

### Option 1: Run in Azure Cloud Shell

1. Open Azure Cloud Shell and select **PowerShell**.
2. Upload `Assess-SentinelISOCMigration.ps1`.
3. Run:

```powershell
./Assess-SentinelISOCMigration.ps1
```

### Option 2: Specify an output directory

```powershell
./Assess-SentinelISOCMigration.ps1 -OutputDirectory "./ISOC-assessment"
```

### Option 3: Skip the 30-day ingestion query

```powershell
./Assess-SentinelISOCMigration.ps1 -SkipIngestionQuery
```

Use this if you do not have Log Analytics read access or the `Az.OperationalInsights` module. The workspace profile then shows `n/a` for ingestion volumes.

The script first prints a disclaimer and asks for consent:

```text
Do you consent to scan all accessible Azure subscriptions and their Sentinel-enabled workspaces? (Y/N)
```

Enter `Y` or `Yes` to continue. A decline or any other response cancels the assessment without scanning subscription data.

## Output package

A successful assessment creates one timestamped ZIP file:

```text
Sentinel-ISOC-Assessment-<timestamp>.zip
```

The ZIP contains:

| File | Description |
| --- | --- |
| `*-report.html` | Consolidated browser-friendly assessment report with an executive summary, findings, workspace profile, and manual prerequisites checklist. |
| `*-report.md` | Markdown assessment report. |
| `*-report.xlsx` | Excel workbook with the same data in filterable sheets: **Summary**, **Top priorities**, **Action plan**, **Findings** (all severities), **Artifacts** (full inventory), **Workspace profile**, **Manual prerequisites**, and **API errors**. |

The workbook is generated by the script itself, so no Excel module or Excel installation is required. Cell text is limited to 32,000 characters and the artifact **Query** column is truncated to 3,000 characters.

The script does not retain the extracted HTML, Markdown, or Excel files after the ZIP is created successfully.

## How to review the report

Start with the HTML report in the ZIP package. Review findings in this order:

1. **Critical findings** - likely migration blockers such as cross-workspace KQL.
2. **High findings** - scheduling, NRT, automation, workbook, playbook, and DCR dependencies.
3. **Medium findings** - JSON conversion, summary rules, and review items.
4. **Low and informational findings** - table and field dependencies that require context.

For each analytic rule:

1. Open the Microsoft Defender portal SOC optimization recommendation.
2. Confirm whether the rule is **Ready to migrate** or unavailable.
3. Start migration or manually recreate the rule.
4. Keep the original rule enabled during validation.
5. Compare alert volume, timing, severity, title, entities, and downstream automation.
6. Complete migration only after validation passes.

Do not stop ingestion until all affected content, permissions, DCR logic, automation, workbooks, and integrations have been updated and validated.

## Migration validation guidance

Custom detections differ from Microsoft Sentinel analytics rules in several areas:

- Fixed custom-detection frequencies and lookback periods.
- Limited Continuous (NRT) query support.
- Central Defender alert grouping and incident correlation.
- Alert-triggered Defender automation instead of Sentinel analytics-rule automation.
- One tactic and one identifier per entity type.
- No direct support for `workspace()` cross-workspace queries.
- No nested Advanced Hunting functions.
- Initial custom-detection evaluation of the previous 30 days.
- JSON-string fields that may require `todynamic()` and `tostring()`.

Examples of migration testing:

- Run the proposed Advanced Hunting query.
- Verify table and field names.
- Validate entity mappings.
- Rebuild dynamic alert titles and custom details.
- Recreate alert-triggered playbooks.
- Test alert grouping and incident correlation behavior.
- Compare #EVAL alerts with original analytics-rule results.
- Confirm that only temporary #EVAL alerts are tuned or auto-resolved.

## Downloading and cleaning up output

To download the ZIP from Azure Cloud Shell, use the Cloud Shell **Download** action for the generated ZIP file or the download method supported by your Cloud Shell session.

Delete the package after copying it to an approved location:

```powershell
Remove-Item "./Sentinel-ISOC-Assessment-*.zip" -Force
```

## Security and data handling

The script only queries Azure resource metadata, Sentinel-related content, Azure RBAC role assignments, and (optionally) a read-only Log Analytics `Usage` query. It does not:

- Disable analytics rules.
- Stop table ingestion.
- Change workspace retention.
- Modify workbooks or playbooks.
- Create custom detections.
- Change Defender RBAC.
- Install or remove Azure resources.

The report can contain workspace names, resource IDs, rule names, KQL queries, workbook definitions, playbook definitions, and the object IDs of principals holding Sentinel roles. Store and share the ZIP only through approved channels.

## Important limitations

- SOC optimization recommendations are refreshed periodically and are not the source of truth for every dependency.
- Recent workspace changes may take time to appear in Defender portal recommendations.
- Cross-workspace, parser, comment-only, and indirect table references may require manual review.
- The script's migration eligibility checks are heuristics, not a guarantee of portal eligibility.
- Some Sentinel features do not have direct custom-detection equivalents.
- A successful API response does not by itself guarantee complete migration readiness.
- Validate every finding against the actual tenant, detection intent, automation, and data availability.
- A Log Analytics or Azure Monitor dependency is not automatically an ISOC impact. The script flags generic connector use only as low-severity manual review; it flags a workbook or playbook as affected when it detects a known Defender XDR table reference. Validate that reference against the real query.
- Workbook and Logic App inventory status is based on detected affected-table references. A status of **No affected Defender XDR table detected; no script-based change inferred** means no direct table dependency was found by the script; it does not mean the playbook or workbook requires no review for triggers, incident behavior, permissions, or downstream integrations.
- Automation-rule status is classified from the ARM `triggeringLogic.triggersOn`, `triggeringLogic.triggersWhen`, `conditions[].conditionType`, and condition property names. The script deterministically reports direct analytic-rule conditions, alert-triggered rules, incident-triggered rules, generic triggers, or unavailable trigger metadata. It does not infer a migration finding until the analytic-rule or alert/incident dependency is confirmed.
- HTML and Markdown action-finding tables show only Critical, High, and Medium findings. Low and informational observations are included in the Excel workbook's **Findings** sheet for audit purposes but are excluded from the prioritized recommendation view.
- DCR findings require an affected Defender XDR table reference or a manual review of DCR streams and transformations. A DCR that processes or routes non-Defender XDR data is not automatically affected by stopping supported XDR table ingestion.
- Summary-rule findings are limited to summary rules that reference a script-detected affected Defender XDR table.
- Automation rules are classified in the inventory only. Direct analytic-rule conditions are identified explicitly; alert-triggered and incident-triggered rules are distinguished, but automation rules do not create Critical, High, or Medium migration findings solely from their trigger type.
- Analytic-rule migration findings require an affected Defender XDR table reference. Scheduling, NRT, and cross-workspace findings may still be relevant for rules that have those structural characteristics, but table-dependent migration is not inferred from unrelated Sentinel rules.
- The table retention check flags values between 91 and 179 days based on the Microsoft Learn guidance that values such as 120 or 150 days are unsupported. Confirm the supported values in the current ISOC documentation.
- Commitment-tier detection uses the workspace SKU. Confirm the Sentinel pricing tier in the portal.
- If a read call such as role assignments or saved searches returns an HTTP error that the script does not treat as an exception, the result is indistinguishable from "no items found". Confirm permissions if a count looks unexpectedly low.
- The role assignment inventory lists principal object IDs and role names; it does not resolve display names and does not import or activate Defender RBAC.
- The primary workspace candidate is based only on 30-day Defender table ingestion. The choice of primary workspace is a design decision.

## Recommended migration sequence

1. Discover all Sentinel-enabled workspaces.
2. Review billing impact (dedicated clusters, commitment tiers, discounts) with your Microsoft account team and align table retention to supported values.
3. Connect every workspace to the Defender portal and review SOC optimization **Lower Defender data costs** recommendations.
4. Update Microsoft Defender Unified RBAC (Import roles and Activate workloads).
5. Update analytics rules with automatic migration or manual conversion.
6. Validate custom detections and alert compatibility.
7. Update workbooks, saved and hunting queries, playbooks, automation rules, DCRs, CI/CD, and external integrations.
8. Complete migration for validated detections.
9. Keep DCR-dependent tables at 180+ days or move logic to Defender.
10. Stop Defender XDR table ingestion only after all recommendations and dependencies are resolved.

## Other ISOC tools

### Export SOC optimization recommendations

Use `Convert-SocOptToCsv.ps1` with local SOC optimization JSON exports:

```powershell
./Convert-SocOptToCsv.ps1 -Path "./soc-optimization-*.json" -OutDir "./soc-opt-output"
```

It creates:

- `xdr-migration-detail.csv` - one row per table and dependent object.
- `xdr-migration-summary.csv` - one row per object with all affected tables.

### Estimate Defender XDR table ingestion

Run `XdrTableUsage30d.kql` against a Log Analytics workspace in Log Analytics or Azure Monitor Logs.

The query summarizes 30-day billable usage for common Defender XDR tables and helps identify high-volume tables for migration planning.

### Find XDR-dependent Logic Apps

Run `LogicAppsUsingXdrTables.arg.kql` in Azure Resource Graph Explorer.

It identifies Logic App workflows whose workflow definitions contain known Defender XDR table names.

