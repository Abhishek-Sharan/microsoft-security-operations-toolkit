# ISOC - Defender XDR Table Impact Assessment

This folder contains scripts used to support ISOC migration analysis.

## Script

- `Convert-SocOptToCsv.ps1` - filters SOC optimization exports to Defender XDR table-migration recommendations and produces CSV outputs for analysis.

## KQL

- `XdrTableUsage30d.kql` - estimates 30-day billable ingestion for Defender XDR-related tables from the `Usage` table.
- `LogicAppsUsingXdrTables.arg.kql` - Azure Resource Graph query to identify Logic Apps whose workflow definition references Defender XDR table names.

### What this KQL does

1. Defines a fixed list of Defender XDR tables relevant to migration impact assessment.
2. Filters `Usage` to the last 30 days, billable records only.
3. Calculates daily ingestion (`DailyGB`) per table.
4. Aggregates per table to return average daily ingestion, peak daily ingestion, and number of days with data.
5. Sorts highest average daily ingestion first to identify top-impact tables.

### Output columns

| Column | Meaning |
| --- | --- |
| `DataType` | The Log Analytics table name (for example `DeviceProcessEvents`, `EmailEvents`). |
| `AvgDailyGB` | Average billable ingestion per day in GB over the analyzed period (30 days). |
| `PeakDailyGB` | Highest single-day billable ingestion in GB for that table in the analyzed period. |
| `DaysWithData` | Count of days (within the 30-day window) where the table had billable data. |

### ARG query output columns (`LogicAppsUsingXdrTables.arg.kql`)

| Column | Meaning |
| --- | --- |
| `name` | Logic App workflow name. |
| `resourceGroup` | Resource group containing the Logic App. |
| `subscriptionId` | Subscription ID where the Logic App exists. |
| `location` | Azure region of the Logic App. |
| `state` | Current workflow state (for example `Enabled` or `Disabled`). |

## ⚠️ Disclaimer

This project is provided for educational and demonstration purposes only.

The software, scripts, workflows, prompts, and examples included in this repository are provided **"as is"**, without warranties or guarantees of any kind, express or implied. The authors and contributors make no representations regarding reliability, safety, suitability, security, legality, or fitness for any particular purpose.

By using this project, you acknowledge and agree that:

- You are solely responsible for how you use, modify, deploy, or distribute the content.
- You must thoroughly test in a controlled and secure environment before using in production or with sensitive systems/data.
- You are responsible for validating security, reliability, compliance, and operational impact before use.

### Use at your own risk.
