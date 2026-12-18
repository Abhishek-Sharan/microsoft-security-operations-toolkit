# ISOC

This folder contains tools for planning and assessing migration from Microsoft Sentinel to the Integrated Security Operations Center (ISOC) model.

## Available tools

| Tool | Description |
| --- | --- |
| [Sentinel-ISOC-Migration-Assessment](Sentinel-ISOC-Migration-Assessment/README.md) | Scans Sentinel-enabled workspaces and creates a consolidated migration assessment package. |
| [Convert-SocOptToCsv.ps1](Convert-SocOptToCsv.ps1) | Converts exported SOC optimization JSON recommendations into detailed and summarized CSV files. |
| [XdrTableUsage30d.kql](XdrTableUsage30d.kql) | Estimates 30-day billable ingestion for common Defender XDR-related tables. |
| [LogicAppsUsingXdrTables.arg.kql](LogicAppsUsingXdrTables.arg.kql) | Finds Logic Apps whose workflow definitions reference Defender XDR table names. |

## Recommended starting point

Start with the [Sentinel-ISOC-Migration-Assessment](Sentinel-ISOC-Migration-Assessment/README.md) for the complete workspace discovery and migration assessment workflow.
