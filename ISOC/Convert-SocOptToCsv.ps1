<#
.SYNOPSIS
  Filters SOC optimization exports to the Defender XDR table-migration recommendations
  and writes them to CSV.
.DESCRIPTION
  Reads one or more SOC optimization JSON exports (az rest output wrapped in "value",
  or a combined export with Workspace + Recommendations per entry) and keeps only
  active Precision_XdrIngestion_TableMigration recommendations.
  Output:
    xdr-migration-detail.csv  - one row per table x dependent object
    xdr-migration-summary.csv - each analytics rule / playbook / workbook / role once,
                                with the tables it depends on
.EXAMPLE
  .\Convert-SocOptToCsv.ps1
  .\Convert-SocOptToCsv.ps1 -Path .\SocOptimization_Raw.json -OutDir .\out
.NOTES
  Read-only against local files. Version 0.2 - untested draft, validate before customer use.
#>
param(
  [string]$Path = '.\soc-optimization-*.json',
  [string]$OutDir = '.'
)

$rows = foreach ($file in Get-ChildItem -Path $Path) {
  $raw = Get-Content $file.FullName -Raw | ConvertFrom-Json

  # Normalise to: Workspace + list of recommendations
  if ($raw.value) {                       # az rest export
    $sets = @([pscustomobject]@{
      Workspace       = ($file.BaseName -replace '^soc-optimization-','')
      Recommendations = $raw.value })
  } elseif ($raw[0].Recommendations) {    # combined raw export
    $sets = $raw
  } else { Write-Warning "Unrecognised format: $($file.Name)"; continue }

  foreach ($set in $sets) {
    $xdr = $set.Recommendations | Where-Object {
      $_.properties.recommendationTypeId -eq 'Precision_XdrIngestion_TableMigration' -and
      $_.properties.state -eq 'Active' }

    if (-not $xdr) { Write-Host "$($set.Workspace): no active XDR table-migration recommendations"; continue }

    foreach ($r in $xdr) {
      $table = $r.properties.title -replace '^Stop ingesting data into ','' -replace ' logs$',''
      foreach ($s in $r.properties.suggestions) {
        $ap = $s.additionalProperties
        [pscustomobject]@{
          Workspace = $set.Workspace
          Table     = $table
          Type      = $s.suggestionTypeId -replace '^Precision_XdrIngestion_TableMigration_',''
          Name      = @($ap.AnalyticsRuleName, $ap.PlaybookName, $ap.WorkbookName, $ap.RoleName) |
                        Where-Object { $_ } | Select-Object -First 1
          ObjectId  = @($ap.AnalyticsRuleId, $ap.PlaybookId, $ap.WorkbookId, $ap.RoleId) |
                        Where-Object { $_ } | Select-Object -First 1
          Action    = $s.action
        }
      }
    }
  }
}

if (-not $rows) { Write-Host 'Nothing to export.'; return }

if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }
$OutDir      = (Resolve-Path $OutDir).Path
$detailPath  = Join-Path $OutDir 'xdr-migration-detail.csv'
$summaryPath = Join-Path $OutDir 'xdr-migration-summary.csv'

$rows | Export-Csv $detailPath -NoTypeInformation -Encoding UTF8

$summary = $rows | Group-Object Workspace, Type, Name | ForEach-Object {
  [pscustomobject]@{
    Workspace  = $_.Group[0].Workspace
    Type       = $_.Group[0].Type
    Name       = $_.Group[0].Name
    TableCount = ($_.Group.Table | Sort-Object -Unique).Count
    Tables     = ($_.Group.Table | Sort-Object -Unique) -join ', '
    Action     = $_.Group[0].Action
  }
} | Sort-Object Workspace, Type, Name
$summary | Export-Csv $summaryPath -NoTypeInformation -Encoding UTF8

# ---- On-screen summary ----
Write-Host ''
Write-Host 'Defender XDR table-migration findings' -ForegroundColor Cyan
foreach ($ws in ($rows | Group-Object Workspace)) {
  $tables = @($ws.Group.Table | Sort-Object -Unique)
  Write-Host ("Workspace: {0}  ({1} XDR tables flagged)" -f $ws.Name, $tables.Count) -ForegroundColor Yellow
  $ws.Group | Group-Object Type | Sort-Object Name | ForEach-Object {
    $objects = @($_.Group.Name | Sort-Object -Unique)
    Write-Host ("  {0,-14} {1,3} unique  ({2} table references)" -f $_.Name, $objects.Count, $_.Count)
  }
}
Write-Host ''
Write-Host 'Files written:' -ForegroundColor Cyan
Write-Host ("  Detail  ({0} rows): {1}" -f @($rows).Count, $detailPath)
Write-Host ("  Summary ({0} rows): {1}" -f @($summary).Count, $summaryPath)
Write-Host ''
Write-Host 'Detail = one row per XDR table x dependent object. Summary = each object once, with the tables it uses.'
