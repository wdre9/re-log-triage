# Integration: rftest bench gate (PowerShell snippet)

Append this after each rftest run in your bench script (e.g. `Run-RFTests.ps1`)
to fail/flag a run automatically whenever the log has failing tests, unresolved
pending tests, a DONE-count mismatch or a dump that does not match the log:

```powershell
param(
  [Parameter(Mandatory=$true)][string]$RunDir,
  [string]$BaselineDir = "",
  [string]$Tool = "$PSScriptRoot\re-log-triage.exe"
)
$log = Join-Path $RunDir "re2_framework_log.txt"
if (-not (Test-Path -LiteralPath $log)) { Write-Host "[rlt] no log in $RunDir" -ForegroundColor Yellow; return }
$args = @("check", $log)
if ($BaselineDir -and (Test-Path -LiteralPath (Join-Path $BaselineDir "re2_framework_log.txt"))) {
  $args += @("--before", (Join-Path $BaselineDir "re2_framework_log.txt"))
}
$dump = Join-Path $RunDir "reframework_crash.dmp"
if (Test-Path -LiteralPath $dump) { $args += @("--dump", $dump) }
& $Tool @args
if ($LASTEXITCODE -ne 0) {
  Write-Host ("[rlt] BENCH GATE FAILED ({0}): {1}" -f $LASTEXITCODE, $RunDir) -ForegroundColor Red
  $global:LastBenchFailure = $RunDir   # let the caller mark the summary row red
} else {
  Write-Host "[rlt] check passed: $RunDir" -ForegroundColor Green
}
```

Notes:
- Exit codes: `0` pass, `1` check failed, `2` usage error.
- Single-run defaults check `test-failed,test-pending,suite-mismatch,dump-mismatch`;
  with `--before` the defaults become `regression,dump-mismatch`.
- Add `--checks test-failed,test-pending,suite-mismatch,dump-mismatch,plugin-fault`
  to also fail when a crash happened inside an REFramework plugin.
- `action` backup snapshots are never needed by `check`; keep the bench folders
  as they are and do not delete anything.
