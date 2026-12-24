<# One-command onboarding; Go owns validation and rollback. #>
param(
  [string]$Repo = ".",
  [string]$Base = "C:\xzhi",
  [string]$Version = "",
  [ValidateSet("all", "claude", "codex")][string]$Client = "all",
  [string]$GitleaksBin = "", [string]$GitleaksSha256 = "",
  [string]$GitleaksConfig = "", [string]$GitleaksIgnore = "",
  [string]$Architecture = "",
  [switch]$DryRun, [switch]$Check, [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
if (@($DryRun, $Check, $Uninstall).Where({ $_ }).Count -gt 1) { throw "setup modes are mutually exclusive" }
if (-not $Version) {
  $latest = Get-ChildItem -LiteralPath (Join-Path $Base "runtime\releases") -Directory | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $latest) { throw "No runtime installed" }
  $Version = $latest.Name
}
$launcher = Join-Path $Base "runtime\releases\$Version\bin\xzhi-launcher.exe"
$rulesRoot = Join-Path $Base "rules"
$raw = & $launcher rules list --root $rulesRoot --json
if ($LASTEXITCODE -ne 0) { throw "rules list failed" }
$rulesVersion = ($raw | ConvertFrom-Json).current_version
if (-not $rulesVersion) { throw "No active rules version" }
$mode = if ($DryRun) { "--dry-run" } elseif ($Check) { "--check" } elseif ($Uninstall) { "--uninstall" } else { "--apply" }
$setupArgs = @("setup", "--repo", $Repo, "--client", $Client, "--rules-pack", (Join-Path $rulesRoot "releases\$rulesVersion"), $mode)
foreach ($entry in @{
  "--gitleaks-bin" = $GitleaksBin; "--gitleaks-sha256" = $GitleaksSha256
  "--gitleaks-config" = $GitleaksConfig; "--gitleaks-ignore" = $GitleaksIgnore
  "--architecture" = $Architecture
}.GetEnumerator()) {
  if ($entry.Value) { $setupArgs += @($entry.Key, $entry.Value) }
}
& $launcher @setupArgs
exit $LASTEXITCODE
