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
$mode = if ($DryRun) { "--dry-run" } elseif ($Check) { "--check" } elseif ($Uninstall) { "--uninstall" } else { "--apply" }
if (-not $Version -and -not $env:XZHI_RUNTIME_CURRENT) {
  $activeFile = Join-Path $Base "runtime\active-version.txt"
  if (Test-Path -LiteralPath $activeFile) {
    $cand = [System.IO.File]::ReadAllText($activeFile).Trim()
    if ($cand -and (Test-Path -LiteralPath (Join-Path $Base "runtime\releases\$cand\bin\xzhi-launcher.exe"))) {
      $Version = $cand
    }
  }
  if (-not $Version) {
    $latest = Get-ChildItem -LiteralPath (Join-Path $Base "runtime\releases") -Directory |
      Where-Object { -not $_.Name.StartsWith(".") -and (Test-Path -LiteralPath (Join-Path $_.FullName "bin\xzhi-launcher.exe")) } |
      Sort-Object -Descending -Property @{ Expression = {
        $core = ($_.Name.TrimStart("v") -split '[-+]')[0]
        try { [version](($core.Split('.') + @('0','0') | Select-Object -First 3) -join '.') } catch { [version]"0.0.0" }
      }}, Name |
      Select-Object -First 1
    if (-not $latest) { throw "No runtime installed; run scripts/install.ps1 first" }
    $Version = $latest.Name
  }
}
$launcher = Join-Path $Base "runtime\releases\$Version\bin\xzhi-launcher.exe"
if ($env:XZHI_RUNTIME_CURRENT) { $launcher = Join-Path $env:XZHI_RUNTIME_CURRENT "bin\xzhi-launcher.exe" }
$rulesRoot = Join-Path $Base "rules"
$rulesArgs = @()
if (-not $Uninstall -and -not (Test-Path Env:XZHI_RULES_CURRENT) -and -not (Test-Path Env:XZHI_RULES_PACK)) {
  $raw = & $launcher rules list --root $rulesRoot --json
  if ($LASTEXITCODE -ne 0) { throw "rules list failed" }
  $rulesVersion = ($raw | ConvertFrom-Json).current_version
  if (-not $rulesVersion) { throw "No active rules version" }
  $rulesArgs = @("--rules-pack", (Join-Path $rulesRoot "releases\$rulesVersion"))
}
$setupArgs = @("setup", "--repo", $Repo, "--client", $Client, $mode) + $rulesArgs
foreach ($entry in @{
  "--gitleaks-bin" = $GitleaksBin; "--gitleaks-sha256" = $GitleaksSha256
  "--gitleaks-config" = $GitleaksConfig; "--gitleaks-ignore" = $GitleaksIgnore
  "--architecture" = $Architecture
}.GetEnumerator()) {
  if ($entry.Value) { $setupArgs += @($entry.Key, $entry.Value) }
}
$savedRules = @{}
if ($Uninstall) {
  foreach ($k in @("XZHI_RULES_CURRENT", "XZHI_RULES_PACK")) {
    if (Test-Path "Env:$k") { $savedRules[$k] = (Get-Item "Env:$k").Value; Remove-Item "Env:$k" }
  }
}
try {
  & $launcher @setupArgs
  exit $LASTEXITCODE
} finally {
  foreach ($k in $savedRules.Keys) { Set-Item "Env:$k" $savedRules[$k] }
}