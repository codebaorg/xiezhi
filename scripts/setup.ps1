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
$comboLauncher = ""
$comboRulesDir = ""
$activeJson = Join-Path $Base "active.json"
if (-not $Version -and -not $env:XZHI_RUNTIME_CURRENT -and (Test-Path -LiteralPath $activeJson)) {
  $item = Get-Item -LiteralPath $activeJson -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw "invalid combo state at ${activeJson} (expected regular file)"
  }
  $combo = [System.IO.File]::ReadAllText($activeJson) | ConvertFrom-Json
  $rv = [string]$combo.runtime_version
  $ruv = [string]$combo.rules_version
  $rd = [string]$combo.runtime_dir
  $rud = [string]$combo.rules_dir
  $ok = { param($v) $v -and $v -match '^[A-Za-z0-9._+-]+$' -and -not $v.Contains('..') -and -not $v.StartsWith('.') -and -not $v.StartsWith('-') }
  if ($combo.schema_version -ne 1 -or -not (& $ok $rv) -or -not (& $ok $ruv) -or $rd -cne "runtime/releases/$rv" -or $rud -cne "rules/releases/$ruv") {
    throw "invalid active.json runtime/rules coordinates"
  }
  $candRt = Join-Path $Base ($rd -replace '/', '\')
  $candRules = Join-Path $Base ($rud -replace '/', '\')
  $candLauncher = Join-Path $candRt "bin\xzhi-launcher.exe"
  function Assert-NoReparseChain([string]$RootDir, [string[]]$Parts, [string]$Label) {
    $cur = $RootDir
    if (-not (Test-Path -LiteralPath $cur)) { throw "active.json $Label base missing at $cur" }
    if ((Get-Item -LiteralPath $cur -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "active.json $Label base must not be a reparse point: $cur"
    }
    foreach ($part in $Parts) {
      $cur = Join-Path $cur $part
      if (-not (Test-Path -LiteralPath $cur)) { throw "active.json $Label missing at $cur" }
      if ((Get-Item -LiteralPath $cur -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        throw "active.json $Label path must not contain reparse point: $cur"
      }
    }
    return $cur
  }
  $candLauncher = Assert-NoReparseChain $Base @("runtime", "releases", $rv, "bin", "xzhi-launcher.exe") "runtime launcher"
  $candRules = Assert-NoReparseChain $Base @("rules", "releases", $ruv) "rules dir"
  if (-not (Test-Path -LiteralPath $candLauncher -PathType Leaf)) {
    throw "active.json runtime launcher missing at $candLauncher"
  }
  if (-not (Test-Path -LiteralPath $candRules -PathType Container)) {
    throw "active.json rules dir missing at $candRules"
  }
  $comboLauncher = $candLauncher
  $comboRulesDir = $candRules
}
if ($comboLauncher) {
  $launcher = $comboLauncher
} elseif ($env:XZHI_RUNTIME_CURRENT) {
  $launcher = Join-Path $env:XZHI_RUNTIME_CURRENT "bin\xzhi-launcher.exe"
} else {
  if (-not $Version) {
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
}
$rulesRoot = Join-Path $Base "rules"
$rulesArgs = @()
if (-not $Uninstall -and -not (Test-Path Env:XZHI_RULES_CURRENT) -and -not (Test-Path Env:XZHI_RULES_PACK)) {
  if ($comboRulesDir) {
    $rulesArgs = @("--rules-pack", $comboRulesDir)
  } else {
    $raw = & $launcher rules list --root $rulesRoot --json
    if ($LASTEXITCODE -ne 0) { throw "rules list failed" }
    $rulesVersion = ($raw | ConvertFrom-Json).current_version
    if (-not $rulesVersion) { throw "No active rules version" }
    $rulesArgs = @("--rules-pack", (Join-Path $rulesRoot "releases\$rulesVersion"))
  }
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
