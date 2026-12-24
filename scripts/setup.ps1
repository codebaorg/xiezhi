<#
.SYNOPSIS
  One-command repository onboarding on Windows: runs `xzhi init` + `xzhi sync`.
.EXAMPLE
  pwsh -File scripts/setup.ps1 -Repo C:\path\to\your-repo
  pwsh -File scripts/setup.ps1 -Repo . -DryRun -Client claude
#>
param(
  [string]$Repo = ".",
  [string]$Base = "C:\xzhi",
  [string]$Version = "",
  [ValidateSet("all", "claude", "codex")]
  [string]$Client = "all",
  [string]$GitleaksBin = "",
  [string]$GitleaksSha256 = "",
  [string]$GitleaksConfig = "",
  [string]$GitleaksIgnore = "",
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Assert-RegularAbsFile([string]$Label, [string]$PathVal) {
  if ($PathVal -notmatch '^[A-Za-z]:[\\/]') {
    throw "$Label must be a local absolute drive path (UNC/device paths rejected): $PathVal"
  }
  if (-not (Test-Path -LiteralPath $PathVal -PathType Leaf)) {
    throw "$Label must be an existing regular file: $PathVal"
  }
  $item = Get-Item -LiteralPath $PathVal -Force
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "$Label must not be a symlink/reparse point: $PathVal"
  }
}

if (-not $Version) {
  $rtReleases = Join-Path $Base "runtime\releases"
  if (-not (Test-Path -LiteralPath $rtReleases)) {
    throw "No runtime installed under $rtReleases (run scripts/install.ps1 first)"
  }
  $latest = Get-ChildItem -LiteralPath $rtReleases -Directory | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $latest) { throw "No runtime version found under $rtReleases" }
  $Version = $latest.Name
}

$Launcher = Join-Path $Base "runtime\releases\$Version\bin\xzhi-launcher.exe"
$RulesRoot = Join-Path $Base "rules"
if (-not (Test-Path -LiteralPath $Launcher)) {
  throw "xzhi-launcher.exe not found at $Launcher (run scripts/install.ps1 first)"
}

if ($GitleaksBin) {
  Assert-RegularAbsFile "-GitleaksBin" $GitleaksBin
  if (-not $GitleaksSha256) {
    $GitleaksSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $GitleaksBin).Hash.ToLowerInvariant()
  }
}
if ($GitleaksSha256 -and ($GitleaksSha256 -cnotmatch '^[0-9a-f]{64}$')) {
  throw "-GitleaksSha256 must be 64 lowercase hex characters"
}
if ($GitleaksConfig) { Assert-RegularAbsFile "-GitleaksConfig" $GitleaksConfig }
if ($GitleaksIgnore) { Assert-RegularAbsFile "-GitleaksIgnore" $GitleaksIgnore }

$rulesListRaw = & $Launcher rules list --root $RulesRoot --json
if ($LASTEXITCODE -ne 0) { throw "rules list failed: exit $LASTEXITCODE ($rulesListRaw)" }
$rulesVer = ($rulesListRaw | ConvertFrom-Json).current_version
if (-not $rulesVer) { throw "no active rules version in $RulesRoot (run scripts/install.ps1 first)" }
$RulesPack = Join-Path $RulesRoot "releases\$rulesVer"

$modeFlag = if ($DryRun) { "--dry-run" } else { "--apply" }
$initArgs = @("init", "--repo", $Repo, $modeFlag, "--xzhi-bin", $Launcher)
if ($GitleaksBin -or $GitleaksConfig -or $GitleaksIgnore) {
  $savedGitEnv = @{}
  foreach ($entry in (Get-ChildItem Env:GIT_* -ErrorAction SilentlyContinue)) {
    $savedGitEnv[$entry.Name] = $entry.Value
    Remove-Item -LiteralPath ("Env:" + $entry.Name) -ErrorAction SilentlyContinue
  }
  try {
    $env:GIT_CONFIG_NOSYSTEM = "1"
    $env:GIT_CONFIG_GLOBAL = "/dev/null"
    $env:GIT_TERMINAL_PROMPT = "0"
    $env:GIT_OPTIONAL_LOCKS = "0"
    $env:GIT_NO_REPLACE_OBJECTS = "1"
    $repoTop = (git -C $Repo rev-parse --show-toplevel 2>$null)
    $gitRC = $LASTEXITCODE
  } finally {
    foreach ($k in @("GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS", "GIT_NO_REPLACE_OBJECTS")) {
      Remove-Item -LiteralPath ("Env:" + $k) -ErrorAction SilentlyContinue
    }
    foreach ($kv in $savedGitEnv.GetEnumerator()) {
      Set-Item -LiteralPath ("Env:" + $kv.Key) -Value $kv.Value
    }
  }
  if ($gitRC -ne 0 -or [string]::IsNullOrWhiteSpace($repoTop) -or -not (Test-Path -LiteralPath $repoTop.Trim() -PathType Container)) {
    throw "failed to resolve git repository root for --config-path: $Repo"
  }
  $repoItem = Get-Item -LiteralPath ([System.IO.Path]::GetFullPath($repoTop.Trim())) -Force
  $resolvedTarget = if ($repoItem.LinkType) { $repoItem.ResolveLinkTarget($true) } else { $null }
  $repoReal = if ($resolvedTarget) { $resolvedTarget.FullName } else { $repoItem.FullName }
  $initArgs += @("--config-path", (Join-Path $repoReal ".xiezhi\config.yaml"))
}
if ($GitleaksBin) { $initArgs += @("--gitleaks-bin", $GitleaksBin) }
if ($GitleaksSha256) { $initArgs += @("--gitleaks-sha256", $GitleaksSha256) }
if ($GitleaksConfig) { $initArgs += @("--gitleaks-config", $GitleaksConfig) }
if ($GitleaksIgnore) { $initArgs += @("--gitleaks-ignore", $GitleaksIgnore) }

Write-Host "[1/2] xzhi init ($modeFlag) -> $Repo"
& $Launcher @initArgs
if ($LASTEXITCODE -ne 0) { throw "xzhi init failed: exit $LASTEXITCODE" }

Write-Host "[2/2] xzhi sync ($modeFlag, client=$Client) -> $Repo"
& $Launcher sync --repo $Repo --source $RulesPack --client $Client $modeFlag
if ($LASTEXITCODE -ne 0) { throw "xzhi sync failed: exit $LASTEXITCODE" }

Write-Host ""
Write-Host "Done ($modeFlag)!"
Write-Host "- Remember to trust this repository directory once when first launching Claude Code or Codex."
Write-Host "- Note: Claude Code trusts the whole folder without re-prompting on .claude/settings.json edits."
if (-not $GitleaksBin -or -not $GitleaksSha256 -or -not $GitleaksConfig -or -not $GitleaksIgnore) {
  Write-Host "- Warning: lefthook.yml still contains <trusted-*> placeholders; pre-commit will fail closed (exit 2)."
  Write-Host "  Re-run with -GitleaksBin, -GitleaksSha256, -GitleaksConfig, and -GitleaksIgnore to enable local pre-commit checks."
}
