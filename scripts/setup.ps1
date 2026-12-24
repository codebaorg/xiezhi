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
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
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

$rulesListRaw = & $Launcher rules list --root $RulesRoot --json
if ($LASTEXITCODE -ne 0) { throw "rules list failed: exit $LASTEXITCODE ($rulesListRaw)" }
$rulesVer = ($rulesListRaw | ConvertFrom-Json).current_version
if (-not $rulesVer) { throw "no active rules version in $RulesRoot (run scripts/install.ps1 first)" }
$RulesPack = Join-Path $RulesRoot "releases\$rulesVer"

$modeFlag = if ($DryRun) { "--dry-run" } else { "--apply" }

Write-Host "[1/2] xzhi init ($modeFlag) -> $Repo"
& $Launcher init --repo $Repo $modeFlag --xzhi-bin $Launcher
if ($LASTEXITCODE -ne 0) { throw "xzhi init failed: exit $LASTEXITCODE" }

Write-Host "[2/2] xzhi sync ($modeFlag, client=$Client) -> $Repo"
& $Launcher sync --repo $Repo --source $RulesPack --client $Client $modeFlag
if ($LASTEXITCODE -ne 0) { throw "xzhi sync failed: exit $LASTEXITCODE" }

Write-Host ""
Write-Host "Done ($modeFlag)!"
Write-Host "- Remember to trust this repository directory once when first launching Claude Code or Codex."
Write-Host "- Note: Claude Code trusts the whole folder without re-prompting on .claude/settings.json edits."
