# Exercise setup.ps1 with real Git and a native launcher that only records argv.
$ErrorActionPreference = "Stop"
$setup = Join-Path $PSScriptRoot "..\setup.ps1"
$root = Join-Path ([System.IO.Path]::GetTempPath()) ("xzhi setup 测试 " + [guid]::NewGuid())
$savedGit = @{}
foreach ($entry in (Get-ChildItem Env:GIT_*)) { $savedGit[$entry.Name] = $entry.Value }
$savedLog = $env:XZHI_SETUP_TEST_LOG

function Assert-True($Condition, [string]$Message) {
  if (-not $Condition) { throw $Message }
}

function Get-GitSnapshot {
  return ((Get-ChildItem Env:GIT_* | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "`n")
}

function Get-Calls {
  if (Test-Path -LiteralPath $env:XZHI_SETUP_TEST_LOG) {
    Get-Content -LiteralPath $env:XZHI_SETUP_TEST_LOG | ForEach-Object { ,($_ | ConvertFrom-Json) }
  }
}

function Reset-Calls {
  Remove-Item -LiteralPath $env:XZHI_SETUP_TEST_LOG -ErrorAction SilentlyContinue
}

function Assert-Rejected($Parameters, [string]$Pattern) {
  Reset-Calls
  $before = Get-GitSnapshot
  $caught = $null
  try { & $setup @Parameters | Out-Null } catch { $caught = $_ }
  Assert-True ($null -ne $caught) "setup unexpectedly accepted invalid input"
  Assert-True ($caught.ToString() -match $Pattern) "unexpected failure: $caught"
  Assert-True ((Get-GitSnapshot) -ceq $before) "Git environment changed on failure"
  Assert-True (@(Get-Calls | Where-Object { $_[0] -in @('init', 'sync') }).Count -eq 0) "invalid input reached init/sync"
}

try {
  foreach ($entry in (Get-ChildItem Env:GIT_*)) { Remove-Item -LiteralPath ("Env:" + $entry.Name) }
  $base = Join-Path $root "installed runtime"
  $binDir = Join-Path $base "runtime\releases\test\bin"
  New-Item -ItemType Directory -Path $binDir -Force | Out-Null
  $env:XZHI_SETUP_TEST_LOG = Join-Path $root "calls.jsonl"
  $source = Join-Path $root "launcher.go"
  @'
package main
import (
  "encoding/json"
  "fmt"
  "os"
)
func main() {
  f, err := os.OpenFile(os.Getenv("XZHI_SETUP_TEST_LOG"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
  if err != nil { panic(err) }
  if err := json.NewEncoder(f).Encode(os.Args[1:]); err != nil { panic(err) }
  if err := f.Close(); err != nil { panic(err) }
  if len(os.Args) > 2 && os.Args[1] == "rules" && os.Args[2] == "list" {
    fmt.Println(`{"current_version":"test"}`)
  }
}
'@ | Set-Content -LiteralPath $source -Encoding utf8NoBOM
  $launcher = Join-Path $binDir "xzhi-launcher.exe"
  go build -o $launcher $source
  if ($LASTEXITCODE -ne 0) { throw "fixture build failed" }

  $repoA = Join-Path $root "repo A"
  $repoB = Join-Path $root "repo B"
  foreach ($repoDir in @($repoA, $repoB)) {
    git init --quiet $repoDir
    if ($LASTEXITCODE -ne 0) { throw "fixture git init failed" }
  }
  $config = Join-Path $root "config [test].toml"
  $ignore = Join-Path $root "ignore [test].txt"
  Set-Content -LiteralPath $config -Value "test" -Encoding utf8NoBOM
  Set-Content -LiteralPath $ignore -Value "test" -Encoding utf8NoBOM
  $parameters = @{
    Repo = $repoA; Base = $base; Version = "test"; DryRun = $true
    GitleaksBin = $launcher; GitleaksConfig = $config; GitleaksIgnore = $ignore
  }

  # Location overrides and malformed config injection must be ignored for root lookup,
  # and restored exactly before invoking the launcher and returning to the caller.
  $env:GIT_DIR = Join-Path $repoB ".git"
  $env:GIT_WORK_TREE = $repoB
  $env:GIT_COMMON_DIR = Join-Path $repoB ".git"
  $env:GIT_CONFIG_COUNT = "invalid"
  $env:GIT_CONFIG_GLOBAL = Join-Path $root "missing global config"
  $env:GIT_TERMINAL_PROMPT = "1"
  $before = Get-GitSnapshot
  & $setup @parameters | Out-Null
  Assert-True ((Get-GitSnapshot) -ceq $before) "Git environment changed on success"
  $calls = @(Get-Calls)
  Assert-True ($calls.Count -eq 3) "expected rules list, init and sync"
  $init = $calls[1]
  Assert-True ($init[0] -ceq "init") "init invocation missing"
  $expected = @{
    '--config-path' = Join-Path $repoA ".xiezhi\config.yaml"
    '--gitleaks-bin' = $launcher
    '--gitleaks-sha256' = (Get-FileHash -LiteralPath $launcher -Algorithm SHA256).Hash.ToLowerInvariant()
    '--gitleaks-config' = $config
    '--gitleaks-ignore' = $ignore
  }
  foreach ($flag in $expected.Keys) {
    $index = [array]::IndexOf($init, $flag)
    Assert-True ($index -ge 0 -and $init[$index + 1] -ceq $expected[$flag]) "incorrect argument: $flag"
  }
  Write-Host "PASS: polluted Git environment, restoration, spaced/CJK/literal paths and gitleaks flags"

  # Junctions require no symbolic-link privilege on Windows runners.
  $junction = Join-Path $root "repo junction"
  New-Item -ItemType Junction -Path $junction -Target $repoA | Out-Null
  $linked = $parameters.Clone()
  $linked.Repo = $junction
  Reset-Calls
  & $setup @linked | Out-Null
  $init = @(Get-Calls)[1]
  $index = [array]::IndexOf($init, '--config-path')
  Assert-True ($index -ge 0 -and $init[$index + 1] -ceq $expected['--config-path']) "junction root was not resolved"
  Assert-True ((Get-GitSnapshot) -ceq $before) "Git environment changed after junction lookup"
  Write-Host "PASS: junction resolves to physical repository root"

  $nonGit = Join-Path $root "not a repository"
  New-Item -ItemType Directory -Path $nonGit | Out-Null
  $bad = $parameters.Clone()
  $bad.Repo = $nonGit
  Assert-Rejected $bad 'failed to resolve git repository root'
  Write-Host "PASS: non-Git repository fails before init/sync and restores environment"

  foreach ($flag in @('GitleaksBin', 'GitleaksConfig', 'GitleaksIgnore')) {
    foreach ($path in @('//server/share/file', '\\server\share\file', '/\server/share/file', '\/server/share/file', '\\?\C:\file', '\\.\C:\file', 'relative.txt', 'C:relative.txt', '\rooted.txt')) {
      $bad = $parameters.Clone()
      $bad[$flag] = $path
      Assert-Rejected $bad 'must be a local absolute drive path'
      Assert-True (@(Get-Calls).Count -eq 0) "invalid path reached launcher"
    }
  }
  Write-Host "PASS: UNC, mixed UNC, device and relative paths rejected for all file flags"
} finally {
  foreach ($entry in (Get-ChildItem Env:GIT_*)) { Remove-Item -LiteralPath ("Env:" + $entry.Name) }
  foreach ($entry in $savedGit.GetEnumerator()) { Set-Item -LiteralPath ("Env:" + $entry.Key) -Value $entry.Value }
  $env:XZHI_SETUP_TEST_LOG = $savedLog
  if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
}

# Expected Git failures above leave LASTEXITCODE nonzero; all assertions passed.
exit 0
