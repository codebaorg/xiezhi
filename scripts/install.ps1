<#
.SYNOPSIS
  One-command installer for xiezhi runtime + rules pack on Windows (PowerShell 7).
.EXAMPLE
  pwsh -File scripts/install.ps1
  pwsh -File scripts/install.ps1 -Version 0.3.8 -RulesVersion 2026.12.1 -Base C:\xzhi
#>
param(
  [string]$Version = "0.3.8",
  [string]$RulesVersion = "2026.12.1",
  [string]$Base = "C:\xzhi",
  [string]$RuntimeUrl = "",
  [string]$RulesUrl = ""
)

$ErrorActionPreference = "Stop"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$RtPkg = "xzhi-runtime-$Version-windows-amd64.zip"
$RulesPkg = "xzhi-rules-$RulesVersion.tar.gz"
if (-not $RuntimeUrl) { $RuntimeUrl = "https://github.com/codebaorg/xiezhi/releases/download/v$Version" }
if (-not $RulesUrl) { $RulesUrl = "https://github.com/codebaorg/xzhi-rules/releases/download/v$RulesVersion" }
$Dl = Join-Path $env:TEMP "xzhi-dl-$Version-$([System.Guid]::NewGuid().ToString('N').Substring(0,8))"
$ReleasesDir = Join-Path $Base "runtime\releases"
$Opt = Join-Path $ReleasesDir $Version
$StageRt = Join-Path $ReleasesDir (".$Version.staging." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
$BakRt = ""
$MovedNew = $false
$HadPrevActive = $false
$PrevActiveBytes = $null
$HadPrevRulesState = $false
$PrevRulesStateBytes = $null
$RulesAttempted = $false
$RulesRoot = Join-Path $Base "rules"
$RulesStateFile = Join-Path $RulesRoot "state.json"
$Committed = $false

function Rewrite-Manifest([string]$ManifestPath, [string]$RootDir) {
  $m = [System.IO.File]::ReadAllText($ManifestPath, $utf8NoBom) | ConvertFrom-Json
  foreach ($prop in $m.tools.PSObject.Properties) {
    $rel = $prop.Value.path -replace '^.*\\releases\\[^\\]+\\', ''
    $prop.Value.path = Join-Path $RootDir $rel
  }
  [System.IO.File]::WriteAllText($ManifestPath, (($m | ConvertTo-Json -Depth 5).Replace("`r`n", "`n") + "`n"), $utf8NoBom)
  return $m
}

function Invoke-CleanLauncher([string]$Path, [string[]]$ArgList) {
  $saved = @{}
  foreach ($k in @("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK")) {
    if (Test-Path "Env:$k") { $saved[$k] = (Get-Item "Env:$k").Value; Remove-Item "Env:$k" }
  }
  try {
    & $Path @ArgList | Out-Null
    return $LASTEXITCODE
  } finally {
    foreach ($k in $saved.Keys) { Set-Item "Env:$k" $saved[$k] }
  }
}

New-Item -ItemType Directory -Path $Dl -Force | Out-Null
try {
  Write-Host "[1/5] Downloading runtime ($RtPkg) and rules ($RulesPkg)..."
  Invoke-WebRequest "$RuntimeUrl/$RtPkg" -OutFile "$Dl\$RtPkg"
  Invoke-WebRequest "$RuntimeUrl/$RtPkg.sha256" -OutFile "$Dl\$RtPkg.sha256"
  Invoke-WebRequest "$RulesUrl/$RulesPkg" -OutFile "$Dl\$RulesPkg"
  Invoke-WebRequest "$RulesUrl/$RulesPkg.sha256" -OutFile "$Dl\$RulesPkg.sha256"

  Write-Host "[2/5] Verifying SHA-256 checksums..."
  foreach ($pair in @(@($RtPkg, "$Dl\$RtPkg"), @($RulesPkg, "$Dl\$RulesPkg"))) {
    $shaBytes = [System.IO.File]::ReadAllBytes("$($pair[1]).sha256")
    if ($shaBytes.Length -ge 3 -and $shaBytes[0] -eq 0xEF -and $shaBytes[1] -eq 0xBB -and $shaBytes[2] -eq 0xBF) {
      throw "$($pair[0]).sha256 must not contain UTF-8 BOM"
    }
    $want = [System.Text.Encoding]::UTF8.GetString($shaBytes)
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $pair[1]).Hash.ToLowerInvariant()
    if ($want -cne "$got  $($pair[0])`n") {
      throw "SHA-256 mismatch for $($pair[0])"
    }
  }

  Write-Host "[3/5] Staging runtime for $Version..."
  New-Item -ItemType Directory -Path $ReleasesDir, $RulesRoot, $StageRt -Force | Out-Null
  Expand-Archive -LiteralPath "$Dl\$RtPkg" -DestinationPath "$Dl\unpacked" -Force
  Copy-Item "$Dl\unpacked\xzhi-runtime-$Version-windows-amd64\*" -Destination $StageRt -Recurse -Force
  $StageManifest = Join-Path $StageRt "manifest.json"
  $m = Rewrite-Manifest $StageManifest $StageRt

  Write-Host "[4/5] Running doctor and rules dry-run before activation..."
  $StageLauncher = Join-Path $StageRt "bin\xzhi-launcher.exe"
  $StageXzhi = Join-Path $StageRt "bin\xzhi.exe"
  if ((Invoke-CleanLauncher $StageLauncher @("version")) -ne 0) { throw "launcher verification failed" }
  $docRaw = & $StageXzhi doctor --manifest $StageManifest --json
  if ($LASTEXITCODE -ne 0) { throw "doctor failed: exit $LASTEXITCODE" }
  $doc = $docRaw | ConvertFrom-Json
  if ($doc.manifest.status -cne "OK") { throw "manifest status not OK: $docRaw" }
  $required = @("jre21", "pmd", "spotless_cli", "archunit_runner")
  $verCore = ($Version.TrimStart("v") -split '[-+]')[0]
  $parsedVer = [version](($verCore.Split('.') + @('0','0') | Select-Object -First 3) -join '.')
  if ($null -ne $m.tools.rulesync -or $parsedVer -ge [version]"0.4.0") {
    $required += "rulesync"
  }
  foreach ($toolName in $required) {
    $entry = $doc.tools | Where-Object { $_.name -ceq $toolName }
    if (-not $entry -or $entry.status -cne "OK") { throw "$toolName status not OK: $docRaw" }
  }
  Write-Host ("doctor OK: manifest=OK, " + (($required | ForEach-Object { "$_=OK" }) -join ", "))
  & $StageXzhi rules install --archive "$Dl\$RulesPkg" --sha256-file "$Dl\$RulesPkg.sha256" --root $RulesRoot --dry-run --json | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "rules dry-run failed: exit $LASTEXITCODE" }

  Write-Host "[5/5] Activating runtime ($Version) and rules pack v$RulesVersion..."
  $activeFile = Join-Path $Base "runtime\active-version.txt"
  if (Test-Path -LiteralPath $activeFile) {
    $HadPrevActive = $true
    $PrevActiveBytes = [System.IO.File]::ReadAllBytes($activeFile)
  }
  if (Test-Path -LiteralPath $RulesStateFile) {
    $HadPrevRulesState = $true
    $PrevRulesStateBytes = [System.IO.File]::ReadAllBytes($RulesStateFile)
  }
  if ((Invoke-CleanLauncher $StageLauncher @("rules", "install", "--archive", "$Dl\$RulesPkg", "--sha256-file", "$Dl\$RulesPkg.sha256", "--root", $RulesRoot, "--apply", "--json")) -ne 0) {
    throw "rules install failed"
  }
  if (Test-Path -LiteralPath $Opt) {
    $BakRt = Join-Path $ReleasesDir (".$Version.bak." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
    Move-Item -LiteralPath $Opt -Destination $BakRt
  }
  Move-Item -LiteralPath $StageRt -Destination $Opt
  $MovedNew = $true
  $StageRt = ""
  $Manifest = Join-Path $Opt "manifest.json"
  Rewrite-Manifest $Manifest $Opt | Out-Null
  $Launcher = Join-Path $Opt "bin\xzhi-launcher.exe"
  [System.IO.File]::WriteAllText($activeFile, "$Version`n", $utf8NoBom)
  $RulesAttempted = $true
  if ((Invoke-CleanLauncher $Launcher @("rules", "switch", "--root", $RulesRoot, "--version", $RulesVersion, "--json")) -ne 0) {
    throw "rules activation failed"
  }
  $Committed = $true
  if ($BakRt -and (Test-Path -LiteralPath $BakRt)) { Remove-Item -LiteralPath $BakRt -Recurse -Force; $BakRt = "" }

  Write-Host ""
  Write-Host "Done! Optional PowerShell profile snippet:"
  Write-Host "  `$env:XZHI_HOME = `"$Base`""
  Write-Host "  `$env:XZHI_RULES_PACK = `"$RulesRoot\releases\$RulesVersion`""
  Write-Host "  `$env:PATH = `"$Opt\bin;`$env:PATH`""
  Write-Host ""
  Write-Host "Next step (configure a repository in one command):"
  Write-Host "  pwsh -File scripts/setup.ps1 -Repo C:\path\to\your-repo"
} catch {
  if ($StageRt -and (Test-Path -LiteralPath $StageRt)) { Remove-Item -LiteralPath $StageRt -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not $Committed) {
    $origErr = $_
    $rollbackErrs = @()
    $activeFile = Join-Path $Base "runtime\active-version.txt"
    if ($RulesAttempted) {
      try {
        if ($HadPrevRulesState) {
          [System.IO.File]::WriteAllBytes($RulesStateFile, $PrevRulesStateBytes)
        } elseif (Test-Path -LiteralPath $RulesStateFile) {
          Remove-Item -LiteralPath $RulesStateFile -Force
        }
      } catch {
        $rollbackErrs += "failed to restore rules state ($RulesStateFile): $($_.Exception.Message)"
      }
    }
    if ($MovedNew -and (Test-Path -LiteralPath $Opt)) {
      try { Remove-Item -LiteralPath $Opt -Recurse -Force } catch { $rollbackErrs += "failed to remove ${Opt}: $($_.Exception.Message)" }
    }
    if ($BakRt -and (Test-Path -LiteralPath $BakRt)) {
      try { Move-Item -LiteralPath $BakRt -Destination $Opt } catch { $rollbackErrs += "failed to restore $Opt from ${BakRt}: $($_.Exception.Message)" }
    }
    if ($HadPrevActive) {
      try { [System.IO.File]::WriteAllBytes($activeFile, $PrevActiveBytes) } catch { $rollbackErrs += "failed to restore ${activeFile}: $($_.Exception.Message)" }
    } elseif ($MovedNew -and (Test-Path -LiteralPath $activeFile)) {
      try { Remove-Item -LiteralPath $activeFile -Force } catch { $rollbackErrs += "failed to remove ${activeFile}: $($_.Exception.Message)" }
    }
    if ($rollbackErrs.Count -gt 0) {
      throw "$($origErr.Exception.Message); rollback errors: $($rollbackErrs -join '; ')"
    }
  }
  throw
} finally {
  if (Test-Path -LiteralPath $Dl) { Remove-Item -LiteralPath $Dl -Recurse -Force }
}