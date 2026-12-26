<#
.SYNOPSIS
  One-command installer for xiezhi runtime + rules pack on Windows (PowerShell 7).
.EXAMPLE
  pwsh -File scripts/install.ps1
  pwsh -File scripts/install.ps1 -Version 0.3.8 -RulesVersion 2026.12.1 -Base C:\xzhi
#>
param(
  [string]$Version = "",
  [string]$RulesVersion = "",
  [string]$Base = "C:\xzhi",
  [string]$RuntimeUrl = "",
  [string]$RulesUrl = "",
  [string]$CompatManifest = "",
  [string]$OfflineDir = ""
)

$ErrorActionPreference = "Stop"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$manifestRtVer = ""
$manifestRulesVer = ""
$manifestRtUrl = ""
$manifestRulesUrl = ""
$manifestRtSha = ""
$manifestRulesSha = ""
if ($CompatManifest) {
  $cm = [System.IO.File]::ReadAllText($CompatManifest, $utf8NoBom) | ConvertFrom-Json
  if ($cm.schema_version -ne 1) { throw "unsupported compat manifest schema_version" }
  if ($cm.runtime_version) { $manifestRtVer = [string]$cm.runtime_version }
  if ($cm.rules_version) { $manifestRulesVer = [string]$cm.rules_version }
  if ($cm.runtime_base_url) { $manifestRtUrl = [string]$cm.runtime_base_url }
  if ($cm.rules_base_url) { $manifestRulesUrl = [string]$cm.rules_base_url }
  if ($cm.runtime_sha256 -and $cm.runtime_sha256.'windows-amd64') { $manifestRtSha = [string]$cm.runtime_sha256.'windows-amd64' }
  if ($cm.rules_sha256) { $manifestRulesSha = [string]$cm.rules_sha256 }
}
if (-not $Version) { $Version = if ($manifestRtVer) { $manifestRtVer } else { "0.3.8" } }
if (-not $RulesVersion) { $RulesVersion = if ($manifestRulesVer) { $manifestRulesVer } else { "2026.12.1" } }
$pinRtSha = ""
$pinRulesSha = ""
$defaultRtUrl = "https://github.com/codebaorg/xiezhi/releases/download/v$Version"
$defaultRulesUrl = "https://github.com/codebaorg/xzhi-rules/releases/download/v$RulesVersion"
if ($manifestRtVer -and $Version -ceq $manifestRtVer) {
  if ($manifestRtUrl) { $defaultRtUrl = $manifestRtUrl }
  $pinRtSha = $manifestRtSha
}
if ($manifestRulesVer -and $RulesVersion -ceq $manifestRulesVer) {
  if ($manifestRulesUrl) { $defaultRulesUrl = $manifestRulesUrl }
  $pinRulesSha = $manifestRulesSha
}
$RtPkg = "xzhi-runtime-$Version-windows-amd64.zip"
$RulesPkg = "xzhi-rules-$RulesVersion.tar.gz"
if (-not $RuntimeUrl) { $RuntimeUrl = $defaultRtUrl }
if (-not $RulesUrl) { $RulesUrl = $defaultRulesUrl }
$Dl = Join-Path $env:TEMP "xzhi-dl-$Version-$([System.Guid]::NewGuid().ToString('N').Substring(0,8))"
$ReleasesDir = Join-Path $Base "runtime\releases"
$Opt = Join-Path $ReleasesDir $Version
$StageRt = Join-Path $ReleasesDir (".$Version.staging." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
$BakRt = ""
$LockStream = $null
$lockToken = ""
$ActiveJsonFile = Join-Path $Base "active.json"
$HadPrevActiveJson = $false
$PrevActiveJsonBak = ""
$KeepActiveJsonBak = $false
$ActiveJsonAttempted = $false
$MovedNew = $false
$activeFile = Join-Path $Base "runtime\active-version.txt"
$HadPrevActive = $false
$PrevActiveBak = ""
$KeepActiveBak = $false
$ActiveFileAttempted = $false
$RulesRoot = Join-Path $Base "rules"
$RulesStateFile = Join-Path $RulesRoot "state.json"
$HadPrevRulesState = $false
$PrevRulesStateBak = ""
$KeepRulesStateBak = $false
$RulesAttempted = $false
$Committed = $false

function Replace-FileAtomic([string]$TmpPath, [string]$DstPath) {
  if (Test-Path -LiteralPath $DstPath) {
    # PowerShell coerces $null to "" for string parameters; use [NullString]::Value for true null.
    [System.IO.File]::Replace($TmpPath, $DstPath, [NullString]::Value)
  } else {
    [System.IO.File]::Move($TmpPath, $DstPath)
  }
}

function Write-FileAtomic([string]$DstPath, [byte[]]$Bytes) {
  $dir = Split-Path -Parent $DstPath
  $tmp = Join-Path $dir ("." + (Split-Path -Leaf $DstPath) + ".tmp." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
  try {
    [System.IO.File]::WriteAllBytes($tmp, $Bytes)
    Replace-FileAtomic $tmp $DstPath
  } catch {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
  }
}

function Restore-FromBackup([string]$BakPath, [string]$DstPath) {
  $dir = Split-Path -Parent $DstPath
  $tmp = Join-Path $dir ("." + (Split-Path -Leaf $DstPath) + ".restore." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
  try {
    [System.IO.File]::Copy($BakPath, $tmp, $true)
    Replace-FileAtomic $tmp $DstPath
  } catch {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
  }
}

function Valid-ComboEntry($entry) {
  if ($null -eq $entry) { return $null }
  $rv = [string]$entry.runtime_version
  $ruv = [string]$entry.rules_version
  $rd = [string]$entry.runtime_dir
  $rud = [string]$entry.rules_dir
  $ok = { param($v) $v -and $v -match '^[A-Za-z0-9._+-]+$' -and -not $v.Contains('..') -and -not $v.StartsWith('.') -and -not $v.StartsWith('-') }
  if (-not (& $ok $rv) -or -not (& $ok $ruv)) { return $null }
  if ($rd -cne "runtime/releases/$rv" -or $rud -cne "rules/releases/$ruv") { return $null }
  return [ordered]@{
    runtime_version = $rv
    rules_version   = $ruv
    runtime_dir     = $rd
    rules_dir       = $rud
  }
}

function Rewrite-Manifest([string]$ManifestPath, [string]$RootDir) {
  $m = [System.IO.File]::ReadAllText($ManifestPath, $utf8NoBom) | ConvertFrom-Json
  foreach ($prop in $m.tools.PSObject.Properties) {
    $rel = $prop.Value.path -replace '^.*\\releases\\[^\\]+\\', ''
    $prop.Value.path = Join-Path $RootDir $rel
  }
  [System.IO.File]::WriteAllText($ManifestPath, (($m | ConvertTo-Json -Depth 5).Replace("`r`n", "`n") + "`n"), $utf8NoBom)
  return $m
}

function Invoke-CleanLauncher([string]$Path, [string[]]$ArgList, [string]$InstallLockToken = "") {
  $saved = @{}
  foreach ($k in @("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK", "XZHI_INSTALL_LOCK_TOKEN")) {
    if (Test-Path "Env:$k") { $saved[$k] = (Get-Item "Env:$k").Value; Remove-Item "Env:$k" }
  }
  if ($InstallLockToken) { Set-Item "Env:XZHI_INSTALL_LOCK_TOKEN" $InstallLockToken }
  try {
    & $Path @ArgList | Out-Null
    return $LASTEXITCODE
  } finally {
    Remove-Item "Env:XZHI_INSTALL_LOCK_TOKEN" -ErrorAction SilentlyContinue
    foreach ($k in $saved.Keys) { Set-Item "Env:$k" $saved[$k] }
  }
}

New-Item -ItemType Directory -Path $Dl -Force | Out-Null
try {
  if ($OfflineDir) {
    Write-Host "[1/5] Copying offline runtime ($RtPkg) and rules ($RulesPkg) from $OfflineDir..."
    Copy-Item -LiteralPath (Join-Path $OfflineDir $RtPkg) -Destination "$Dl\$RtPkg" -Force
    Copy-Item -LiteralPath (Join-Path $OfflineDir "$RtPkg.sha256") -Destination "$Dl\$RtPkg.sha256" -Force
    Copy-Item -LiteralPath (Join-Path $OfflineDir $RulesPkg) -Destination "$Dl\$RulesPkg" -Force
    Copy-Item -LiteralPath (Join-Path $OfflineDir "$RulesPkg.sha256") -Destination "$Dl\$RulesPkg.sha256" -Force
  } else {
    Write-Host "[1/5] Downloading runtime ($RtPkg) and rules ($RulesPkg)..."
    Invoke-WebRequest "$RuntimeUrl/$RtPkg" -OutFile "$Dl\$RtPkg"
    Invoke-WebRequest "$RuntimeUrl/$RtPkg.sha256" -OutFile "$Dl\$RtPkg.sha256"
    Invoke-WebRequest "$RulesUrl/$RulesPkg" -OutFile "$Dl\$RulesPkg"
    Invoke-WebRequest "$RulesUrl/$RulesPkg.sha256" -OutFile "$Dl\$RulesPkg.sha256"
  }

  Write-Host "[2/5] Verifying SHA-256 checksums..."
  foreach ($pair in @(@($RtPkg, "$Dl\$RtPkg", $pinRtSha), @($RulesPkg, "$Dl\$RulesPkg", $pinRulesSha))) {
    $shaBytes = [System.IO.File]::ReadAllBytes("$($pair[1]).sha256")
    if ($shaBytes.Length -ge 3 -and $shaBytes[0] -eq 0xEF -and $shaBytes[1] -eq 0xBB -and $shaBytes[2] -eq 0xBF) {
      throw "$($pair[0]).sha256 must not contain UTF-8 BOM"
    }
    $want = [System.Text.Encoding]::UTF8.GetString($shaBytes)
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $pair[1]).Hash.ToLowerInvariant()
    if ($want -cne "$got  $($pair[0])`n") {
      throw "SHA-256 mismatch for $($pair[0])"
    }
    if ($pair[2] -and $got -cne $pair[2]) {
      throw "SHA-256 mismatch against compat manifest for $($pair[0])"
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
  $lockPath = Join-Path $Base ".install.lock"
  # FileShare::Read blocks concurrent installers while letting our child rules CLI verify the token.
  $LockStream = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::Read)
  $lockToken = [System.Guid]::NewGuid().ToString("N")
  $tokenBytes = $utf8NoBom.GetBytes("$lockToken`n")
  $LockStream.SetLength(0)
  $LockStream.Write($tokenBytes, 0, $tokenBytes.Length)
  $LockStream.Flush()

  # Install rules without activating first; this drains any in-flight rules CLI on .state.lock.
  if ((Invoke-CleanLauncher $StageLauncher @("rules", "install", "--archive", "$Dl\$RulesPkg", "--sha256-file", "$Dl\$RulesPkg.sha256", "--root", $RulesRoot, "--apply", "--json") $lockToken) -ne 0) {
    throw "rules install failed"
  }

  $bakId = [System.Guid]::NewGuid().ToString('N').Substring(0,8)
  if (Test-Path -LiteralPath $ActiveJsonFile) {
    $ai = Get-Item -LiteralPath $ActiveJsonFile -Force
    if ($ai.PSIsContainer -or ($ai.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw "unsupported combo state at ${ActiveJsonFile} (expected regular file)" }
    $HadPrevActiveJson = $true
    $PrevActiveJsonBak = Join-Path $Base ".active.json.bak.$bakId"
    [System.IO.File]::Copy($ActiveJsonFile, $PrevActiveJsonBak, $true)
  }
  if (Test-Path -LiteralPath $activeFile) {
    $HadPrevActive = $true
    $PrevActiveBak = Join-Path $Base "runtime\.active-version.txt.bak.$bakId"
    [System.IO.File]::Copy($activeFile, $PrevActiveBak, $true)
  }
  if (Test-Path -LiteralPath $RulesStateFile) {
    $HadPrevRulesState = $true
    $PrevRulesStateBak = Join-Path $RulesRoot ".state.json.bak.$bakId"
    [System.IO.File]::Copy($RulesStateFile, $PrevRulesStateBak, $true)
  }

  if (Test-Path -LiteralPath $Opt) {
    $BakRt = Join-Path $ReleasesDir (".$Version.bak." + $bakId)
    Move-Item -LiteralPath $Opt -Destination $BakRt
  }
  Move-Item -LiteralPath $StageRt -Destination $Opt
  $MovedNew = $true
  $StageRt = ""
  $Manifest = Join-Path $Opt "manifest.json"
  Rewrite-Manifest $Manifest $Opt | Out-Null
  $Launcher = Join-Path $Opt "bin\xzhi-launcher.exe"
  $ActiveFileAttempted = $true
  Write-FileAtomic $activeFile ($utf8NoBom.GetBytes("$Version`n"))
  $RulesAttempted = $true
  if ((Invoke-CleanLauncher $Launcher @("rules", "switch", "--root", $RulesRoot, "--version", $RulesVersion, "--json") $lockToken) -ne 0) {
    throw "rules activation failed"
  }
  # Only enable combo mode when the installed runtime enforces the combo-lock protocol.
  $probeBase = Join-Path $Dl "combo-probe"
  New-Item -ItemType Directory -Path (Join-Path $probeBase "rules"), (Join-Path $probeBase ".install.lock") -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $probeBase ".install.lock\token"), "probe-expected`n", $utf8NoBom)
  $savedProbeEnv = @{}
  foreach ($k in @("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK", "XZHI_INSTALL_LOCK_TOKEN")) {
    if (Test-Path "Env:$k") { $savedProbeEnv[$k] = (Get-Item "Env:$k").Value; Remove-Item "Env:$k" }
  }
  Set-Item "Env:XZHI_INSTALL_LOCK_TOKEN" "probe-wrong"
  $prevEAP = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $probeOut = (& $Launcher rules switch --root (Join-Path $probeBase "rules") --version "1.0.0" --json 2>&1 | Out-String)
  } finally {
    $ErrorActionPreference = $prevEAP
    Remove-Item "Env:XZHI_INSTALL_LOCK_TOKEN" -ErrorAction SilentlyContinue
    foreach ($k in $savedProbeEnv.Keys) { Set-Item "Env:$k" $savedProbeEnv[$k] }
  }
  if ($probeOut -like '*install_lock_held*') {
    $combo = [ordered]@{
      schema_version  = 1
      runtime_version = $Version
      rules_version   = $RulesVersion
      runtime_dir     = "runtime/releases/$Version"
      rules_dir       = "rules/releases/$RulesVersion"
    }
    $prevEntry = $null
    if ($HadPrevActiveJson) {
      $oldCombo = [System.IO.File]::ReadAllText($PrevActiveJsonBak, $utf8NoBom) | ConvertFrom-Json
      $oldEntry = Valid-ComboEntry $oldCombo
      if ($oldEntry) {
        if ($oldEntry.runtime_dir -cne $combo.runtime_dir -or $oldEntry.rules_dir -cne $combo.rules_dir) {
          $prevEntry = $oldEntry
        } else {
          $prevEntry = Valid-ComboEntry $oldCombo.previous
        }
      }
    } elseif ($HadPrevActive -and $HadPrevRulesState) {
      $oldRtVer = [System.IO.File]::ReadAllText($PrevActiveBak, $utf8NoBom).Trim()
      $oldRulesState = [System.IO.File]::ReadAllText($PrevRulesStateBak, $utf8NoBom) | ConvertFrom-Json
      $oldRulesVer = [string]$oldRulesState.current
      $prevEntry = Valid-ComboEntry ([pscustomobject]@{
        runtime_version = $oldRtVer
        rules_version   = $oldRulesVer
        runtime_dir     = "runtime/releases/$oldRtVer"
        rules_dir       = "rules/releases/$oldRulesVer"
      })
    }
    if ($prevEntry -and ($prevEntry.runtime_dir -cne $combo.runtime_dir -or $prevEntry.rules_dir -cne $combo.rules_dir)) {
      $combo["previous"] = $prevEntry
    }
    $ActiveJsonAttempted = $true
    Write-FileAtomic $ActiveJsonFile ($utf8NoBom.GetBytes((($combo | ConvertTo-Json -Depth 4).Replace("`r`n", "`n") + "`n")))
  } else {
    if ($HadPrevActiveJson) {
      $ActiveJsonAttempted = $true
      Remove-Item -LiteralPath $ActiveJsonFile -Force
    }
    Write-Host "note: runtime $Version does not support combo-lock sync; using legacy pointer mode."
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
    if ($ActiveJsonAttempted) {
      try {
        if ($HadPrevActiveJson -and $PrevActiveJsonBak -and (Test-Path -LiteralPath $PrevActiveJsonBak)) {
          Restore-FromBackup $PrevActiveJsonBak $ActiveJsonFile
        } elseif (-not $HadPrevActiveJson -and (Test-Path -LiteralPath $ActiveJsonFile)) {
          Remove-Item -LiteralPath $ActiveJsonFile -Force
        }
      } catch {
        $KeepActiveJsonBak = $true
        $rollbackErrs += "failed to restore ${ActiveJsonFile} (backup preserved at ${PrevActiveJsonBak}): $($_.Exception.Message)"
      }
    }
    if ($RulesAttempted) {
      try {
        if ($HadPrevRulesState -and $PrevRulesStateBak -and (Test-Path -LiteralPath $PrevRulesStateBak)) {
          Restore-FromBackup $PrevRulesStateBak $RulesStateFile
        } elseif (-not $HadPrevRulesState -and (Test-Path -LiteralPath $RulesStateFile)) {
          Remove-Item -LiteralPath $RulesStateFile -Force
        }
      } catch {
        $KeepRulesStateBak = $true
        $rollbackErrs += "failed to restore ${RulesStateFile} (backup preserved at ${PrevRulesStateBak}): $($_.Exception.Message)"
      }
    }
    if ($MovedNew -and (Test-Path -LiteralPath $Opt)) {
      try { Remove-Item -LiteralPath $Opt -Recurse -Force } catch { $rollbackErrs += "failed to remove ${Opt}: $($_.Exception.Message)" }
    }
    if ($BakRt -and (Test-Path -LiteralPath $BakRt)) {
      if (Test-Path -LiteralPath $Opt) {
        $rollbackErrs += "skipped restoring $Opt because target still exists (backup preserved at ${BakRt})"
      } else {
        try { Move-Item -LiteralPath $BakRt -Destination $Opt } catch { $rollbackErrs += "failed to restore $Opt from ${BakRt}: $($_.Exception.Message)" }
      }
    }
    if ($ActiveFileAttempted) {
      try {
        if ($HadPrevActive -and $PrevActiveBak -and (Test-Path -LiteralPath $PrevActiveBak)) {
          Restore-FromBackup $PrevActiveBak $activeFile
        } elseif (-not $HadPrevActive -and (Test-Path -LiteralPath $activeFile)) {
          Remove-Item -LiteralPath $activeFile -Force
        }
      } catch {
        $KeepActiveBak = $true
        $rollbackErrs += "failed to restore ${activeFile} (backup preserved at ${PrevActiveBak}): $($_.Exception.Message)"
      }
    }
    if ($rollbackErrs.Count -gt 0) {
      throw "$($origErr.Exception.Message); rollback errors: $($rollbackErrs -join '; ')"
    }
  }
  throw
} finally {
  if (-not $KeepActiveJsonBak -and $PrevActiveJsonBak -and (Test-Path -LiteralPath $PrevActiveJsonBak)) { Remove-Item -LiteralPath $PrevActiveJsonBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepActiveBak -and $PrevActiveBak -and (Test-Path -LiteralPath $PrevActiveBak)) { Remove-Item -LiteralPath $PrevActiveBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepRulesStateBak -and $PrevRulesStateBak -and (Test-Path -LiteralPath $PrevRulesStateBak)) { Remove-Item -LiteralPath $PrevRulesStateBak -Force -ErrorAction SilentlyContinue }
  if ($LockStream) { $LockStream.Dispose() }
  if (Test-Path -LiteralPath $Dl) { Remove-Item -LiteralPath $Dl -Recurse -Force }
}
