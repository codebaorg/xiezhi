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

  Write-Host "[3/5] Installing runtime into $Base\runtime\releases\$Version..."
  $Opt = Join-Path $Base "runtime\releases\$Version"
  $RulesRoot = Join-Path $Base "rules"
  if (Test-Path -LiteralPath $Opt) { Remove-Item -LiteralPath $Opt -Recurse -Force }
  New-Item -ItemType Directory -Path $Opt, $RulesRoot -Force | Out-Null
  Expand-Archive -LiteralPath "$Dl\$RtPkg" -DestinationPath "$Dl\unpacked" -Force
  Copy-Item "$Dl\unpacked\xzhi-runtime-$Version-windows-amd64\*" -Destination $Opt -Recurse -Force

  $Manifest = Join-Path $Opt "manifest.json"
  $m = [System.IO.File]::ReadAllText($Manifest, $utf8NoBom) | ConvertFrom-Json
  foreach ($prop in $m.tools.PSObject.Properties) {
    $rel = $prop.Value.path -replace '^.*\\releases\\[^\\]+\\', ''
    $prop.Value.path = Join-Path $Opt $rel
  }
  [System.IO.File]::WriteAllText($Manifest, (($m | ConvertTo-Json -Depth 5).Replace("`r`n", "`n") + "`n"), $utf8NoBom)

  $Launcher = Join-Path $Opt "bin\xzhi-launcher.exe"
  Write-Host "[4/5] Installing and activating rules pack v$RulesVersion..."
  & $Launcher rules install --archive "$Dl\$RulesPkg" --sha256-file "$Dl\$RulesPkg.sha256" --root $RulesRoot --activate --json | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "rules install failed: exit $LASTEXITCODE" }

  Write-Host "[5/5] Running doctor self-check..."
  & $Launcher version | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "launcher verification failed: exit $LASTEXITCODE" }
  $docRaw = & (Join-Path $Opt "bin\xzhi.exe") doctor --manifest $Manifest --json
  if ($LASTEXITCODE -ne 0) { throw "doctor failed: exit $LASTEXITCODE" }
  $doc = $docRaw | ConvertFrom-Json
  if ($doc.manifest.status -cne "OK") { throw "manifest status not OK: $docRaw" }
  foreach ($toolName in @("jre21", "pmd", "spotless_cli", "archunit_runner", "rulesync")) {
    $entry = $doc.tools | Where-Object { $_.name -ceq $toolName }
    if (-not $entry -or $entry.status -cne "OK") { throw "$toolName status not OK: $docRaw" }
  }
  Write-Host "doctor OK: manifest=OK, jre21=OK, pmd=OK, spotless_cli=OK, archunit_runner=OK, rulesync=OK"

  Write-Host ""
  Write-Host "Done! Optional PowerShell profile snippet:"
  Write-Host "  `$env:XZHI_HOME = `"$Base`""
  Write-Host "  `$env:XZHI_RULES_PACK = `"$RulesRoot\releases\$RulesVersion`""
  Write-Host "  `$env:PATH = `"$Opt\bin;`$env:PATH`""
  Write-Host ""
  Write-Host "Next step (configure a repository in one command):"
  Write-Host "  pwsh -File scripts/setup.ps1 -Repo C:\path\to\your-repo"
} finally {
  if (Test-Path -LiteralPath $Dl) { Remove-Item -LiteralPath $Dl -Recurse -Force }
}
