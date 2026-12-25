<#
.SYNOPSIS
  Build an offline, self-contained xzhi Runtime Bundle for windows-amd64 (.zip + .sha256).

.DESCRIPTION
  Produces:
    <OutDir>\xzhi-runtime-<Version>-windows-amd64.zip
    <OutDir>\xzhi-runtime-<Version>-windows-amd64.zip.sha256

  Generates a strict schema_version=1 manifest.json (UTF-8 without BOM, LF)
  compatible with internal/runtime.LoadManifest and cmd/xzhi-launcher.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$Version,

  [Parameter(Mandatory = $true)]
  [string]$OutDir,

  [string]$Jre21Dir = "",
  [string]$JdkHome = "",
  [string]$PmdDir = "",
  [string]$InstallPrefix = "",
  [switch]$BuildJavaTools,
  [switch]$SkipJavaTools
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$ReservedNames = @(
  "CON","PRN","AUX","NUL",
  "COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9",
  "LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9"
)

function Fail([string]$Message) {
  [Console]::Error.WriteLine("error: $Message")
  exit 2
}

function Assert-NoControlChars([string]$Value, [string]$Label) {
  foreach ($ch in $Value.ToCharArray()) {
    $code = [int]$ch
    if ($code -lt 0x20 -or $code -eq 0x7f) {
      Fail "$Label contains control characters"
    }
  }
}

function Assert-NoReparsePoint([string]$Path, [string]$Label) {
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $item = Get-Item -LiteralPath $Path -Force
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Fail "refusing reparse point for ${Label}: $Path"
  }
}

function Assert-SafeWindowsAbsPath([string]$Raw, [string]$Label) {
  if ([string]::IsNullOrEmpty($Raw) -or $Raw.Length -gt 4096) {
    Fail "unsafe $Label path"
  }
  Assert-NoControlChars $Raw $Label
  if ($Raw.StartsWith("\\") -or $Raw.StartsWith("//") -or $Raw.StartsWith("\") -or $Raw.StartsWith("/")) {
    Fail "$Label must be a local drive-letter absolute path (UNC/device/root-relative paths rejected)"
  }
  if ($Raw -notmatch '^[A-Za-z]:\\') {
    Fail "$Label must start with a drive letter followed by backslash (e.g. C:\...)"
  }
  $rest = $Raw.Substring(3)
  if ([string]::IsNullOrEmpty($rest)) { return }
  $norm = $rest.Replace("/", "\")
  foreach ($seg in $norm.Split("\")) {
    if ([string]::IsNullOrEmpty($seg) -or $seg -eq "." -or $seg -eq "..") {
      Fail "unsafe segment in $Label path"
    }
    if ($seg.Contains(":") -or ($seg -match '[<>"|?*]')) {
      Fail "illegal character or ADS in $Label path"
    }
    if ($seg.EndsWith(".") -or $seg.EndsWith(" ")) {
      Fail "trailing dot or space in $Label path"
    }
    $trimmed = $seg.TrimEnd(".", " ")
    $base = $trimmed.Split(".")[0].TrimEnd(" ").ToUpperInvariant()
    if ($ReservedNames -contains $base) {
      Fail "reserved Windows device name in $Label path"
    }
  }
}

function Get-LowerSha256([string]$Path) {
  $stream = [System.IO.File]::OpenRead($Path)
  try {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
      $bytes = $sha.ComputeHash($stream)
    } finally {
      $sha.Dispose()
    }
  } finally {
    $stream.Dispose()
  }
  return ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
}

function Assert-TreeNoReparsePoints([string]$RootDir) {
  $rootItem = Get-Item -LiteralPath $RootDir -Force
  if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Fail "refusing reparse point directory: $RootDir"
  }
  $stack = [System.Collections.Generic.Stack[string]]::new()
  $stack.Push($RootDir)
  while ($stack.Count -gt 0) {
    $cur = $stack.Pop()
    foreach ($entry in Get-ChildItem -LiteralPath $cur -Force) {
      if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "refusing symlink or reparse point inside bundle: $($entry.FullName)"
      }
      if ($entry.PSIsContainer) {
        $stack.Push($entry.FullName)
      }
    }
  }
}

function Read-JavaVersion([string]$JreDir) {
  $relFile = Join-Path $JreDir "release"
  if (Test-Path -LiteralPath $relFile -PathType Leaf) {
    foreach ($line in [System.IO.File]::ReadAllLines($relFile)) {
      $t = $line.Trim()
      if ($t -match '^JAVA_VERSION="([^"]+)"') {
        return $Matches[1]
      }
    }
  }
  return "21"
}

function Read-PomVersion([string]$PomPath, [string]$Fallback) {
  try {
    [xml]$xml = Get-Content -LiteralPath $PomPath -Raw -Encoding UTF8
    if ($xml.project -and $xml.project.version) {
      $v = ([string]$xml.project.version).Trim()
      if ($v) { return $v }
    }
  } catch {
  }
  return $Fallback
}

function Write-Utf8NoBomLF([string]$Path, [string]$Content) {
  $lf = $Content.Replace("`r`n", "`n").Replace("`r", "`n")
  [System.IO.File]::WriteAllText($Path, $lf, $Utf8NoBom)
}

function Json-Escape([string]$s) {
  return $s.Replace("\", "\\").Replace('"', '\"')
}

# --- Validate arguments ---
if ($Version -notmatch '^[A-Za-z0-9._+-]+$' -or $Version.Contains("..") -or $Version.StartsWith(".") -or $Version.StartsWith("-")) {
  Fail "invalid -Version: $Version"
}
if ($BuildJavaTools -and $SkipJavaTools) {
  Fail "-BuildJavaTools and -SkipJavaTools are mutually exclusive"
}
if (-not [string]::IsNullOrWhiteSpace($Jre21Dir) -and -not [string]::IsNullOrWhiteSpace($JdkHome)) {
  Fail "-Jre21Dir and -JdkHome are mutually exclusive"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  Fail "-OutDir is required"
}
Assert-NoControlChars $OutDir "-OutDir"
if ($OutDir -match '(^|[\\/])\.\.([\\/]|$)') {
  Fail "unsafe -OutDir containing parent traversal"
}
if (Test-Path -LiteralPath $OutDir) {
  Assert-NoReparsePoint $OutDir "-OutDir"
  if (-not (Test-Path -LiteralPath $OutDir -PathType Container)) {
    Fail "-OutDir exists and is not a directory"
  }
}
$OutAbs = [System.IO.Path]::GetFullPath($OutDir)
Assert-SafeWindowsAbsPath $OutAbs "-OutDir"
if (Test-Path -LiteralPath $OutAbs) {
  Assert-NoReparsePoint $OutAbs "-OutDir"
} else {
  New-Item -ItemType Directory -Path $OutAbs -Force | Out-Null
}

if ([string]::IsNullOrWhiteSpace($InstallPrefix)) {
  $InstallPrefix = "C:\Program Files\xzhi\runtime\releases\$Version"
}
$InstallPrefix = $InstallPrefix.Replace("/", "\").TrimEnd("\")
Assert-SafeWindowsAbsPath $InstallPrefix "-InstallPrefix"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $ScriptDir ".."))
$PkgName = "xzhi-runtime-$Version-windows-amd64"
$StageBase = Join-Path ([System.IO.Path]::GetTempPath()) ("xzhi-win-bundle-" + [System.Guid]::NewGuid().ToString("N"))
$StageDir = Join-Path $StageBase $PkgName

try {
  New-Item -ItemType Directory -Path (Join-Path $StageDir "bin") -Force | Out-Null
  New-Item -ItemType Directory -Path (Join-Path $StageDir "templates") -Force | Out-Null

  # 1. Build static xzhi.exe and xzhi-launcher.exe (CGO_ENABLED=0, windows/amd64)
  $prevCgo = $env:CGO_ENABLED
  $prevGoos = $env:GOOS
  $prevGoarch = $env:GOARCH
  $prevGoWork = $env:GOWORK
  $prevGoToolchain = $env:GOTOOLCHAIN
  $prevGoProxy = $env:GOPROXY
  try {
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:GOWORK = "off"
    if (-not $env:GOTOOLCHAIN) { $env:GOTOOLCHAIN = "local" }
    if (-not $env:GOPROXY) { $env:GOPROXY = "off" }

    Push-Location $RepoRoot
    try {
      & go build -trimpath -ldflags "-X main.Version=$Version" -o (Join-Path $StageDir "bin\xzhi.exe") ./cmd/xzhi
      if ($LASTEXITCODE -ne 0) { Fail "go build ./cmd/xzhi failed (exit $LASTEXITCODE)" }

      & go build -trimpath -ldflags "-X main.Version=$Version" -o (Join-Path $StageDir "bin\xzhi-launcher.exe") ./cmd/xzhi-launcher
      if ($LASTEXITCODE -ne 0) { Fail "go build ./cmd/xzhi-launcher failed (exit $LASTEXITCODE)" }
    } finally {
      Pop-Location
    }
  } finally {
    $env:CGO_ENABLED = $prevCgo
    $env:GOOS = $prevGoos
    $env:GOARCH = $prevGoarch
    $env:GOWORK = $prevGoWork
    $env:GOTOOLCHAIN = $prevGoToolchain
    $env:GOPROXY = $prevGoProxy
  }

  # 2. Optional trimmed Windows JRE 21 (either prebuilt -Jre21Dir or jlink.exe from -JdkHome)
  $JreIncluded = $false
  $StageJreDir = Join-Path $StageDir "jre-21"
  if (-not [string]::IsNullOrWhiteSpace($Jre21Dir)) {
    Assert-NoControlChars $Jre21Dir "-Jre21Dir"
    if (-not (Test-Path -LiteralPath $Jre21Dir -PathType Container)) {
      Fail "-Jre21Dir must be an existing directory"
    }
    Assert-NoReparsePoint $Jre21Dir "-Jre21Dir"
    $srcJava = Join-Path $Jre21Dir "bin\java.exe"
    if (-not (Test-Path -LiteralPath $srcJava -PathType Leaf)) {
      Fail "-Jre21Dir\bin\java.exe missing"
    }
    Assert-TreeNoReparsePoints $Jre21Dir
    Copy-Item -LiteralPath $Jre21Dir -Destination $StageJreDir -Recurse -Force
    $JreIncluded = $true
  } elseif (-not [string]::IsNullOrWhiteSpace($JdkHome)) {
    Assert-NoControlChars $JdkHome "-JdkHome"
    if (-not (Test-Path -LiteralPath $JdkHome -PathType Container)) {
      Fail "-JdkHome must be an existing directory"
    }
    Assert-NoReparsePoint $JdkHome "-JdkHome"
    $jlinkExe = Join-Path $JdkHome "bin\jlink.exe"
    if (-not (Test-Path -LiteralPath $jlinkExe -PathType Leaf)) {
      Fail "jlink.exe not found under -JdkHome\bin"
    }
    $relFile = Join-Path $JdkHome "release"
    if (-not (Test-Path -LiteralPath $relFile -PathType Leaf)) {
      Fail "-JdkHome\release file missing; cannot verify JDK 21 version"
    }
    $jdkVer = Read-JavaVersion $JdkHome
    if ($jdkVer -ne "21" -and -not $jdkVer.StartsWith("21.")) {
      Fail "-JdkHome must be JDK 21 (found $jdkVer)"
    }
    # jdk.compiler is required by spotless-cli --remove-unused-imports.
    $modules = "java.base,java.logging,java.xml,java.naming,java.sql,java.management,java.desktop,jdk.unsupported,jdk.zipfs,jdk.crypto.ec,jdk.compiler"
    & $jlinkExe `
      --add-modules $modules `
      --strip-debug `
      --no-header-files `
      --no-man-pages `
      --compress=zip-6 `
      --output $StageJreDir
    if ($LASTEXITCODE -ne 0) { Fail "jlink.exe failed (exit $LASTEXITCODE)" }
    if (-not (Test-Path -LiteralPath (Join-Path $StageJreDir "bin\java.exe") -PathType Leaf)) {
      Fail "jlink output missing bin\java.exe"
    }
    $JreIncluded = $true
  }

  # 3. Java rule tool JARs (spotless-cli and archunit-runner) — run unit tests when building!
  $ToolsIncluded = $false
  if (-not $SkipJavaTools) {
    $spotlessPom = Join-Path $RepoRoot "tools\spotless-cli\pom.xml"
    $archunitPom = Join-Path $RepoRoot "tools\archunit-runner\pom.xml"
    if ($BuildJavaTools) {
      if (-not (Get-Command mvn -ErrorAction SilentlyContinue)) {
        Fail "mvn not found for -BuildJavaTools"
      }
      & mvn -B -f $spotlessPom package
      if ($LASTEXITCODE -ne 0) { Fail "mvn package spotless-cli failed (exit $LASTEXITCODE)" }

      & mvn -B -f $archunitPom package
      if ($LASTEXITCODE -ne 0) { Fail "mvn package archunit-runner failed (exit $LASTEXITCODE)" }
    }
    $spotlessJar = Join-Path $RepoRoot "tools\spotless-cli\target\spotless-cli.jar"
    $archunitJar = Join-Path $RepoRoot "tools\archunit-runner\target\archunit-runner.jar"
    if (-not (Test-Path -LiteralPath $spotlessJar -PathType Leaf)) {
      Fail "missing $spotlessJar (pass -BuildJavaTools or -SkipJavaTools)"
    }
    if (-not (Test-Path -LiteralPath $archunitJar -PathType Leaf)) {
      Fail "missing $archunitJar (pass -BuildJavaTools or -SkipJavaTools)"
    }
    Assert-NoReparsePoint $spotlessJar "spotless-cli.jar"
    Assert-NoReparsePoint $archunitJar "archunit-runner.jar"

    $stageTools = Join-Path $StageDir "tools"
    New-Item -ItemType Directory -Path $stageTools -Force | Out-Null
    Copy-Item -LiteralPath $spotlessJar -Destination (Join-Path $stageTools "spotless-cli.jar") -Force
    Copy-Item -LiteralPath $archunitJar -Destination (Join-Path $stageTools "archunit-runner.jar") -Force
    $ToolsIncluded = $true
  }

  # 3b. Optional standalone PMD CLI directory (bin\pmd.bat, conf\, lib\).
  # NOTE: manifest.json pins bin\pmd.bat SHA-256 (same directory-trust model as
  # rule_runner_jdk's bin\java.exe). It does not detect same-user post-install
  # changes inside lib\ or conf\.
  $PmdIncluded = $false
  if (-not [string]::IsNullOrWhiteSpace($PmdDir)) {
    Assert-NoControlChars $PmdDir "-PmdDir"
    if (-not (Test-Path -LiteralPath $PmdDir -PathType Container)) {
      Fail "-PmdDir must be an existing directory"
    }
    Assert-NoReparsePoint $PmdDir "-PmdDir"
    $srcPmdBat = Join-Path $PmdDir "bin\pmd.bat"
    if (-not (Test-Path -LiteralPath $srcPmdBat -PathType Leaf)) {
      Fail "-PmdDir missing regular file bin\pmd.bat"
    }
    foreach ($req in @("conf", "lib")) {
      if (-not (Test-Path -LiteralPath (Join-Path $PmdDir $req) -PathType Container)) {
        Fail "-PmdDir missing directory $req"
      }
    }
    $srcPmdCores = @(Get-ChildItem -LiteralPath (Join-Path $PmdDir "lib") -File -Filter "pmd-core-*.jar")
    if ($srcPmdCores.Count -ne 1) {
      Fail "-PmdDir\lib must contain exactly one pmd-core-<version>.jar (found $($srcPmdCores.Count))"
    }
    Assert-TreeNoReparsePoints $PmdDir
    $stagePmd = Join-Path $StageDir "tools\pmd"
    New-Item -ItemType Directory -Path $stagePmd -Force | Out-Null
    Get-ChildItem -LiteralPath $PmdDir -Force | ForEach-Object {
      Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stagePmd $_.Name) -Recurse -Force
    }
    $PmdIncluded = $true
  }

  # 4. Copy templates (regular non-reparse files only)
  $templatesSrc = Join-Path $RepoRoot "templates"
  if (Test-Path -LiteralPath $templatesSrc -PathType Container) {
    Assert-NoReparsePoint $templatesSrc "templates"
    foreach ($item in Get-ChildItem -LiteralPath $templatesSrc -Force) {
      if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Fail "refusing reparse point template: $($item.FullName)"
      }
      if ($item.PSIsContainer) {
        Fail "refusing subdirectory in templates: $($item.FullName)"
      }
      Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $StageDir ("templates\" + $item.Name)) -Force
    }
  }

  # 5. Verify zero symlinks/reparse points across the entire staging tree
  Assert-TreeNoReparsePoints $StageDir

  python (Join-Path $ScriptDir "fetch-git-tools.py") --os windows --arch amd64 --out $StageDir
  if ($LASTEXITCODE -ne 0) { Fail "pinned Git tool download failed" }

  # 6. Generate strict schema_version=1 manifest.json (UTF-8 no BOM, LF, Windows backslash paths)
  $toolEntries = [System.Collections.Generic.List[string]]::new()
  $xzhiSha = Get-LowerSha256 (Join-Path $StageDir "bin\xzhi.exe")
  $xzhiInstallPath = "$InstallPrefix\bin\xzhi.exe"
  $toolEntries.Add(
    "    `"xzhi`": {`n" +
    "      `"version`": `"$(Json-Escape $Version)`",`n" +
    "      `"path`": `"$(Json-Escape $xzhiInstallPath)`",`n" +
    "      `"sha256`": `"$xzhiSha`"`n" +
    "    }"
  )

  if ($JreIncluded) {
    $javaVer = Read-JavaVersion $StageJreDir
    $javaSha = Get-LowerSha256 (Join-Path $StageJreDir "bin\java.exe")
    $javaInstallPath = "$InstallPrefix\jre-21\bin\java.exe"
    $toolEntries.Add(
      "    `"rule_runner_jdk`": {`n" +
      "      `"version`": `"$(Json-Escape $javaVer)`",`n" +
      "      `"path`": `"$(Json-Escape $javaInstallPath)`",`n" +
      "      `"sha256`": `"$javaSha`"`n" +
      "    }"
    )
  }

  if ($ToolsIncluded) {
    $spotlessVer = Read-PomVersion (Join-Path $RepoRoot "tools\spotless-cli\pom.xml") "1.0.0"
    $archunitVer = Read-PomVersion (Join-Path $RepoRoot "tools\archunit-runner\pom.xml") "1.0.0"
    $spotlessSha = Get-LowerSha256 (Join-Path $StageDir "tools\spotless-cli.jar")
    $archunitSha = Get-LowerSha256 (Join-Path $StageDir "tools\archunit-runner.jar")
    $spotlessInstallPath = "$InstallPrefix\tools\spotless-cli.jar"
    $archunitInstallPath = "$InstallPrefix\tools\archunit-runner.jar"
    $toolEntries.Add(
      "    `"spotless_cli`": {`n" +
      "      `"version`": `"$(Json-Escape $spotlessVer)`",`n" +
      "      `"path`": `"$(Json-Escape $spotlessInstallPath)`",`n" +
      "      `"sha256`": `"$spotlessSha`"`n" +
      "    }"
    )
    $toolEntries.Add(
      "    `"archunit_runner`": {`n" +
      "      `"version`": `"$(Json-Escape $archunitVer)`",`n" +
      "      `"path`": `"$(Json-Escape $archunitInstallPath)`",`n" +
      "      `"sha256`": `"$archunitSha`"`n" +
      "    }"
    )
  }

  if ($PmdIncluded) {
    $pmdBin = Join-Path $StageDir "tools\pmd\bin\pmd.bat"
    $pmdCores = @(Get-ChildItem -LiteralPath (Join-Path $StageDir "tools\pmd\lib") -File -Filter "pmd-core-*.jar")
    if ($pmdCores.Count -ne 1) {
      Fail "tools\pmd\lib must contain exactly one pmd-core-<version>.jar (found $($pmdCores.Count))"
    }
    $pmdCore = $pmdCores[0]
    $pmdVer = $pmdCore.Name.Substring("pmd-core-".Length, $pmdCore.Name.Length - "pmd-core-".Length - ".jar".Length)
    if ([string]::IsNullOrEmpty($pmdVer) -or $pmdVer -notmatch '^[A-Za-z0-9._+-]+$') {
      Fail "invalid PMD version parsed from $($pmdCore.Name)"
    }
    $pmdSha = Get-LowerSha256 $pmdBin
    $pmdInstallPath = "$InstallPrefix\tools\pmd\bin\pmd.bat"
    $toolEntries.Add(
      "    `"pmd`": {`n" +
      "      `"version`": `"$(Json-Escape $pmdVer)`",`n" +
      "      `"path`": `"$(Json-Escape $pmdInstallPath)`",`n" +
      "      `"sha256`": `"$pmdSha`"`n" +
      "    }"
    )
  }

  $gitTools = (Get-Content -LiteralPath (Join-Path $StageDir "tool-sources.json") -Raw | ConvertFrom-Json).tools
  foreach ($name in @("gitleaks", "lefthook", "rulesync")) {
    $entry = $gitTools.$name
    $toolEntries.Add("    `"$name`": " + (([ordered]@{version=$entry.version; path=(Join-Path $InstallPrefix $entry.path); sha256=$entry.sha256}) | ConvertTo-Json -Compress))
  }

  $manifestJson =
    "{`n" +
    "  `"schema_version`": 1,`n" +
    "  `"tools`": {`n" +
    ($toolEntries -join ",`n") + "`n" +
    "  }`n" +
    "}`n"

  Write-Utf8NoBomLF (Join-Path $StageDir "manifest.json") $manifestJson

  # 7. Package .zip and .zip.sha256 (UTF-8 no BOM, LF, "<lowercase-sha256>  <basename>\n")
  $ZipName = "$PkgName.zip"
  $ZipPath = Join-Path $OutAbs $ZipName
  $ShaPath = "$ZipPath.sha256"
  if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
  if (Test-Path -LiteralPath $ShaPath) { Remove-Item -LiteralPath $ShaPath -Force }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  [System.IO.Compression.ZipFile]::CreateFromDirectory(
    $StageDir,
    $ZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true
  )

  $ZipSha = Get-LowerSha256 $ZipPath
  Write-Utf8NoBomLF $ShaPath "$ZipSha  $ZipName`n"

  Write-Host "packaged: $ZipPath"
  Write-Host "checksum: $ShaPath"
} finally {
  if (Test-Path -LiteralPath $StageBase) {
    Remove-Item -LiteralPath $StageBase -Recurse -Force -ErrorAction SilentlyContinue
  }
}
