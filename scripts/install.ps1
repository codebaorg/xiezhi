<#
.SYNOPSIS
  One-command installer, upgrade checker, and rollback tool for xiezhi on Windows (PowerShell 7).
.EXAMPLE
  pwsh -File scripts/install.ps1
  pwsh -File scripts/install.ps1 -Check
  pwsh -File scripts/install.ps1 -Rollback
  pwsh -File scripts/install.ps1 -Version 0.3.8 -RulesVersion 2026.12.1 -Base C:\xzhi
#>
param(
  [string]$Version = "",
  [string]$RulesVersion = "",
  [string]$Base = "C:\xzhi",
  [string]$RuntimeUrl = "",
  [string]$RulesUrl = "",
  [string]$CompatManifest = "",
  [string]$OfflineDir = "",
  [switch]$Check,
  [switch]$Rollback
)

$ErrorActionPreference = "Stop"
if ($Check -and $Rollback) {
  throw "-Check and -Rollback are mutually exclusive"
}
if (-not $PSBoundParameters.ContainsKey('Base')) {
  if ($env:XZHI_BASE) { $Base = $env:XZHI_BASE }
  elseif ($env:XZHI_HOME) { $Base = $env:XZHI_HOME }
}
$Base = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Base)
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Test-JsonObject($v) {
  return ($null -ne $v -and (($v -is [System.Management.Automation.PSCustomObject]) -or ($v -is [System.Collections.IDictionary])))
}

function Test-ValidSchemaVersion($v) {
  return ((($v -is [int]) -or ($v -is [long])) -and ($v -eq 1))
}

function Test-ValidVersion($v) {
  if (-not ($v -is [string])) { return $false }
  if ($v.Length -lt 1 -or $v.Length -gt 64) { return $false }
  if ($v -cnotmatch '\A[A-Za-z0-9._+-]+\z') { return $false }
  if ($v.Contains('..') -or $v.StartsWith('.') -or $v.StartsWith('-') -or $v.EndsWith('.')) { return $false }
  if ($v -match '\A(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|\z)') { return $false }
  return $true
}

function Get-OptionalStringField($obj, [string]$Name) {
  if (-not (Test-JsonObject $obj)) { throw "expected JSON object while reading $Name" }
  if ($obj -is [System.Collections.IDictionary]) {
    if (-not $obj.Contains($Name) -or $null -eq $obj[$Name]) { return "" }
    $val = $obj[$Name]
  } else {
    $prop = $obj.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) { return "" }
    $val = $prop.Value
  }
  if (-not ($val -is [string])) { throw "compat manifest field $Name must be a string" }
  return $val
}

$manifestRtVer = ""
$manifestRulesVer = ""
$manifestRtUrl = ""
$manifestRulesUrl = ""
$manifestRtSha = ""
$manifestRulesSha = ""
if ($CompatManifest) {
  $cm = [System.IO.File]::ReadAllText($CompatManifest, $utf8NoBom) | ConvertFrom-Json -NoEnumerate
  if (-not (Test-JsonObject $cm)) { throw "compat manifest must be a JSON object" }
  if (-not (Test-ValidSchemaVersion $cm.schema_version)) { throw "unsupported compat manifest schema_version" }
  $manifestRtVer = Get-OptionalStringField $cm "runtime_version"
  $manifestRulesVer = Get-OptionalStringField $cm "rules_version"
  if ($manifestRtVer -and -not (Test-ValidVersion $manifestRtVer)) { throw "invalid compat manifest runtime_version: $manifestRtVer" }
  if ($manifestRulesVer -and -not (Test-ValidVersion $manifestRulesVer)) { throw "invalid compat manifest rules_version: $manifestRulesVer" }
  $manifestRtUrl = Get-OptionalStringField $cm "runtime_base_url"
  $manifestRulesUrl = Get-OptionalStringField $cm "rules_base_url"
  if ($null -ne $cm.runtime_sha256) {
    if (-not (Test-JsonObject $cm.runtime_sha256)) { throw "compat manifest runtime_sha256 must be a JSON object" }
    $manifestRtSha = Get-OptionalStringField $cm.runtime_sha256 "windows-amd64"
  }
  $manifestRulesSha = Get-OptionalStringField $cm "rules_sha256"
}
if (-not $Version) { $Version = if ($manifestRtVer) { $manifestRtVer } else { "0.3.8" } }
if (-not $RulesVersion) { $RulesVersion = if ($manifestRulesVer) { $manifestRulesVer } else { "2026.12.1" } }
if (-not (Test-ValidVersion $Version)) { throw "invalid runtime version: $Version" }
if (-not (Test-ValidVersion $RulesVersion)) { throw "invalid rules version: $RulesVersion" }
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
$Dl = ""
$DlOwned = $false
$ReleasesDir = Join-Path $Base "runtime\releases"
$Opt = Join-Path $ReleasesDir $Version
$StageRt = ""
$StageRtOwned = $false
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
$StageEntryTmp = ""
$StageCmdTmp = ""
$HadPrevEntry = $false
$PrevEntryBak = ""
$KeepEntryBak = $false
$HadPrevCmd = $false
$PrevCmdBak = ""
$KeepCmdBak = $false
$ShimAttempted = $false
$Committed = $false

if (-not ("XzhiWinSafeIO" -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class XzhiWinSafeIO {
  private const uint GENERIC_READ = 0x80000000;
  private const uint GENERIC_WRITE = 0x40000000;
  private const uint FILE_SHARE_READ = 0x00000001;
  private const uint FILE_SHARE_WRITE = 0x00000002;
  private const uint FILE_SHARE_DELETE = 0x00000004;
  private const uint OPEN_EXISTING = 3;
  private const uint OPEN_ALWAYS = 4;
  private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
  private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
  private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

  [StructLayout(LayoutKind.Sequential)]
  private struct FILETIME { public uint dwLowDateTime; public uint dwHighDateTime; }

  [StructLayout(LayoutKind.Sequential)]
  private struct BY_HANDLE_FILE_INFORMATION {
    public uint dwFileAttributes;
    public FILETIME ftCreationTime;
    public FILETIME ftLastAccessTime;
    public FILETIME ftLastWriteTime;
    public uint dwVolumeSerialNumber;
    public uint nFileSizeHigh;
    public uint nFileSizeLow;
    public uint nNumberOfLinks;
    public uint nFileIndexHigh;
    public uint nFileIndexLow;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern SafeFileHandle CreateFileW(
    string lpFileName, uint dwDesiredAccess, uint dwShareMode,
    IntPtr lpSecurityAttributes, uint dwCreationDisposition,
    uint dwFlagsAndAttributes, IntPtr hTemplateFile);

  [DllImport("kernel32.dll", SetLastError = true)]
  private static extern bool GetFileInformationByHandle(
    SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern bool CreateDirectoryW(string lpPathName, IntPtr lpSecurityAttributes);

  public static void CreateDirectoryExclusive(string path) {
    if (!CreateDirectoryW(path, IntPtr.Zero)) {
      int err = Marshal.GetLastWin32Error();
      throw new IOException("failed to create exclusive directory (win32=" + err + ")");
    }
  }

  public static FileStream OpenPinnedReadOnly(string path) {
    // Windows CreateProcess has no fd-exec; hold a FILE_SHARE_READ-only handle across launch to block tamper/rename.
    SafeFileHandle h = CreateFileW(
      path, GENERIC_READ, FILE_SHARE_READ,
      IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to pin read-only file handle (win32=" + err + ")");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, out info)) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to inspect pinned file handle (win32=" + err + ")");
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      h.Dispose();
      throw new IOException("pinned executable must be a regular non-reparse file");
    }
    return new FileStream(h, FileAccess.Read);
  }

  public static FileStream OpenNoFollowLock(string path) {
    SafeFileHandle h = CreateFileW(
      path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
      IntPtr.Zero, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to open install lock (win32=" + err + ")");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, out info)) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to inspect install lock handle (win32=" + err + ")");
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        info.nNumberOfLinks != 1) {
      h.Dispose();
      throw new IOException("install lock must be a single-link regular file (reparse point, directory, or hard link rejected)");
    }
    return new FileStream(h, FileAccess.ReadWrite);
  }

  public static string ReadAllTextNoFollow(string path, int maxBytes) {
    SafeFileHandle h = CreateFileW(
      path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to open file no-follow (win32=" + err + ")");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, out info)) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to inspect file handle (win32=" + err + ")");
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      h.Dispose();
      throw new IOException("file must be a regular non-reparse file");
    }
    ulong sz = (((ulong)info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (sz > (ulong)maxBytes) {
      h.Dispose();
      throw new IOException("file exceeds maximum allowed size");
    }
    using (FileStream fs = new FileStream(h, FileAccess.Read)) {
      byte[] buf = new byte[(int)sz];
      int offset = 0;
      while (offset < buf.Length) {
        int n = fs.Read(buf, offset, buf.Length - offset);
        if (n <= 0) break;
        offset += n;
      }
      return new UTF8Encoding(false, true).GetString(buf, 0, offset);
    }
  }
}
"@
}

function Quote-PsArg([string]$Val) {
  # PowerShell treats ASCII ' and curly single quotes (U+2018..U+201B) as single-quote delimiters.
  $escaped = [regex]::Replace($Val, "['\u2018\u2019\u201A\u201B]", '$0$0')
  return "'" + $escaped + "'"
}

function New-ExclusiveTempDir([string]$ParentDir, [string]$Prefix) {
  $verifiedParent = Assert-NoReparseChain $ParentDir @() "temp parent"
  for ($i = 0; $i -lt 16; $i++) {
    $cand = Join-Path $verifiedParent ($Prefix + [System.Guid]::NewGuid().ToString('N'))
    try {
      [XzhiWinSafeIO]::CreateDirectoryExclusive($cand)
      return $cand
    } catch {
      if ($i -eq 15) { throw }
    }
  }
}

function Write-FileExclusiveNew([string]$Path, [byte[]]$Bytes) {
  $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  $succeeded = $false
  try {
    try {
      $fs.Write($Bytes, 0, $Bytes.Length)
      $fs.Flush()
    } finally {
      $fs.Dispose()
    }
    $succeeded = $true
  } finally {
    if (-not $succeeded -and (Test-Path -LiteralPath $Path)) {
      Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    }
  }
}

function Copy-FileNoOverwrite([string]$SrcPath, [string]$DstPath) {
  [System.IO.File]::Copy($SrcPath, $DstPath, $false)
}

function Open-InstallLock([string]$BaseDir, [string]$Token) {
  Assert-NoReparseChain $BaseDir @() "install base" | Out-Null
  $lockPath = Join-Path $BaseDir ".install.lock"
  $existing = Get-Item -LiteralPath $lockPath -Force -ErrorAction SilentlyContinue
  if ($null -ne $existing -and ($existing.PSIsContainer -or ($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint))) {
    throw "unsupported install lock at ${lockPath} (reparse point or directory rejected)"
  }
  $stream = [XzhiWinSafeIO]::OpenNoFollowLock($lockPath)
  try {
    $tokenBytes = $utf8NoBom.GetBytes("$Token`n")
    $stream.SetLength(0)
    $stream.Write($tokenBytes, 0, $tokenBytes.Length)
    $stream.Flush()
    return $stream
  } catch {
    $stream.Dispose()
    throw
  }
}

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
  $created = $false
  try {
    Write-FileExclusiveNew $tmp $Bytes
    $created = $true
    Replace-FileAtomic $tmp $DstPath
  } catch {
    if ($created -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
  }
}

function Restore-FromBackup([string]$BakPath, [string]$DstPath) {
  $dir = Split-Path -Parent $DstPath
  $tmp = Join-Path $dir ("." + (Split-Path -Leaf $DstPath) + ".restore." + [System.Guid]::NewGuid().ToString('N').Substring(0,8))
  $created = $false
  try {
    Copy-FileNoOverwrite $BakPath $tmp
    $created = $true
    Replace-FileAtomic $tmp $DstPath
  } catch {
    if ($created -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    throw
  }
}

function Valid-ComboEntry($entry) {
  if ($null -eq $entry) { return $null }
  $rv = $entry.runtime_version
  $ruv = $entry.rules_version
  $rd = $entry.runtime_dir
  $rud = $entry.rules_dir
  if (-not (Test-ValidVersion $rv) -or -not (Test-ValidVersion $ruv)) { return $null }
  if (-not ($rd -is [string]) -or -not ($rud -is [string])) { return $null }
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

function Parse-SemVerCore([string]$Ver) {
  $core = ($Ver.TrimStart("v") -split '[-+]')[0]
  $parts = @($core.Split('.') | Where-Object { $_ -match '^\d+$' })
  while ($parts.Count -lt 3) { $parts += '0' }
  return [version](($parts | Select-Object -First 3) -join '.')
}

function Assert-NoReparseChain([string]$RootDir, [string[]]$Parts, [string]$Label, [bool]$AllowMissingTail = $false) {
  if (-not $RootDir -or $RootDir.Contains([char]0) -or $RootDir.StartsWith('\\')) {
    throw "$Label path invalid: $RootDir"
  }
  $rawSegs = $RootDir -split '[\\/]'
  foreach ($s in $rawSegs) {
    if ($s -ceq '.' -or $s -ceq '..') { throw "$Label path must not contain traversal segments: $RootDir" }
  }
  $fullRoot = [System.IO.Path]::GetFullPath($RootDir)
  $driveRoot = [System.IO.Path]::GetPathRoot($fullRoot)
  if (-not $driveRoot -or $driveRoot -notmatch '\A[A-Za-z]:\\\z') {
    throw "$Label path must use a canonical drive root: $fullRoot"
  }
  $relRoot = $fullRoot.Substring($driveRoot.Length).TrimEnd('\')
  $allSegs = @()
  if ($relRoot) { $allSegs += ($relRoot -split '\\') }
  if ($Parts) { $allSegs += $Parts }

  $cur = $driveRoot.TrimEnd('\')
  foreach ($seg in $allSegs) {
    if (-not $seg -or $seg -ceq '.' -or $seg -ceq '..') { throw "$Label path contains invalid segment: $seg" }
    $cur = "$cur\$seg"
    $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
      if ($AllowMissingTail) { return $fullRoot }
      throw "$Label missing at $cur"
    }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "$Label path must not contain reparse point: $cur"
    }
  }
  return $cur
}

function Assert-ShimTargetSafe([string]$BaseDir) {
  Assert-NoReparseChain $BaseDir @() "base directory" | Out-Null
  $binDir = Join-Path $BaseDir "bin"
  $binItem = Get-Item -LiteralPath $binDir -Force -ErrorAction SilentlyContinue
  if ($null -ne $binItem) {
    if (($binItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or (-not $binItem.PSIsContainer)) {
      throw "shim directory must be a real directory (not a reparse point or file): $binDir"
    }
  }
  foreach ($name in @("xzhi.cmd", "xzhi-entry.ps1")) {
    $p = Join-Path $binDir $name
    $fi = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
    if ($null -ne $fi -and ($fi.PSIsContainer -or ($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint))) {
      throw "unsupported existing shim target (directory or reparse point): $p"
    }
  }
}

function Stage-WindowsShim([string]$BaseDir) {
  Assert-ShimTargetSafe $BaseDir
  $binDir = Join-Path $BaseDir "bin"
  New-Item -ItemType Directory -Path $binDir -Force | Out-Null
  $entryPath = Join-Path $binDir "xzhi-entry.ps1"
  $cmdPath = Join-Path $binDir "xzhi.cmd"
  $bakId = [System.Guid]::NewGuid().ToString('N').Substring(0,8)
  if (Test-Path -LiteralPath $entryPath -PathType Leaf) {
    $candBak = Join-Path $binDir ".xzhi-entry.ps1.bak.$bakId"
    Copy-FileNoOverwrite $entryPath $candBak
    $script:HadPrevEntry = $true
    $script:PrevEntryBak = $candBak
  }
  if (Test-Path -LiteralPath $cmdPath -PathType Leaf) {
    $candBak = Join-Path $binDir ".xzhi.cmd.bak.$bakId"
    Copy-FileNoOverwrite $cmdPath $candBak
    $script:HadPrevCmd = $true
    $script:PrevCmdBak = $candBak
  }

  $fullBase = [System.IO.Path]::GetFullPath($BaseDir)
  $escapedBase = $fullBase.Replace("'", "''")
  $entryHeader = "# Stable xzhi entrypoint helper generated by scripts/install.ps1.`n`$ErrorActionPreference = `"Stop`"`n`$defaultBase = '$escapedBase'`n"
  $entryBody = @'
$base = if ($env:XZHI_HOME) { $env:XZHI_HOME } elseif ($env:XZHI_BASE) { $env:XZHI_BASE } else { $defaultBase }

if (-not ("XzhiEntrySafeIO" -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class XzhiEntrySafeIO {
  private const uint GENERIC_READ = 0x80000000;
  private const uint FILE_SHARE_READ = 0x00000001;
  private const uint FILE_SHARE_WRITE = 0x00000002;
  private const uint FILE_SHARE_DELETE = 0x00000004;
  private const uint OPEN_EXISTING = 3;
  private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
  private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
  private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;

  [StructLayout(LayoutKind.Sequential)]
  private struct FILETIME { public uint dwLowDateTime; public uint dwHighDateTime; }

  [StructLayout(LayoutKind.Sequential)]
  private struct BY_HANDLE_FILE_INFORMATION {
    public uint dwFileAttributes;
    public FILETIME ftCreationTime;
    public FILETIME ftLastAccessTime;
    public FILETIME ftLastWriteTime;
    public uint dwVolumeSerialNumber;
    public uint nFileSizeHigh;
    public uint nFileSizeLow;
    public uint nNumberOfLinks;
    public uint nFileIndexHigh;
    public uint nFileIndexLow;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern SafeFileHandle CreateFileW(
    string lpFileName, uint dwDesiredAccess, uint dwShareMode,
    IntPtr lpSecurityAttributes, uint dwCreationDisposition,
    uint dwFlagsAndAttributes, IntPtr hTemplateFile);

  [DllImport("kernel32.dll", SetLastError = true)]
  private static extern bool GetFileInformationByHandle(
    SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern bool CreateDirectoryW(string lpPathName, IntPtr lpSecurityAttributes);

  public static void CreateDirectoryExclusive(string path) {
    if (!CreateDirectoryW(path, IntPtr.Zero)) {
      int err = Marshal.GetLastWin32Error();
      throw new IOException("failed to create exclusive directory (win32=" + err + ")");
    }
  }

  public static FileStream OpenPinnedReadOnly(string path) {
    // Windows CreateProcess has no fd-exec; hold a FILE_SHARE_READ-only handle across launch to block tamper/rename.
    SafeFileHandle h = CreateFileW(
      path, GENERIC_READ, FILE_SHARE_READ,
      IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to pin read-only file handle (win32=" + err + ")");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, out info)) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to inspect pinned file handle (win32=" + err + ")");
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      h.Dispose();
      throw new IOException("pinned executable must be a regular non-reparse file");
    }
    return new FileStream(h, FileAccess.Read);
  }

  public static string ReadAllTextNoFollow(string path, int maxBytes) {
    SafeFileHandle h = CreateFileW(
      path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    if (h.IsInvalid) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to open file no-follow (win32=" + err + ")");
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, out info)) {
      int err = Marshal.GetLastWin32Error();
      h.Dispose();
      throw new IOException("failed to inspect file handle (win32=" + err + ")");
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      h.Dispose();
      throw new IOException("file must be a regular non-reparse file");
    }
    ulong sz = (((ulong)info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (sz > (ulong)maxBytes) {
      h.Dispose();
      throw new IOException("file exceeds maximum allowed size");
    }
    using (FileStream fs = new FileStream(h, FileAccess.Read)) {
      byte[] buf = new byte[(int)sz];
      int offset = 0;
      while (offset < buf.Length) {
        int n = fs.Read(buf, offset, buf.Length - offset);
        if (n <= 0) break;
        offset += n;
      }
      return new UTF8Encoding(false, true).GetString(buf, 0, offset);
    }
  }
}
"@
}

function Assert-NoReparseChain([string]$RootDir, [string[]]$Parts, [string]$Label) {
  if (-not $RootDir -or $RootDir.Contains([char]0) -or $RootDir.StartsWith('\\')) {
    throw "$Label path invalid: $RootDir"
  }
  foreach ($s in ($RootDir -split '[\\/]')) {
    if ($s -ceq '.' -or $s -ceq '..') { throw "$Label path must not contain traversal segments: $RootDir" }
  }
  $fullRoot = [System.IO.Path]::GetFullPath($RootDir)
  $driveRoot = [System.IO.Path]::GetPathRoot($fullRoot)
  if (-not $driveRoot -or $driveRoot -notmatch '\A[A-Za-z]:\\\z') {
    throw "$Label path must use a canonical drive root: $fullRoot"
  }
  $relRoot = $fullRoot.Substring($driveRoot.Length).TrimEnd('\')
  $allSegs = @()
  if ($relRoot) { $allSegs += ($relRoot -split '\\') }
  if ($Parts) { $allSegs += $Parts }
  $cur = $driveRoot.TrimEnd('\')
  foreach ($seg in $allSegs) {
    if (-not $seg -or $seg -ceq '.' -or $seg -ceq '..') { throw "$Label path contains invalid segment: $seg" }
    $cur = "$cur\$seg"
    $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { throw "$Label missing at $cur" }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
      throw "$Label path must not contain reparse point: $cur"
    }
  }
  return $cur
}

function Test-ValidVersion($v) {
  if (-not ($v -is [string])) { return $false }
  if ($v.Length -lt 1 -or $v.Length -gt 64) { return $false }
  if ($v -cnotmatch '\A[A-Za-z0-9._+-]+\z') { return $false }
  if ($v.Contains('..') -or $v.StartsWith('.') -or $v.StartsWith('-') -or $v.EndsWith('.')) { return $false }
  if ($v -match '\A(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|\z)') { return $false }
  return $true
}

function Test-JsonObject($v) {
  return ($null -ne $v -and (($v -is [System.Management.Automation.PSCustomObject]) -or ($v -is [System.Collections.IDictionary])))
}

# Decide whether default rules injection is needed BEFORE validating rules dir on disk.
$useDefaultRules = $true
if ((Test-Path Env:XZHI_RULES_CURRENT) -or (Test-Path Env:XZHI_RULES_PACK)) {
  $useDefaultRules = $false
} elseif ($args.Count -gt 0 -and $args[0] -ceq "rules") {
  $useDefaultRules = $false
} elseif ($args.Count -gt 0 -and ($args[0] -ceq "setup" -or $args[0] -ceq "sync")) {
  for ($i = 1; $i -lt $args.Count; $i++) {
    $a = [string]$args[$i]
    if ($a -ceq "--") { break }
    if ($a -ceq "--uninstall" -or $a -ceq "-uninstall" -or $a -ceq "--uninstall=true" -or $a -ceq "-uninstall=true") {
      $useDefaultRules = $false
      break
    }
  }
}
if ($useDefaultRules) {
  foreach ($rawArg in $args) {
    $a = [string]$rawArg
    if ($a -ceq "--") { break }
    if ($a -ceq "--rules-pack" -or $a -ceq "-rules-pack" -or $a.StartsWith("--rules-pack=") -or $a.StartsWith("-rules-pack=")) {
      $useDefaultRules = $false
      break
    }
  }
}

$launcher = ""
$comboRulesDir = ""
if ($env:XZHI_RUNTIME_CURRENT) {
  $launcher = Join-Path $env:XZHI_RUNTIME_CURRENT "bin\xzhi-launcher.exe"
} else {
  $verifiedBase = Assert-NoReparseChain $base @() "base"
  $activeJson = Join-Path $verifiedBase "active.json"
  $activeItem = Get-Item -LiteralPath $activeJson -Force -ErrorAction SilentlyContinue
  if ($null -ne $activeItem) {
    if ($activeItem.PSIsContainer -or ($activeItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
      throw "invalid combo state at ${activeJson} (expected regular file)"
    }
    $combo = [XzhiEntrySafeIO]::ReadAllTextNoFollow($activeJson, 1048576) | ConvertFrom-Json -NoEnumerate
    if (-not (Test-JsonObject $combo)) {
      throw "invalid active.json (expected JSON object)"
    }
    $sv = $combo.schema_version
    $rv = $combo.runtime_version
    $ruv = $combo.rules_version
    $rd = $combo.runtime_dir
    $rud = $combo.rules_dir
    if (-not ((($sv -is [int]) -or ($sv -is [long])) -and $sv -eq 1) -or
        -not (Test-ValidVersion $rv) -or -not (Test-ValidVersion $ruv) -or
        -not ($rd -is [string]) -or -not ($rud -is [string]) -or
        $rd -cne "runtime/releases/$rv" -or $rud -cne "rules/releases/$ruv") {
      throw "invalid active.json runtime/rules coordinates"
    }
    $launcher = Assert-NoReparseChain $verifiedBase @("runtime", "releases", $rv, "bin", "xzhi-launcher.exe") "runtime launcher"
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
      throw "active.json runtime launcher missing at $launcher"
    }
    if ($useDefaultRules) {
      $comboRulesDir = Assert-NoReparseChain $verifiedBase @("rules", "releases", $ruv) "rules dir"
      if (-not (Test-Path -LiteralPath $comboRulesDir -PathType Container)) {
        throw "active.json rules dir missing at $comboRulesDir"
      }
    }
  } else {
    $activeTxt = Assert-NoReparseChain $verifiedBase @("runtime", "active-version.txt") "legacy runtime pointer"
    $rv = [XzhiEntrySafeIO]::ReadAllTextNoFollow($activeTxt, 256).Trim()
    if (-not (Test-ValidVersion $rv)) { throw "invalid runtime version in $activeTxt" }
    $launcher = Assert-NoReparseChain $verifiedBase @("runtime", "releases", $rv, "bin", "xzhi-launcher.exe") "legacy runtime launcher"
    if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
      throw "runtime launcher missing at $launcher"
    }
    if ($useDefaultRules) {
      $rulesState = Join-Path $verifiedBase "rules\state.json"
      if ($null -ne (Get-Item -LiteralPath $rulesState -Force -ErrorAction SilentlyContinue)) {
        $rs = Assert-NoReparseChain $verifiedBase @("rules", "state.json") "legacy rules state"
        $rsObj = [XzhiEntrySafeIO]::ReadAllTextNoFollow($rs, 1048576) | ConvertFrom-Json -NoEnumerate
        $ruv = if (Test-JsonObject $rsObj) { $rsObj.current } else { $null }
        if (Test-ValidVersion $ruv) {
          $candRules = Assert-NoReparseChain $verifiedBase @("rules", "releases", $ruv) "legacy rules dir"
          if (Test-Path -LiteralPath $candRules -PathType Container) { $comboRulesDir = $candRules }
        }
      }
    }
  }
}
if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) {
  throw "xzhi-launcher not found at ${launcher}; run pwsh -File scripts/install.ps1 or set XZHI_RUNTIME_CURRENT"
}
$setRulesEnv = $false
if ($useDefaultRules -and $comboRulesDir -and -not (Test-Path Env:XZHI_RULES_CURRENT) -and -not (Test-Path Env:XZHI_RULES_PACK)) {
  $env:XZHI_RULES_PACK = $comboRulesDir
  $setRulesEnv = $true
}
$pinnedLauncher = $null
try {
  if (-not $env:XZHI_RUNTIME_CURRENT) {
    $pinnedLauncher = [XzhiEntrySafeIO]::OpenPinnedReadOnly($launcher)
  }
  & $launcher @args
  exit $LASTEXITCODE
} finally {
  if ($pinnedLauncher) { $pinnedLauncher.Dispose() }
  if ($setRulesEnv) { Remove-Item Env:XZHI_RULES_PACK -ErrorAction SilentlyContinue }
}
'@
  $entryContent = ($entryHeader + $entryBody).Replace("`r`n", "`n")
  if (-not $entryContent.EndsWith("`n")) { $entryContent += "`n" }
  $candEntryTmp = Join-Path $binDir (".xzhi-entry.ps1.tmp." + $bakId)
  Write-FileExclusiveNew $candEntryTmp ($utf8NoBom.GetBytes($entryContent))
  $script:StageEntryTmp = $candEntryTmp

  $cmdContent = "@echo off`r`nsetlocal DisableDelayedExpansion`r`nset `"ERRORLEVEL=`"`r`npwsh -NoProfile -ExecutionPolicy Bypass -File `"%~dp0xzhi-entry.ps1`" %*`r`nexit /b %ERRORLEVEL%`r`n"
  $candCmdTmp = Join-Path $binDir (".xzhi.cmd.tmp." + $bakId)
  Write-FileExclusiveNew $candCmdTmp ($utf8NoBom.GetBytes($cmdContent))
  $script:StageCmdTmp = $candCmdTmp
}

function Commit-WindowsShim([string]$BaseDir) {
  $binDir = Assert-NoReparseChain $BaseDir @("bin") "shim bin"
  $script:ShimAttempted = $true
  Replace-FileAtomic $script:StageEntryTmp (Join-Path $binDir "xzhi-entry.ps1")
  $script:StageEntryTmp = ""
  Replace-FileAtomic $script:StageCmdTmp (Join-Path $binDir "xzhi.cmd")
  $script:StageCmdTmp = ""
}

function Restore-WindowsShimOnRollback([string]$BaseDir) {
  $errs = @()
  if (-not $script:ShimAttempted) { return $errs }
  $binDir = Join-Path $BaseDir "bin"
  $entryPath = Join-Path $binDir "xzhi-entry.ps1"
  $cmdPath = Join-Path $binDir "xzhi.cmd"
  try {
    if ($script:HadPrevEntry -and $script:PrevEntryBak -and (Test-Path -LiteralPath $script:PrevEntryBak)) {
      Restore-FromBackup $script:PrevEntryBak $entryPath
    } elseif (-not $script:HadPrevEntry -and (Test-Path -LiteralPath $entryPath)) {
      Remove-Item -LiteralPath $entryPath -Force
    }
  } catch {
    $script:KeepEntryBak = $true
    $errs += "failed to restore ${entryPath} (backup preserved at $($script:PrevEntryBak)): $($_.Exception.Message)"
  }
  try {
    if ($script:HadPrevCmd -and $script:PrevCmdBak -and (Test-Path -LiteralPath $script:PrevCmdBak)) {
      Restore-FromBackup $script:PrevCmdBak $cmdPath
    } elseif (-not $script:HadPrevCmd -and (Test-Path -LiteralPath $cmdPath)) {
      Remove-Item -LiteralPath $cmdPath -Force
    }
  } catch {
    $script:KeepCmdBak = $true
    $errs += "failed to restore ${cmdPath} (backup preserved at $($script:PrevCmdBak)): $($_.Exception.Message)"
  }
  return $errs
}

function Test-SupportsSetupCmd([string]$LauncherPath) {
  return ((Invoke-CleanLauncher $LauncherPath @("setup", "--help")) -eq 0)
}

function Test-RuntimeDoctor([string]$RtDir, [string]$RtVer) {
  $rtLauncher = Join-Path $RtDir "bin\xzhi-launcher.exe"
  $rtXzhi = Join-Path $RtDir "bin\xzhi.exe"
  $rtManifest = Join-Path $RtDir "manifest.json"
  if ((Invoke-CleanLauncher $rtLauncher @("version")) -ne 0) { throw "launcher verification failed" }
  $m = [System.IO.File]::ReadAllText($rtManifest, $utf8NoBom) | ConvertFrom-Json
  $docRaw = & $rtXzhi doctor --manifest $rtManifest --json
  if ($LASTEXITCODE -ne 0) { throw "doctor failed: exit $LASTEXITCODE" }
  $doc = $docRaw | ConvertFrom-Json
  if ($doc.manifest.status -cne "OK") { throw "manifest status not OK: $docRaw" }
  $required = @("jre21", "pmd", "spotless_cli", "archunit_runner")
  if ($null -ne $m.tools.rulesync -or (Parse-SemVerCore $RtVer) -ge [version]"0.4.0") {
    $required += "rulesync"
  }
  foreach ($toolName in $required) {
    $entry = $doc.tools | Where-Object { $_.name -ceq $toolName }
    if (-not $entry -or $entry.status -cne "OK") { throw "$toolName status not OK: $docRaw" }
  }
  Write-Host ("doctor OK: manifest=OK, " + (($required | ForEach-Object { "$_=OK" }) -join ", "))
}

function Test-SupportsComboLock([string]$LauncherPath, [string]$ProbeBase) {
  New-Item -ItemType Directory -Path (Join-Path $ProbeBase "rules"), (Join-Path $ProbeBase ".install.lock") -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $ProbeBase ".install.lock\token"), "probe-expected`n", $utf8NoBom)
  $savedProbeEnv = @{}
  foreach ($k in @("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK", "XZHI_INSTALL_LOCK_TOKEN")) {
    if (Test-Path "Env:$k") { $savedProbeEnv[$k] = (Get-Item "Env:$k").Value; Remove-Item "Env:$k" }
  }
  Set-Item "Env:XZHI_INSTALL_LOCK_TOKEN" "probe-wrong"
  $prevEAP = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $probeOut = (& $LauncherPath rules switch --root (Join-Path $ProbeBase "rules") --version "1.0.0" --json 2>&1 | Out-String)
    return ($probeOut -like '*install_lock_held*')
  } finally {
    $ErrorActionPreference = $prevEAP
    Remove-Item "Env:XZHI_INSTALL_LOCK_TOKEN" -ErrorAction SilentlyContinue
    foreach ($k in $savedProbeEnv.Keys) { Set-Item "Env:$k" $savedProbeEnv[$k] }
  }
}

if ($Check) {
  Assert-NoReparseChain $Base @() "base" $true | Out-Null
  $curRt = ""
  $curRules = ""
  $curMode = "none"
  $prevRt = ""
  $prevRules = ""
  $ai = Get-Item -LiteralPath $ActiveJsonFile -Force -ErrorAction SilentlyContinue
  if ($null -ne $ai) {
    if ($ai.PSIsContainer -or ($ai.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
      throw "unsupported combo state at ${ActiveJsonFile} (expected regular file)"
    }
    $d = [XzhiWinSafeIO]::ReadAllTextNoFollow($ActiveJsonFile, 1048576) | ConvertFrom-Json -NoEnumerate
    $curEntry = if (Test-JsonObject $d) { Valid-ComboEntry $d } else { $null }
    if (-not (Test-JsonObject $d) -or -not (Test-ValidSchemaVersion $d.schema_version) -or $null -eq $curEntry) {
      throw "invalid active.json at $ActiveJsonFile"
    }
    $curRt = $curEntry.runtime_version
    $curRules = $curEntry.rules_version
    $curMode = "combo"
    $prevEntry = Valid-ComboEntry $d.previous
    if ($null -ne $prevEntry) {
      $prevRt = $prevEntry.runtime_version
      $prevRules = $prevEntry.rules_version
    }
  } else {
    if ($null -ne (Get-Item -LiteralPath $activeFile -Force -ErrorAction SilentlyContinue)) {
      Assert-NoReparseChain $Base @("runtime", "active-version.txt") "legacy runtime pointer" | Out-Null
      $curRt = [XzhiWinSafeIO]::ReadAllTextNoFollow($activeFile, 256).Trim()
    }
    if ($null -ne (Get-Item -LiteralPath $RulesStateFile -Force -ErrorAction SilentlyContinue)) {
      Assert-NoReparseChain $Base @("rules", "state.json") "legacy rules state" | Out-Null
      $rs = [XzhiWinSafeIO]::ReadAllTextNoFollow($RulesStateFile, 1048576) | ConvertFrom-Json -NoEnumerate
      if ((Test-JsonObject $rs) -and (Test-ValidVersion $rs.current)) { $curRules = $rs.current }
    }
    if ($curRt -or $curRules) { $curMode = "legacy" }
  }

  Write-Host "mode: check (read-only)"
  Write-Host "base: $Base"
  if ($curMode -eq "none") {
    Write-Host "current: not installed"
  } else {
    $suffix = if ($curMode -eq "legacy") { " [legacy]" } else { "" }
    $dispRt = if ($curRt) { $curRt } else { "missing" }
    $dispRu = if ($curRules) { $curRules } else { "missing" }
    Write-Host "current: runtime=$dispRt rules=$dispRu$suffix"
  }
  Write-Host "target:  runtime=$Version rules=$RulesVersion"
  $rtPinLabel = if ($pinRtSha) { "pinned" } else { "unpinned" }
  $ruPinLabel = if ($pinRulesSha) { "pinned" } else { "unpinned" }
  Write-Host "sha256_pin: runtime=$rtPinLabel rules=$ruPinLabel"
  if ($prevRt -and $prevRules) {
    Write-Host "previous: runtime=$prevRt rules=$prevRules (rollback available: pwsh -File scripts/install.ps1 -Rollback)"
  }
  if ($curMode -eq "combo" -and (Parse-SemVerCore $Version) -lt [version]"0.4.0") {
    Write-Host "note: target runtime $Version is older than 0.4.0 and will downgrade from combo mode (active.json) to legacy pointer mode"
  }
  if ($curRt -ceq $Version -and $curRules -ceq $RulesVersion) {
    Write-Host "status: up-to-date"
  } else {
    Write-Host $(if ($curMode -eq "none") { "status: not-installed" } else { "status: update-available" })
    $nextCmd = "pwsh -File scripts/install.ps1"
    if ($CompatManifest) {
      $nextCmd += " -CompatManifest " + (Quote-PsArg $CompatManifest)
    }
    $nextCmd += " -Version " + (Quote-PsArg $Version) + " -RulesVersion " + (Quote-PsArg $RulesVersion)
    if ($OfflineDir) { $nextCmd += " -OfflineDir " + (Quote-PsArg $OfflineDir) }
    if ($PSBoundParameters.ContainsKey('RuntimeUrl') -and $RuntimeUrl) { $nextCmd += " -RuntimeUrl " + (Quote-PsArg $RuntimeUrl) }
    if ($PSBoundParameters.ContainsKey('RulesUrl') -and $RulesUrl) { $nextCmd += " -RulesUrl " + (Quote-PsArg $RulesUrl) }
    $nextCmd += " -Base " + (Quote-PsArg $Base)
    Write-Host "Next: $nextCmd"
  }
  return
}

if ($Rollback) {
  $pinnedLauncher = $null
  $pinnedXzhi = $null
  try {
    $verifiedBase = Assert-NoReparseChain $Base @() "install base"
    if (-not (Test-Path -LiteralPath $verifiedBase -PathType Container)) { throw "install base not found: $Base" }

    $lockToken = [System.Guid]::NewGuid().ToString("N")
    $LockStream = Open-InstallLock $verifiedBase $lockToken

    $ai = Get-Item -LiteralPath $ActiveJsonFile -Force -ErrorAction SilentlyContinue
    if ($null -eq $ai) { throw "$ActiveJsonFile not found; combo rollback requires active.json" }
    if ($ai.PSIsContainer -or ($ai.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
      throw "unsupported combo state at ${ActiveJsonFile} (expected regular file)"
    }
    $curDoc = [XzhiWinSafeIO]::ReadAllTextNoFollow($ActiveJsonFile, 1048576) | ConvertFrom-Json -NoEnumerate
    $curEntry = if (Test-JsonObject $curDoc) { Valid-ComboEntry $curDoc } else { $null }
    if (-not (Test-JsonObject $curDoc) -or -not (Test-ValidSchemaVersion $curDoc.schema_version) -or $null -eq $curEntry) { throw "invalid active.json current coordinates" }
    $prevEntry = Valid-ComboEntry $curDoc.previous
    if ($null -eq $prevEntry) { throw "no valid previous combo recorded in active.json; nothing to rollback" }
    if ($prevEntry.runtime_dir -ceq $curEntry.runtime_dir -and $prevEntry.rules_dir -ceq $curEntry.rules_dir) {
      throw "active.json previous matches current; nothing to rollback"
    }

    $prevRtVer = $prevEntry.runtime_version
    $prevRulesVer = $prevEntry.rules_version
    $prevLauncher = Assert-NoReparseChain $verifiedBase @("runtime", "releases", $prevRtVer, "bin", "xzhi-launcher.exe") "rollback runtime launcher"
    $prevXzhi = Assert-NoReparseChain $verifiedBase @("runtime", "releases", $prevRtVer, "bin", "xzhi.exe") "rollback runtime binary"
    $prevManifest = Assert-NoReparseChain $verifiedBase @("runtime", "releases", $prevRtVer, "manifest.json") "rollback runtime manifest"
    $prevRulesDir = Assert-NoReparseChain $verifiedBase @("rules", "releases", $prevRulesVer) "rollback rules dir"
    $prevRulesManifest = Assert-NoReparseChain $verifiedBase @("rules", "releases", $prevRulesVer, "rules-manifest.json") "rollback rules manifest"
    if (-not (Test-Path -LiteralPath $prevLauncher -PathType Leaf)) { throw "previous runtime launcher missing at $prevLauncher" }
    if (-not (Test-Path -LiteralPath $prevXzhi -PathType Leaf)) { throw "previous runtime binary missing at $prevXzhi" }
    if (-not (Test-Path -LiteralPath $prevManifest -PathType Leaf)) { throw "previous runtime manifest missing at $prevManifest" }
    if (-not (Test-Path -LiteralPath $prevRulesDir -PathType Container) -or -not (Test-Path -LiteralPath $prevRulesManifest -PathType Leaf)) {
      throw "previous rules pack incomplete at $prevRulesDir"
    }
    # Pin read-only (no write/delete share) handles across rollback verification and rules switch.
    $pinnedLauncher = [XzhiWinSafeIO]::OpenPinnedReadOnly($prevLauncher)
    $pinnedXzhi = [XzhiWinSafeIO]::OpenPinnedReadOnly($prevXzhi)

    $prevRtDir = Join-Path $ReleasesDir $prevRtVer
    Write-Host "[1/2] Verifying rollback target runtime ($prevRtVer) and rules pack v$prevRulesVer..."
    Test-RuntimeDoctor $prevRtDir $prevRtVer

    Write-Host "[2/2] Switching active pointers to runtime ($prevRtVer) and rules pack v$prevRulesVer..."
    # Pre-stage shim and backups before mutating any pointer.
    Stage-WindowsShim $verifiedBase
    $bakId = [System.Guid]::NewGuid().ToString('N').Substring(0,8)
    $candActiveBak = Join-Path $verifiedBase ".active.json.bak.$bakId"
    Copy-FileNoOverwrite $ActiveJsonFile $candActiveBak
    $HadPrevActiveJson = $true
    $PrevActiveJsonBak = $candActiveBak
    if (Test-Path -LiteralPath $activeFile) {
      $candRtBak = Join-Path $verifiedBase "runtime\.active-version.txt.bak.$bakId"
      Copy-FileNoOverwrite $activeFile $candRtBak
      $HadPrevActive = $true
      $PrevActiveBak = $candRtBak
    }
    if (Test-Path -LiteralPath $RulesStateFile) {
      $candRuBak = Join-Path $RulesRoot ".state.json.bak.$bakId"
      Copy-FileNoOverwrite $RulesStateFile $candRuBak
      $HadPrevRulesState = $true
      $PrevRulesStateBak = $candRuBak
    }

    $ActiveFileAttempted = $true
    Write-FileAtomic $activeFile ($utf8NoBom.GetBytes("$prevRtVer`n"))
    $RulesAttempted = $true
    if ((Invoke-CleanLauncher $prevLauncher @("rules", "switch", "--root", $RulesRoot, "--version", $prevRulesVer, "--json") $lockToken) -ne 0) {
      throw "rules switch failed during rollback"
    }
    $Dl = New-ExclusiveTempDir $env:TEMP "xzhi-rb-"
    $DlOwned = $true
    if (Test-SupportsComboLock $prevLauncher (Join-Path $Dl "combo-probe")) {
      $combo = [ordered]@{
        schema_version  = 1
        runtime_version = $prevRtVer
        rules_version   = $prevRulesVer
        runtime_dir     = "runtime/releases/$prevRtVer"
        rules_dir       = "rules/releases/$prevRulesVer"
        previous        = $curEntry
      }
      $ActiveJsonAttempted = $true
      Write-FileAtomic $ActiveJsonFile ($utf8NoBom.GetBytes((($combo | ConvertTo-Json -Depth 4).Replace("`r`n", "`n") + "`n")))
    } else {
      $ActiveJsonAttempted = $true
      Remove-Item -LiteralPath $ActiveJsonFile -Force
      Write-Host "note: runtime $prevRtVer does not support combo-lock sync; using legacy pointer mode."
    }
    Commit-WindowsShim $verifiedBase
    $Committed = $true
    Write-Host "Rollback complete! Active combo: runtime=$prevRtVer, rules=$prevRulesVer"
    return
  } catch {
    if (-not $Committed) {
      $origErr = $_
      $rollbackErrs = @()
      $rollbackErrs += Restore-WindowsShimOnRollback $Base
      if ($ActiveJsonAttempted) {
        try {
          if ($HadPrevActiveJson -and $PrevActiveJsonBak -and (Test-Path -LiteralPath $PrevActiveJsonBak)) {
            Restore-FromBackup $PrevActiveJsonBak $ActiveJsonFile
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
    if ($StageEntryTmp -and (Test-Path -LiteralPath $StageEntryTmp)) { Remove-Item -LiteralPath $StageEntryTmp -Force -ErrorAction SilentlyContinue }
    if ($StageCmdTmp -and (Test-Path -LiteralPath $StageCmdTmp)) { Remove-Item -LiteralPath $StageCmdTmp -Force -ErrorAction SilentlyContinue }
    if (-not $KeepEntryBak -and $PrevEntryBak -and (Test-Path -LiteralPath $PrevEntryBak)) { Remove-Item -LiteralPath $PrevEntryBak -Force -ErrorAction SilentlyContinue }
    if (-not $KeepCmdBak -and $PrevCmdBak -and (Test-Path -LiteralPath $PrevCmdBak)) { Remove-Item -LiteralPath $PrevCmdBak -Force -ErrorAction SilentlyContinue }
    if (-not $KeepActiveJsonBak -and $PrevActiveJsonBak -and (Test-Path -LiteralPath $PrevActiveJsonBak)) { Remove-Item -LiteralPath $PrevActiveJsonBak -Force -ErrorAction SilentlyContinue }
    if (-not $KeepActiveBak -and $PrevActiveBak -and (Test-Path -LiteralPath $PrevActiveBak)) { Remove-Item -LiteralPath $PrevActiveBak -Force -ErrorAction SilentlyContinue }
    if (-not $KeepRulesStateBak -and $PrevRulesStateBak -and (Test-Path -LiteralPath $PrevRulesStateBak)) { Remove-Item -LiteralPath $PrevRulesStateBak -Force -ErrorAction SilentlyContinue }
    if ($pinnedXzhi) { $pinnedXzhi.Dispose() }
    if ($pinnedLauncher) { $pinnedLauncher.Dispose() }
    if ($LockStream) { $LockStream.Dispose() }
    if ($DlOwned -and $Dl -and (Test-Path -LiteralPath $Dl)) { Remove-Item -LiteralPath $Dl -Recurse -Force }
  }
}

Assert-NoReparseChain $Base @() "base" $true | Out-Null
$Dl = New-ExclusiveTempDir $env:TEMP "xzhi-dl-$Version-"
$DlOwned = $true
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
  Assert-NoReparseChain $ReleasesDir @() "runtime releases" $true | Out-Null
  Assert-NoReparseChain (Join-Path $RulesRoot "releases") @() "rules releases" $true | Out-Null
  New-Item -ItemType Directory -Path $ReleasesDir, $RulesRoot -Force | Out-Null
  Assert-NoReparseChain $ReleasesDir @() "runtime releases" | Out-Null
  Assert-NoReparseChain $RulesRoot @() "rules root" | Out-Null
  Assert-NoReparseChain (Join-Path $RulesRoot "releases") @() "rules releases" $true | Out-Null
  $StageRt = New-ExclusiveTempDir $ReleasesDir ".$Version.staging."
  $StageRtOwned = $true
  Expand-Archive -LiteralPath "$Dl\$RtPkg" -DestinationPath "$Dl\unpacked" -Force
  Copy-Item "$Dl\unpacked\xzhi-runtime-$Version-windows-amd64\*" -Destination $StageRt -Recurse -Force
  $StageManifest = Join-Path $StageRt "manifest.json"
  $m = Rewrite-Manifest $StageManifest $StageRt

  Write-Host "[4/5] Running doctor and rules dry-run before activation..."
  $StageLauncher = Join-Path $StageRt "bin\xzhi-launcher.exe"
  $StageXzhi = Join-Path $StageRt "bin\xzhi.exe"
  Test-RuntimeDoctor $StageRt $Version
  & $StageXzhi rules install --archive "$Dl\$RulesPkg" --sha256-file "$Dl\$RulesPkg.sha256" --root $RulesRoot --dry-run --json | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "rules dry-run failed: exit $LASTEXITCODE" }

  Write-Host "[5/5] Activating runtime ($Version) and rules pack v$RulesVersion..."
  $verifiedBase = Assert-NoReparseChain $Base @() "base"
  $lockToken = [System.Guid]::NewGuid().ToString("N")
  $LockStream = Open-InstallLock $verifiedBase $lockToken

  # Install rules without activating first; this drains any in-flight rules CLI on .state.lock.
  if ((Invoke-CleanLauncher $StageLauncher @("rules", "install", "--archive", "$Dl\$RulesPkg", "--sha256-file", "$Dl\$RulesPkg.sha256", "--root", $RulesRoot, "--apply", "--json") $lockToken) -ne 0) {
    throw "rules install failed"
  }

  # Pre-stage shim before mutating any pointer so unwritable bin/ fails cleanly with zero state change.
  Stage-WindowsShim $verifiedBase

  $bakId = [System.Guid]::NewGuid().ToString('N').Substring(0,8)
  $ai = Get-Item -LiteralPath $ActiveJsonFile -Force -ErrorAction SilentlyContinue
  if ($null -ne $ai) {
    if ($ai.PSIsContainer -or ($ai.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { throw "unsupported combo state at ${ActiveJsonFile} (expected regular file)" }
    $candActiveBak = Join-Path $verifiedBase ".active.json.bak.$bakId"
    Copy-FileNoOverwrite $ActiveJsonFile $candActiveBak
    $HadPrevActiveJson = $true
    $PrevActiveJsonBak = $candActiveBak
  }
  if (Test-Path -LiteralPath $activeFile) {
    $candRtBak = Join-Path $verifiedBase "runtime\.active-version.txt.bak.$bakId"
    Copy-FileNoOverwrite $activeFile $candRtBak
    $HadPrevActive = $true
    $PrevActiveBak = $candRtBak
  }
  if (Test-Path -LiteralPath $RulesStateFile) {
    $candRuBak = Join-Path $RulesRoot ".state.json.bak.$bakId"
    Copy-FileNoOverwrite $RulesStateFile $candRuBak
    $HadPrevRulesState = $true
    $PrevRulesStateBak = $candRuBak
  }

  if (Test-Path -LiteralPath $Opt) {
    $BakRt = Join-Path $ReleasesDir (".$Version.bak." + $bakId)
    Move-Item -LiteralPath $Opt -Destination $BakRt
  }
  Move-Item -LiteralPath $StageRt -Destination $Opt
  $MovedNew = $true
  $StageRt = ""
  $StageRtOwned = $false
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
  if (Test-SupportsComboLock $Launcher (Join-Path $Dl "combo-probe")) {
    $combo = [ordered]@{
      schema_version  = 1
      runtime_version = $Version
      rules_version   = $RulesVersion
      runtime_dir     = "runtime/releases/$Version"
      rules_dir       = "rules/releases/$RulesVersion"
    }
    $prevEntry = $null
    if ($HadPrevActiveJson) {
      $oldCombo = [XzhiWinSafeIO]::ReadAllTextNoFollow($PrevActiveJsonBak, 1048576) | ConvertFrom-Json -NoEnumerate
      $oldEntry = if ((Test-JsonObject $oldCombo) -and (Test-ValidSchemaVersion $oldCombo.schema_version)) { Valid-ComboEntry $oldCombo } else { $null }
      if ($oldEntry) {
        if ($oldEntry.runtime_dir -cne $combo.runtime_dir -or $oldEntry.rules_dir -cne $combo.rules_dir) {
          $prevEntry = $oldEntry
        } else {
          $prevEntry = Valid-ComboEntry $oldCombo.previous
        }
      }
    } elseif ($HadPrevActive -and $HadPrevRulesState) {
      $oldRtVer = [XzhiWinSafeIO]::ReadAllTextNoFollow($PrevActiveBak, 256).Trim()
      $oldRulesState = [XzhiWinSafeIO]::ReadAllTextNoFollow($PrevRulesStateBak, 1048576) | ConvertFrom-Json -NoEnumerate
      $oldRulesVer = if (Test-JsonObject $oldRulesState) { $oldRulesState.current } else { $null }
      if ((Test-ValidVersion $oldRtVer) -and (Test-ValidVersion $oldRulesVer)) {
        $prevEntry = Valid-ComboEntry ([pscustomobject]@{
          runtime_version = $oldRtVer
          rules_version   = $oldRulesVer
          runtime_dir     = "runtime/releases/$oldRtVer"
          rules_dir       = "rules/releases/$oldRulesVer"
        })
      }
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
  Commit-WindowsShim $verifiedBase
  $Committed = $true
  if ($BakRt -and (Test-Path -LiteralPath $BakRt)) { Remove-Item -LiteralPath $BakRt -Recurse -Force; $BakRt = "" }

  Write-Host ""
  Write-Host "Done! Add $Base\bin to your user PATH once, e.g. in PowerShell:"
  Write-Host "  `$env:PATH = `"$Base\bin;`$env:PATH`""
  Write-Host ""
  if (Test-SupportsSetupCmd $Launcher) {
    Write-Host "Next step (preview first, then apply):"
    Write-Host "  xzhi setup --repo . --dry-run"
    Write-Host "  xzhi setup --repo . --apply"
  } else {
    Write-Host "Next step (runtime $Version does not include 'xzhi setup'; verify runtime or use v$Version setup script):"
    Write-Host "  xzhi doctor"
    Write-Host "  # Preview repository init directly with the installed CLI:"
    Write-Host "  xzhi init --repo . --dry-run"
    Write-Host "  # Or use scripts/setup.ps1 from tag v$Version (matching runtime $Version)."
  }
  Write-Host ""
  Write-Host "Upgrade preview / rollback:"
  Write-Host "  pwsh -File scripts/install.ps1 -Check"
  Write-Host "  pwsh -File scripts/install.ps1 -Rollback"
} catch {
  if ($StageRtOwned -and $StageRt -and (Test-Path -LiteralPath $StageRt)) { Remove-Item -LiteralPath $StageRt -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not $Committed) {
    $origErr = $_
    $rollbackErrs = @()
    $rollbackErrs += Restore-WindowsShimOnRollback $Base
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
  if ($StageEntryTmp -and (Test-Path -LiteralPath $StageEntryTmp)) { Remove-Item -LiteralPath $StageEntryTmp -Force -ErrorAction SilentlyContinue }
  if ($StageCmdTmp -and (Test-Path -LiteralPath $StageCmdTmp)) { Remove-Item -LiteralPath $StageCmdTmp -Force -ErrorAction SilentlyContinue }
  if (-not $KeepEntryBak -and $PrevEntryBak -and (Test-Path -LiteralPath $PrevEntryBak)) { Remove-Item -LiteralPath $PrevEntryBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepCmdBak -and $PrevCmdBak -and (Test-Path -LiteralPath $PrevCmdBak)) { Remove-Item -LiteralPath $PrevCmdBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepActiveJsonBak -and $PrevActiveJsonBak -and (Test-Path -LiteralPath $PrevActiveJsonBak)) { Remove-Item -LiteralPath $PrevActiveJsonBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepActiveBak -and $PrevActiveBak -and (Test-Path -LiteralPath $PrevActiveBak)) { Remove-Item -LiteralPath $PrevActiveBak -Force -ErrorAction SilentlyContinue }
  if (-not $KeepRulesStateBak -and $PrevRulesStateBak -and (Test-Path -LiteralPath $PrevRulesStateBak)) { Remove-Item -LiteralPath $PrevRulesStateBak -Force -ErrorAction SilentlyContinue }
  if ($LockStream) { $LockStream.Dispose() }
  if ($DlOwned -and $Dl -and (Test-Path -LiteralPath $Dl)) { Remove-Item -LiteralPath $Dl -Recurse -Force }
}
