package safeio

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateStrictRelSlashPath(t *testing.T) {
	valid := []string{
		"pmd/ruleset.xml",
		"skills/my-skill/SKILL.md",
		"a/b/console.txt",
		"a/b/connect.xml",
		"file.with.dots.txt",
	}
	for _, p := range valid {
		if err := ValidateStrictRelSlashPath(p); err != nil {
			t.Errorf("ValidateStrictRelSlashPath(%q) unexpected err: %v", p, err)
		}
	}

	invalid := []string{
		"",
		"/abs/path",
		`a\b`,
		`\\server\share\a`,
		`\\.\pipe\x`,
		`\\?\C:\a`,
		"C:foo",
		"C:/foo",
		"a/../b",
		"a/./b",
		"a//b",
		"a/file:ads",
		"a/file:ads.txt",
		"a/trailing.",
		"a/trailing ",
		"a/CON",
		"a/con.txt",
		"PRN",
		"aux.xml",
		"NUL",
		"nul.tar.gz",
		"COM1",
		"com9.log",
		"LPT1",
		"lpt9.json",
		"COM¹",
		"com².txt",
		"LPT³",
		"lpt¹.log",
		"a/bad<name",
		"a/bad>name",
		`a/bad"name`,
		"a/bad|name",
		"a/bad?name",
		"a/bad*name",
		"CON. .",
		"a/bad\x00name",
		"a/bad\nname",
	}
	for _, p := range invalid {
		if err := ValidateStrictRelSlashPath(p); err == nil {
			t.Errorf("ValidateStrictRelSlashPath(%q) expected error, got nil", p)
		}
	}
}

func TestValidateWindowsAbsPath(t *testing.T) {
	valid := []string{
		`C:\`,
		`C:\Users\dev\rules`,
		`d:/work/app`,
	}
	for _, p := range valid {
		if err := ValidateWindowsAbsPath(p); err != nil {
			t.Errorf("ValidateWindowsAbsPath(%q) unexpected err: %v", p, err)
		}
	}

	invalid := []string{
		"",
		`C:relative`,
		`\root\relative`,
		`/unix/abs`,
		`\\server\share\dir`,
		`\\.\C:\dir`,
		`\\?\C:\dir`,
		`C:\dir\file:stream`,
		`C:\dir\trail.`,
		`C:\dir\trail `,
		`C:\dir\NUL.txt`,
		`C:\dir\COM¹.txt`,
		`C:\dir\bad?name`,
		`C:\dir\..\escape`,
		`C:\dir\.\cur`,
		`C:\dir\\double`,
	}
	for _, p := range invalid {
		if err := ValidateWindowsAbsPath(p); err == nil {
			t.Errorf("ValidateWindowsAbsPath(%q) expected error, got nil", p)
		}
	}
}

func TestExeAndJavaBinPaths(t *testing.T) {
	if got := exeNameForOS("java", "windows"); got != "java.exe" {
		t.Fatalf("got %q, want java.exe", got)
	}
	if got := exeNameForOS("mvn.cmd", "windows"); got != "mvn.cmd" {
		t.Fatalf("got %q, want mvn.cmd", got)
	}
	if got := exeNameForOS("xzhi.exe", "windows"); got != "xzhi.exe" {
		t.Fatalf("got %q, want xzhi.exe", got)
	}
	if got := exeNameForOS("java", "darwin"); got != "java" {
		t.Fatalf("got %q, want java", got)
	}
	wantJava := filepath.Join("/opt/jre", "bin", ExeName("java"))
	if got := JavaBinPath("/opt/jre"); got != wantJava {
		t.Fatalf("JavaBinPath got %q, want %q", got, wantJava)
	}
	if runtime.GOOS == "windows" && filepath.Base(wantJava) != "java.exe" {
		t.Fatalf("expected java.exe on windows, got %q", wantJava)
	}
}

func TestBatchSafety(t *testing.T) {
	if !IsBatchScript(`C:\tools\mvn.CMD`) || !IsBatchScript("pmd.bat") || IsBatchScript("mvn.exe") {
		t.Fatal("IsBatchScript mismatch")
	}
	if err := ValidateBatchArgs([]string{"-B", "-ntp", "-Drules=dependencyConvergence", `C:\repo\sub dir`}); err != nil {
		t.Fatalf("valid batch args rejected: %v", err)
	}
	bad := []string{
		"%PATH%",
		"!VAR!",
		`a"b`,
		"(a)",
		"a&whoami",
		"a|calc",
		"a<b",
		"a>b",
		"a^b",
		"a\nb",
		"a\rb",
		"a\x00b",
	}
	for _, arg := range bad {
		if err := ValidateBatchArgs([]string{arg}); err == nil {
			t.Errorf("ValidateBatchArgs(%q) expected error, got nil", arg)
		}
	}
}

func TestStripSingleCRLFAndEnvAndWithinRoot(t *testing.T) {
	if got := stripSingleCRLFForOS("abc\r\n", "windows"); got != "abc" {
		t.Fatalf("windows CRLF got %q", got)
	}
	if got := stripSingleCRLFForOS("abc\n", "windows"); got != "abc" {
		t.Fatalf("windows LF got %q", got)
	}
	if got := stripSingleCRLFForOS("abc\r\n\r\n", "windows"); got != "abc\r\n" {
		t.Fatalf("windows double CRLF must strip only once, got %q", got)
	}
	if got := stripSingleCRLFForOS("abc\r\n", "linux"); got != "abc\r" {
		t.Fatalf("unix must preserve trailing CR, got %q", got)
	}

	winEnv := appendEnvUniqueForOS([]string{"PATH=old", "Foo=1"}, []string{"path=new", "BAR=2"}, "windows")
	if len(winEnv) != 3 || winEnv[0] != "path=new" {
		t.Fatalf("windows case-insensitive dedup failed: %v", winEnv)
	}
	unixEnv := appendEnvUniqueForOS([]string{"PATH=old"}, []string{"path=new"}, "linux")
	if len(unixEnv) != 2 {
		t.Fatalf("unix case-sensitive env failed: %v", unixEnv)
	}

	if !isWithinRootForOS(`C:\Repo`, `c:\repo\sub\a.java`, "windows") {
		t.Fatal("expected windows case-insensitive containment")
	}
	if isWithinRootForOS(`C:\Repo`, `C:\Repo2\a.java`, "windows") {
		t.Fatal("prefix sibling must not match on windows")
	}
	if isWithinRootForOS(`C:\repo`, `C:\repo\..\outside`, "windows") {
		t.Fatal("dotdot traversal must not match on windows")
	}
	if !isWithinRootForOS(`C:\repo`, `c:\repo\sub\..\ok.java`, "windows") {
		t.Fatal("normalized in-root path must match on windows")
	}
	if isWithinRootForOS("/Repo", "/repo/sub", "linux") {
		t.Fatal("unix must remain case-sensitive")
	}
	if !isJavaExecutableBaseForOS("java", "linux") || isJavaExecutableBaseForOS("JAVA", "linux") {
		t.Fatal("unix java executable base must be exact lowercase")
	}
	if !isJavaExecutableBaseForOS("java.exe", "windows") || !isJavaExecutableBaseForOS("JAVA.EXE", "windows") || isJavaExecutableBaseForOS("java", "windows") {
		t.Fatal("windows java executable base must be case-insensitive java.exe")
	}
	for _, e := range WindowsSystemEnv() {
		if len(e) >= 5 && (e[:5] == "TEMP=" || e[:4] == "TMP=") {
			t.Fatalf("WindowsSystemEnv must not leak %q", e)
		}
		if len(e) >= 8 && e[:8] == "COMSPEC=" {
			t.Fatalf("WindowsSystemEnv must not leak %q", e)
		}
	}
	if FoldPathKey(`Skills\A\B.md`) != "skills/a/b.md" {
		t.Fatal("FoldPathKey mismatch")
	}
}
