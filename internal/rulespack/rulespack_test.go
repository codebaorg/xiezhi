//go:build unix

package rulespack

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/config"
)

func buildManifestBytes(t *testing.T, ver, minXzhi string, files map[string][]byte) []byte {
	t.Helper()
	entries := make([]FileEntry, 0, len(files))
	for rel, data := range files {
		entries = append(entries, FileEntry{
			Path:      rel,
			SHA256:    sha256Hex(data),
			SizeBytes: int64(len(data)),
		})
	}
	m := Manifest{
		SchemaVersion:  1,
		RulesVersion:   ver,
		MinXzhiVersion: minXzhi,
		Files:          entries,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func makePackDir(t *testing.T, ver, minXzhi string, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for rel, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mb := buildManifestBytes(t, ver, minXzhi, files)
	if err := os.WriteFile(filepath.Join(dir, ManifestFileName), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

type tarItem struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
	size     int64
}

func writeTarGz(t *testing.T, items []tarItem) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		sz := it.size
		if tf == tar.TypeReg && sz == 0 {
			sz = int64(len(it.body))
		}
		hdr := &tar.Header{
			Name:     it.name,
			Mode:     0o644,
			Typeflag: tf,
			Size:     sz,
			Linkname: it.linkname,
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(it.body) > 0 {
			if _, err := tw.Write(it.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "pack.tar.gz")
	if err := os.WriteFile(out, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return out, sha256Hex(buf.Bytes())
}

func makeValidArchive(t *testing.T, ver, minXzhi string, wrap bool, files map[string][]byte) (string, string) {
	t.Helper()
	prefix := ""
	var items []tarItem
	if wrap {
		prefix = "xzhi-rules-" + ver + "/"
		items = append(items, tarItem{name: prefix, typeflag: tar.TypeDir})
	}
	seenDirs := map[string]bool{}
	for rel, data := range files {
		d := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
		if d != "." && d != "" && !seenDirs[d] {
			seenDirs[d] = true
			items = append(items, tarItem{name: prefix + d + "/", typeflag: tar.TypeDir})
		}
		items = append(items, tarItem{name: prefix + rel, body: data})
	}
	mb := buildManifestBytes(t, ver, minXzhi, files)
	items = append(items, tarItem{name: prefix + ManifestFileName, body: mb})
	return writeTarGz(t, items)
}

func defaultRuleFiles(tag string) map[string][]byte {
	return map[string][]byte{
		RelPMDRuleset:     []byte("<ruleset name=\"" + tag + "\"/>\n"),
		RelFormatterXML:   []byte("<profiles version=\"21\"/>\n"),
		RelArchUnitConfig: []byte("{\"schema_version\":1,\"check_cycles\":true}\n"),
		RelAgentsBlock:    []byte("<!-- " + tag + " -->\n"),
	}
}

func TestVerifySuccessAndTamperCases(t *testing.T) {
	files := defaultRuleFiles("v1")
	dir := makePackDir(t, "2026.12.1", "0.2.0", files)

	pack, err := ResolveRulesPack(dir, "0.2.0-phase2")
	if err != nil {
		t.Fatalf("expected valid pack, got %v", err)
	}
	if pack.Manifest.RulesVersion != "2026.12.1" {
		t.Fatalf("unexpected version: %s", pack.Manifest.RulesVersion)
	}
	if pack.PMDRulesetPath() == "" || pack.FormatterXMLPath() == "" || pack.ArchUnitConfigPath() == "" || pack.AgentsBlockPath() == "" {
		t.Fatalf("expected resolved asset paths: %+v", pack)
	}

	// Incompatible min_xzhi_version.
	if _, err := ResolveRulesPack(dir, "0.1.9"); !errors.Is(err, ErrVersionIncompatible) {
		t.Fatalf("expected ErrVersionIncompatible, got %v", err)
	}

	// Expected SHA mismatch.
	if _, err := Verify(VerifyOptions{PackDir: dir, ExpectedSHA256: strings.Repeat("0", 64)}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Tampered file content.
	tampered := makePackDir(t, "2026.12.1", "0.2.0", files)
	if err := os.WriteFile(filepath.Join(tampered, RelPMDRuleset), []byte("<ruleset name=\"evil\"/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRulesPack(tampered, "0.2.0"); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected tamper ErrDigestMismatch, got %v", err)
	}

	// Symlink inside controlled dir rejected.
	symPack := makePackDir(t, "2026.12.1", "0.2.0", files)
	if err := os.Symlink("/etc/hosts", filepath.Join(symPack, "pmd", "evil-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRulesPack(symPack, "0.2.0"); !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for symlink inside pack, got %v", err)
	}

	// P0-1: Root-level symlink rejected by default Verify/ResolveRulesPack.
	rootSymPack := makePackDir(t, "2026.12.1", "0.2.0", files)
	if err := os.Symlink("/etc/hosts", filepath.Join(rootSymPack, "root-symlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRulesPack(rootSymPack, "0.2.0"); !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for root-level symlink, got %v", err)
	}

	// P0-1: Unlisted extra file inside controlled dir rejected by default Verify/ResolveRulesPack.
	extraPack := makePackDir(t, "2026.12.1", "0.2.0", files)
	if err := os.WriteFile(filepath.Join(extraPack, "pmd", "extra-unlisted.xml"), []byte("<ruleset/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRulesPack(extraPack, "0.2.0"); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("expected ErrPackInvalid for unlisted extra file, got %v", err)
	}

	// Arbitrary non-current symlink pack dir rejected.
	linkDir := filepath.Join(t.TempDir(), "not-current")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveRulesPack(linkDir, "0.2.0"); !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for arbitrary symlink pack dir, got %v", err)
	}

	// Missing manifest.
	empty := t.TempDir()
	if _, err := ResolveRulesPack(empty, "0.2.0"); !errors.Is(err, ErrManifestMissing) {
		t.Fatalf("expected ErrManifestMissing, got %v", err)
	}

	// BaseDir containment violation.
	base := t.TempDir()
	if _, err := Verify(VerifyOptions{PackDir: dir, BaseDir: base}); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("expected ErrUnsafePath for base-dir escape, got %v", err)
	}
}

func TestInstallListSwitchRollbackLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "rules")
	arch1, sha1 := makeValidArchive(t, "2026.12.1", "0.2.0", true, defaultRuleFiles("v1"))
	arch2, sha2 := makeValidArchive(t, "2026.12.2", "0.2.0", false, defaultRuleFiles("v2"))
	sha2File := filepath.Join(t.TempDir(), "v2.tar.gz.sha256")
	if err := os.WriteFile(sha2File, []byte(sha2+"  xzhi-rules-2026.12.2.tar.gz\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Default install is dry-run: zero writes under root.
	dr, err := Install(InstallOptions{ArchivePath: arch1, SHA256: sha1, Root: root, CurrentXzhiVersion: "0.2.0-phase2"})
	if err != nil {
		t.Fatalf("dry-run install failed: %v", err)
	}
	if !dr.DryRun || dr.Action != "preview" {
		t.Fatalf("expected dry-run preview, got %+v", dr)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run must not create root directory, statErr=%v", statErr)
	}

	// Explicit --activate --dry-run also writes nothing.
	dr2, err := Install(InstallOptions{ArchivePath: arch1, SHA256: sha1, Root: root, Activate: true, DryRun: true, CurrentXzhiVersion: "0.2.0"})
	if err != nil || !dr2.DryRun || !dr2.WouldActivate || dr2.Activated {
		t.Fatalf("unexpected activate+dry-run result: %+v err=%v", dr2, err)
	}
	if _, statErr := os.Lstat(root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("activate+dry-run must not create root, statErr=%v", statErr)
	}

	// Real install + activate v1.
	ins1, err := Install(InstallOptions{ArchivePath: arch1, SHA256: sha1, Root: root, Activate: true, CurrentXzhiVersion: "0.2.0"})
	if err != nil {
		t.Fatalf("install v1 failed: %v", err)
	}
	if ins1.DryRun || !ins1.Activated || ins1.Action != "installed" {
		t.Fatalf("unexpected ins1: %+v", ins1)
	}
	// P2-3: Installed release dir must be 0755 for shared /opt deployments.
	if fi, err := os.Stat(ins1.ReleaseDir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected release dir perm 0755, got %v err=%v", fi.Mode().Perm(), err)
	}

	// Idempotent reinstall of identical v1 succeeds.
	ins1Again, err := Install(InstallOptions{ArchivePath: arch1, SHA256: sha1, Root: root, Apply: true, CurrentXzhiVersion: "0.2.0"})
	if err != nil || !ins1Again.AlreadyInstalled || ins1Again.Action != "already_installed" {
		t.Fatalf("expected idempotent already_installed, got %+v err=%v", ins1Again, err)
	}

	// Conflicting archive with same version v1 is refused.
	archConflict, shaConflict := makeValidArchive(t, "2026.12.1", "0.2.0", true, defaultRuleFiles("v1-tampered"))
	if _, err := Install(InstallOptions{ArchivePath: archConflict, SHA256: shaConflict, Root: root, Apply: true, CurrentXzhiVersion: "0.2.0"}); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}

	// Install flat archive v2 using --sha256-file (without activating yet).
	ins2, err := Install(InstallOptions{ArchivePath: arch2, SHA256File: sha2File, Root: root, Apply: true, CurrentXzhiVersion: "0.2.0"})
	if err != nil || ins2.Activated || ins2.RulesVersion != "2026.12.2" {
		t.Fatalf("unexpected ins2: %+v err=%v", ins2, err)
	}

	// List shows both versions with current=v1.
	lst, err := List(ListOptions{Root: root})
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if lst.CurrentVersion != "2026.12.1" || len(lst.Versions) != 2 {
		t.Fatalf("unexpected list: %+v", lst)
	}

	// Dry-run switch does not change current.
	swDry, err := Switch(SwitchOptions{Root: root, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0", DryRun: true})
	if err != nil || !swDry.DryRun || swDry.Action != "preview_switch" {
		t.Fatalf("unexpected dry-run switch: %+v err=%v", swDry, err)
	}
	lst, _ = List(ListOptions{Root: root})
	if lst.CurrentVersion != "2026.12.1" {
		t.Fatalf("dry-run switch must not mutate current, got %s", lst.CurrentVersion)
	}

	// Real switch v1 -> v2.
	sw, err := Switch(SwitchOptions{Root: root, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"})
	if err != nil || sw.Version != "2026.12.2" || sw.PreviousVersion != "2026.12.1" {
		t.Fatalf("unexpected switch: %+v err=%v", sw, err)
	}
	// Switching v2 -> v2 again must preserve .previous = v1.
	if _, err := Switch(SwitchOptions{Root: root, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"}); err != nil {
		t.Fatalf("re-switch v2 failed: %v", err)
	}
	// Verify via <root>/current symlink with base-dir.
	curPack, err := Verify(VerifyOptions{PackDir: filepath.Join(root, CurrentLinkName), BaseDir: root, CurrentXzhiVersion: "0.2.0"})
	if err != nil || curPack.Manifest.RulesVersion != "2026.12.2" {
		t.Fatalf("verify current failed: %+v err=%v", curPack, err)
	}

	// Rollback returns to v1.
	rb, err := Rollback(RollbackOptions{Root: root, CurrentXzhiVersion: "0.2.0"})
	if err != nil || rb.Version != "2026.12.1" || rb.PreviousVersion != "2026.12.2" {
		t.Fatalf("unexpected rollback: %+v err=%v", rb, err)
	}

	// Tampering v2 blocks switching back to v2 without altering current.
	if err := os.WriteFile(filepath.Join(root, ReleasesDirName, "2026.12.2", RelPMDRuleset), []byte("corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Switch(SwitchOptions{Root: root, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch when switching to tampered release, got %v", err)
	}
	lst, _ = List(ListOptions{Root: root})
	if lst.CurrentVersion != "2026.12.1" {
		t.Fatalf("failed switch must keep current at 2026.12.1, got %s", lst.CurrentVersion)
	}
}

func TestInstallRejectsTarSlipAndBadArchiveSHA(t *testing.T) {
	files := defaultRuleFiles("v1")
	mb := buildManifestBytes(t, "2026.12.1", "0.2.0", files)

	cases := []struct {
		name    string
		items   []tarItem
		wantErr error
	}{
		{
			name:    "dotdot traversal",
			items:   []tarItem{{name: "pkg/../evil.txt", body: []byte("x")}},
			wantErr: ErrUnsafePath,
		},
		{
			name:    "absolute path",
			items:   []tarItem{{name: "/etc/evil.txt", body: []byte("x")}},
			wantErr: ErrUnsafePath,
		},
		{
			name:    "backslash path",
			items:   []tarItem{{name: "pmd\\ruleset.xml", body: []byte("x")}},
			wantErr: ErrUnsafePath,
		},
		{
			name:    "symlink entry",
			items:   []tarItem{{name: "pmd/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
			wantErr: ErrSymlinkForbidden,
		},
		{
			name:    "hardlink entry",
			items:   []tarItem{{name: "pmd/hlink", typeflag: tar.TypeLink, linkname: "other"}},
			wantErr: ErrSymlinkForbidden,
		},
		{
			name:    "fifo entry",
			items:   []tarItem{{name: "pmd/pipe", typeflag: tar.TypeFifo}},
			wantErr: ErrArchiveInvalid,
		},
		{
			name: "duplicate file entry",
			items: []tarItem{
				{name: ManifestFileName, body: mb},
				{name: ManifestFileName, body: mb},
			},
			wantErr: ErrArchiveInvalid,
		},
		{
			name: "unlisted extra file",
			items: []tarItem{
				{name: ManifestFileName, body: mb},
				{name: RelPMDRuleset, body: files[RelPMDRuleset]},
				{name: RelFormatterXML, body: files[RelFormatterXML]},
				{name: RelArchUnitConfig, body: files[RelArchUnitConfig]},
				{name: RelAgentsBlock, body: files[RelAgentsBlock]},
				{name: "extra/sneaky.txt", body: []byte("sneaky")},
			},
			wantErr: ErrPackInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			arch, sha := writeTarGz(t, tc.items)
			root := filepath.Join(t.TempDir(), "rules")
			_, err := Install(InstallOptions{ArchivePath: arch, SHA256: sha, Root: root, Activate: true, CurrentXzhiVersion: "0.2.0"})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("case %s: expected %v, got %v", tc.name, tc.wantErr, err)
			}
		})
	}

	// Archive SHA-256 mismatch rejected before extraction.
	arch, _ := makeValidArchive(t, "2026.12.1", "0.2.0", true, files)
	root := filepath.Join(t.TempDir(), "rules")
	if _, err := Install(InstallOptions{ArchivePath: arch, SHA256: strings.Repeat("a", 64), Root: root, Activate: true, CurrentXzhiVersion: "0.2.0"}); !errors.Is(err, ErrArchiveSHA256) {
		t.Fatalf("expected ErrArchiveSHA256, got %v", err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mismatched archive SHA must not touch root")
	}

	// Incompatible min_xzhi_version rejected before switching.
	archFuture, shaFuture := makeValidArchive(t, "2099.1.0", "9.9.9", true, files)
	if _, err := Install(InstallOptions{ArchivePath: archFuture, SHA256: shaFuture, Root: root, Activate: true, CurrentXzhiVersion: "0.2.0"}); !errors.Is(err, ErrVersionIncompatible) {
		t.Fatalf("expected ErrVersionIncompatible, got %v", err)
	}
}

func TestInstallRejectsEscapingCurrentSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, CurrentLinkName)); err != nil {
		t.Fatal(err)
	}
	if _, err := List(ListOptions{Root: root}); !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for escaping current symlink, got %v", err)
	}
	if _, err := Verify(VerifyOptions{PackDir: filepath.Join(root, CurrentLinkName), BaseDir: root}); !errors.Is(err, ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for Verify escaping current symlink, got %v", err)
	}
}

func TestOverlayRulesRedlines(t *testing.T) {
	base := config.RulesConfig{
		Gitleaks:  "block",
		Fastcheck: "warn",
		CommitMsg: "block",
		PMD:       "warn",
		Spotless:  "warn",
		Archunit:  "warn",
		Enforcer:  "warn",
	}

	// Tightening warn -> block and inheriting empty fields succeeds.
	merged, err := OverlayRules(base, config.RulesConfig{PMD: "block"}, []string{"commit_msg"})
	if err != nil {
		t.Fatalf("expected valid overlay, got %v", err)
	}
	if merged.PMD != "block" || merged.Gitleaks != "block" || merged.CommitMsg != "block" {
		t.Fatalf("unexpected merged rules: %+v", merged)
	}

	// Downgrading gitleaks is always forbidden.
	if _, err := OverlayRules(base, config.RulesConfig{Gitleaks: "warn"}, nil); !errors.Is(err, ErrOverlayProtected) {
		t.Fatalf("expected ErrOverlayProtected for gitleaks downgrade, got %v", err)
	}
	// Downgrading custom protected redline is forbidden.
	if _, err := OverlayRules(base, config.RulesConfig{CommitMsg: "warn"}, []string{"commit_msg"}); !errors.Is(err, ErrOverlayProtected) {
		t.Fatalf("expected ErrOverlayProtected for commit_msg downgrade, got %v", err)
	}
	// Invalid level rejected.
	if _, err := OverlayRules(base, config.RulesConfig{PMD: "ignore"}, nil); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("expected ErrPackInvalid for invalid level, got %v", err)
	}

	// P1-2: Zero-value base + empty overlay defaults gitleaks and commit_msg to block.
	defMerged, err := OverlayRules(config.RulesConfig{}, config.RulesConfig{}, nil)
	if err != nil {
		t.Fatalf("expected zero-value overlay to succeed with safe defaults, got %v", err)
	}
	if defMerged.Gitleaks != "block" || defMerged.CommitMsg != "block" {
		t.Fatalf("expected gitleaks=block and commit_msg=block, got %+v", defMerged)
	}

	// P1-2: Base with gitleaks off or warn is rejected even with empty overlay.
	for _, bad := range []string{"off", "warn"} {
		if _, err := OverlayRules(config.RulesConfig{Gitleaks: bad}, config.RulesConfig{}, nil); !errors.Is(err, ErrOverlayProtected) {
			t.Fatalf("expected ErrOverlayProtected for base gitleaks=%s, got %v", bad, err)
		}
	}
}
