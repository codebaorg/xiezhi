package gitstate

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
)

func gitBin(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	return p
}

func runGit(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	base := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"TMPDIR=" + dir,
		"TEMP=" + dir,
		"TMP=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	}
	base = safeio.AppendEnvUnique(base, safeio.WindowsSystemEnv()...)
	cmd.Env = append(base, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

func initTempRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, nil, "init", "-b", "main")
	return dir
}

func TestReplaceRefIgnoredAndTypeTransitionExported(t *testing.T) {
	gb := gitBin(t)
	repo := initTempRepo(t)
	// Commit valid d.json and a symlink a.json (120000 via index so Windows runners without symlink privilege still test T transitions).
	_ = os.WriteFile(filepath.Join(repo, "d.json"), []byte(`{"ok":true}`+"\n"), 0o644)
	symTarget := filepath.Join(t.TempDir(), "sym-target")
	if err := os.WriteFile(symTarget, []byte("/nonexistent/target"), 0o644); err != nil {
		t.Fatal(err)
	}
	symOID := runGit(t, repo, nil, "hash-object", "-w", symTarget)
	runGit(t, repo, nil, "add", "d.json")
	runGit(t, repo, nil, "update-index", "--add", "--cacheinfo", "120000,"+symOID+",a.json")
	runGit(t, repo, nil, "commit", "-m", "chore: base")
	goodBlob := runGit(t, repo, nil, "rev-parse", "HEAD:d.json")

	// Stage broken d.json and install local replace ref pointing badBlob -> goodBlob!
	_ = os.WriteFile(filepath.Join(repo, "d.json"), []byte("{bad"), 0o644)
	runGit(t, repo, nil, "add", "d.json")
	badBlob := runGit(t, repo, nil, "rev-parse", ":d.json")
	runGit(t, repo, nil, "replace", badBlob, goodBlob)

	// Also change symlink a.json -> regular broken file (T transition, explicit 100644 so core.symlinks=false on Windows still transitions).
	_ = os.Remove(filepath.Join(repo, "a.json"))
	aPath := filepath.Join(repo, "a.json")
	_ = os.WriteFile(aPath, []byte("{bad_type_change"), 0o644)
	aOID := runGit(t, repo, nil, "hash-object", "-w", aPath)
	runGit(t, repo, nil, "update-index", "--add", "--cacheinfo", "100644,"+aOID+",a.json")

	snap, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, "")
	if err != nil {
		t.Fatalf("capture failed: %v", err)
	}
	defer snap.Cleanup()

	mat, err := snap.MaterializeIndexBlobs(context.Background(), executil.SystemRunner{}, ExportLimits{})
	if err != nil {
		t.Fatalf("materialize failed: %v", err)
	}
	defer mat.Cleanup()

	dBytes, err := mat.ReadFile("d.json", DefaultMaxBlobBytes, -1)
	if err != nil || string(dBytes) != "{bad" {
		t.Fatalf("replace ref bypassed! got %q err=%v", dBytes, err)
	}
	aBytes, err := mat.ReadFile("a.json", DefaultMaxBlobBytes, -1)
	if err != nil || string(aBytes) != "{bad_type_change" {
		t.Fatalf("symlink->regular T transition skipped! got %q err=%v", aBytes, err)
	}
}

func TestCaptureIndexUnbornAndCorruptHead(t *testing.T) {
	gb := gitBin(t)
	repo := initTempRepo(t)
	_ = os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("hi\n"), 0o644)
	runGit(t, repo, nil, "add", "hello.txt")

	snap, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, "")
	if err != nil {
		t.Fatalf("unborn capture failed: %v", err)
	}
	defer snap.Cleanup()
	if !snap.Unborn {
		t.Fatal("expected Unborn=true")
	}
	mat, err := snap.MaterializeIndexBlobs(context.Background(), executil.SystemRunner{}, ExportLimits{})
	if err != nil {
		t.Fatalf("materialize failed: %v", err)
	}
	defer mat.Cleanup()
	if len(mat.Files) != 1 {
		t.Fatalf("expected 1 materialized file, got %d", len(mat.Files))
	}

	_ = os.WriteFile(filepath.Join(repo, ".git", "HEAD"), []byte("not-a-valid-ref\n"), 0o644)
	if _, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, ""); err == nil {
		t.Fatal("expected error on corrupt HEAD")
	}
}

func TestParseRawDiffZStrictness(t *testing.T) {
	oid := strings.Repeat("a", 40)
	// Missing trailing NUL rejected.
	if _, _, err := ParseRawDiffZ([]byte(":000000 100644 "+oid+" "+oid+" A\x00a.txt"), 40); err == nil {
		t.Fatal("expected missing trailing NUL error")
	}
	// R without 3-digit score rejected.
	if _, _, err := ParseRawDiffZ([]byte(":100644 100644 "+oid+" "+oid+" R99\x00old\x00new\x00"), 40); err == nil {
		t.Fatal("expected invalid R score error")
	}
	// Valid R099 accepted; R+01 / R-00 rejected.
	entries, _, err := ParseRawDiffZ([]byte(":100644 100644 "+oid+" "+oid+" R099\x00old\x00new\x00"), 40)
	if err != nil || len(entries) != 1 || entries[0].Score != 99 {
		t.Fatalf("expected valid R099, got %+v err=%v", entries, err)
	}
	if _, _, err := ParseRawDiffZ([]byte(":100644 100644 "+oid+" "+oid+" R+01\x00old\x00new\x00"), 40); err == nil {
		t.Fatal("expected R+01 rejected")
	}
	if _, _, err := ParseRawDiffZ([]byte(":100644 100644 "+oid+" "+oid+" R-00\x00old\x00new\x00"), 40); err == nil {
		t.Fatal("expected R-00 rejected")
	}
}

func TestCaptureIndexPartialStagingWorktreeAndAltIndex(t *testing.T) {
	gb := gitBin(t)
	repo := initTempRepo(t)
	outside := filepath.Join(t.TempDir(), "outside-secret.txt")
	_ = os.WriteFile(outside, []byte("OUTSIDE_SECRET_DO_NOT_READ\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "app.txt"), []byte("clean\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "V1__init.sql"), []byte("SELECT 1;\n"), 0o644)
	runGit(t, repo, nil, "add", ".")
	runGit(t, repo, nil, "commit", "-m", "chore: init")

	// Direction 1: Staged BAD, worktree GOOD.
	_ = os.WriteFile(filepath.Join(repo, "app.txt"), []byte("BAD_STAGED_MARKER\n"), 0o644)
	runGit(t, repo, nil, "add", "app.txt")
	_ = os.WriteFile(filepath.Join(repo, "app.txt"), []byte("clean-in-worktree\n"), 0o644)
	runGit(t, repo, nil, "mv", "V1__init.sql", "moved_V1.sql")
	_ = os.Symlink(outside, filepath.Join(repo, "evil_link"))
	runGit(t, repo, nil, "add", "evil_link")

	snap, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, "")
	if err != nil {
		t.Fatalf("capture failed: %v", err)
	}
	defer snap.Cleanup()
	mat, err := snap.MaterializeIndexBlobs(context.Background(), executil.SystemRunner{}, ExportLimits{})
	if err != nil {
		t.Fatalf("materialize failed: %v", err)
	}
	defer mat.Cleanup()
	gotApp, err := mat.ReadFile("app.txt", DefaultMaxBlobBytes, -1)
	if err != nil || string(gotApp) != "BAD_STAGED_MARKER\n" {
		t.Fatalf("expected staged content, got %q err=%v", gotApp, err)
	}
	if _, err := os.Stat(filepath.Join(mat.Dir, "evil_link")); !os.IsNotExist(err) {
		t.Fatal("symlink must not be materialized")
	}
	// Source index mutation detected.
	_ = os.WriteFile(filepath.Join(repo, "extra.txt"), []byte("m\n"), 0o644)
	runGit(t, repo, nil, "add", "extra.txt")
	if err := snap.VerifyUnchanged(context.Background(), executil.SystemRunner{}); err == nil {
		t.Fatal("expected index mutation detected")
	}

	// Relative alternate index + linked worktree.
	altIdx := filepath.Join(t.TempDir(), "alt.idx")
	runGit(t, repo, []string{"GIT_INDEX_FILE=" + altIdx}, "read-tree", "HEAD")
	_ = os.WriteFile(filepath.Join(repo, "alt.txt"), []byte("from-alt\n"), 0o644)
	runGit(t, repo, []string{"GIT_INDEX_FILE=" + altIdx}, "add", "alt.txt")
	relAlt, _ := filepath.Rel(repo, altIdx)
	altSnap, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, relAlt)
	if err != nil {
		t.Fatalf("relative index override failed: %v", err)
	}
	defer altSnap.Cleanup()
	if len(altSnap.Entries) != 1 || altSnap.Entries[0].NewPath != "alt.txt" {
		t.Fatalf("unexpected alt entries: %+v", altSnap.Entries)
	}

	wt := filepath.Join(t.TempDir(), "wt")
	runGit(t, repo, nil, "worktree", "add", "-b", "feat", wt, "HEAD")
	_ = os.WriteFile(filepath.Join(wt, "wt.txt"), []byte("wt\n"), 0o644)
	runGit(t, wt, nil, "add", "wt.txt")
	wtSnap, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, wt, wt, "")
	if err != nil {
		t.Fatalf("linked worktree capture failed: %v", err)
	}
	defer wtSnap.Cleanup()
	if len(wtSnap.Entries) != 1 || wtSnap.Entries[0].NewPath != "wt.txt" {
		t.Fatalf("unexpected wt entries: %+v", wtSnap.Entries)
	}
}

func TestPrePushNonHEADAndBlankLineLimit(t *testing.T) {
	gb := gitBin(t)
	// 400 LF + trailing space = 401st unterminated line => must reject!
	if _, err := ParsePrePushStdin(strings.NewReader(strings.Repeat("\n", 400)+" "), "sha1"); err == nil {
		t.Fatal("expected 400 LF + trailing space rejected")
	}
	// 500 blank lines must hit MaxPrePushLines (400), NOT silent pass!
	if _, err := ParsePrePushStdin(strings.NewReader(strings.Repeat("\n", 500)), "sha1"); err == nil {
		t.Fatal("expected blank-line flood rejected")
	}
	repo := initTempRepo(t)
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("clean\n"), 0o644)
	runGit(t, repo, nil, "add", "f.txt")
	runGit(t, repo, nil, "commit", "-m", "feat: main")
	runGit(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("OTHER_CONTENT\n"), 0o644)
	runGit(t, repo, nil, "add", "f.txt")
	runGit(t, repo, nil, "commit", "-m", "feat: other")
	otherOID := runGit(t, repo, nil, "rev-parse", "HEAD")
	runGit(t, repo, nil, "checkout", "main")
	zero := strings.Repeat("0", 40)
	updates, err := ParsePrePushStdin(strings.NewReader("refs/heads/other "+otherOID+" refs/heads/other "+zero+"\n"), "sha1")
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolvePrePush(context.Background(), executil.SystemRunner{}, gb, repo, updates)
	if err != nil || resolved[0].MatchesHEAD {
		t.Fatalf("expected non-HEAD ref, got %+v err=%v", resolved, err)
	}
	insp, err := InspectRefOID(context.Background(), executil.SystemRunner{}, gb, repo, resolved[0], ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Cleanup()
	got, err := insp.ReadFile("f.txt", DefaultMaxBlobBytes, -1)
	if err != nil || string(got) != "OTHER_CONTENT\n" {
		t.Fatalf("expected non-HEAD OID content, got %q err=%v", got, err)
	}
}

func TestCaptureIndexRejectsSplitAndSparse(t *testing.T) {
	gb := gitBin(t)
	repo := initTempRepo(t)
	runGit(t, repo, nil, "config", "--local", "core.splitIndex", "true")
	_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte("1\n"), 0o644)
	runGit(t, repo, nil, "add", "a.txt")
	if _, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo, repo, ""); err == nil {
		t.Fatal("expected split-index rejected")
	}

	repo2 := initTempRepo(t)
	_ = os.WriteFile(filepath.Join(repo2, "a.txt"), []byte("1\n"), 0o644)
	runGit(t, repo2, nil, "add", "a.txt")
	runGit(t, repo2, nil, "commit", "-m", "chore: base")
	runGit(t, repo2, nil, "config", "--local", "core.sparseCheckout", "true")
	if _, err := CaptureIndexSnapshot(context.Background(), executil.SystemRunner{}, gb, repo2, repo2, ""); err == nil {
		t.Fatal("expected sparseCheckout rejected")
	}
}

func TestPrePushShallowAndStrictParsing(t *testing.T) {
	gb := gitBin(t)
	zero := strings.Repeat("0", 40)
	oid := strings.Repeat("a", 40)
	// (delete) with non-zero local OID rejected!
	if _, err := ParsePrePushStdin(strings.NewReader("(delete) "+oid+" refs/heads/old "+oid+"\n"), "sha1"); err == nil {
		t.Fatal("expected (delete) with non-zero OID rejected")
	}
	// Unknown object format rejected!
	if _, err := ParsePrePushStdin(strings.NewReader("refs/heads/a "+oid+" refs/heads/a "+zero+"\n"), "md5"); err == nil {
		t.Fatal("expected unknown object format rejected")
	}

	// Shallow clone detection!
	src := initTempRepo(t)
	_ = os.WriteFile(filepath.Join(src, "f.txt"), []byte("v1\n"), 0o644)
	runGit(t, src, nil, "add", "f.txt")
	runGit(t, src, nil, "commit", "-m", "feat: one")
	_ = os.WriteFile(filepath.Join(src, "f.txt"), []byte("v2\n"), 0o644)
	runGit(t, src, nil, "add", "f.txt")
	runGit(t, src, nil, "commit", "-m", "feat: two")

	shallowDir := filepath.Join(t.TempDir(), "shallow")
	runGit(t, t.TempDir(), nil, "clone", "--depth=1", "file://"+src, shallowDir)
	head := runGit(t, shallowDir, nil, "rev-parse", "HEAD")

	updates, err := ParsePrePushStdin(strings.NewReader("refs/heads/main "+head+" refs/heads/main "+zero+"\n"), "sha1")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ResolvePrePush(context.Background(), executil.SystemRunner{}, gb, shallowDir, updates)
	if err != nil {
		t.Fatal(err)
	}
	if !res[0].ShallowRepo || res[0].UncoveredReason != "shallow_repository" {
		t.Fatalf("expected shallow_repository UNCOVERED, got %+v", res[0])
	}
}

func TestValidateCommitMsgUnicodeScope(t *testing.T) {
	if err := ValidateCommitMsgContent([]byte("feat(交易): 支持批量导入\n")); err != nil {
		t.Fatalf("expected unicode scope accepted, got %v", err)
	}
	if err := ValidateCommitMsgContent([]byte("Merge branch 'a' into 'b'\n")); err != nil {
		t.Fatalf("merge commit failed: %v", err)
	}
	if err := ValidateCommitMsgContent([]byte("bad subject\n")); err == nil {
		t.Fatal("expected invalid subject error")
	}
}
