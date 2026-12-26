package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseApplyPatchStrictAdjacencyAndEnvelopes(t *testing.T) {
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: src/New.java",
		"+*** Delete File: FAKE_IN_BODY.java",
		"*** Update File: src/Old.java",
		"*** Move to: src/Moved.java",
		"@@",
		"+class Moved {}",
		"*** Delete File: src/Gone.java",
		"*** End Patch",
	}, "\n")
	targets, ok, reason := ParseApplyPatch(patch)
	if !ok || reason != "" || len(targets) != 3 {
		t.Fatalf("expected 3 valid targets, got ok=%v reason=%q targets=%+v", ok, reason, targets)
	}

	delayed := strings.Join([]string{
		"*** Begin Patch",
		"*** Update File: src/Old.java",
		"@@",
		"*** Move to: src/Moved.java",
		"*** End Patch",
	}, "\n")
	if _, ok, _ := ParseApplyPatch(delayed); ok {
		t.Fatal("expected delayed Move to after @@ to be incomplete")
	}

	var sb strings.Builder
	sb.WriteString("*** Begin Patch\n")
	for i := 0; i < MaxPatchTargets; i++ {
		sb.WriteString("*** Add File: f" + string(rune('a'+(i%26))) + strings.Repeat("x", i/26) + ".txt\n")
	}
	sb.WriteString("*** End Patch\n")
	if tgs, ok, r := ParseApplyPatch(sb.String()); !ok || len(tgs) != MaxPatchTargets {
		t.Fatalf("expected exactly %d targets to succeed, got ok=%v len=%d reason=%q", MaxPatchTargets, ok, len(tgs), r)
	}

	multi := "*** Begin Patch\n*** Add File: a\n*** End Patch\n*** Begin Patch\n*** Add File: b\n*** End Patch"
	if _, ok, _ := ParseApplyPatch(multi); ok {
		t.Fatal("expected multiple envelopes to be incomplete")
	}
}

func TestParseEventNestedDuplicatesAndTypes(t *testing.T) {
	repo := t.TempDir()
	repoJSONBytes, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	repoJSON := string(repoJSONBytes)
	dup := `{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":` + repoJSON + `,"tool_input":{"file_path":"bad.json","file_path":"good.json"}}`
	if _, err := ParseEvent(strings.NewReader(dup), "claude", "post-tool", repo); err == nil {
		t.Fatal("expected duplicate nested file_path rejected")
	}
	badBool := `{"hook_event_name":"Stop","stop_hook_active":"true"}`
	if _, err := ParseEvent(strings.NewReader(badBool), "codex", "stop", repo); err == nil {
		t.Fatal("expected string stop_hook_active rejected")
	}
	dotdot := `{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":` + repoJSON + `,"tool_input":{"file_path":"sub/../a.txt"}}`
	ev, err := ParseEvent(strings.NewReader(dotdot), "claude", "post-tool", repo)
	if err != nil || !ev.FileTargets[0].Escapes {
		t.Fatalf("expected raw .. rejected as escape, got %+v err=%v", ev, err)
	}
	// Missing cwd on Stop MUST be uncertain_attribution (C4 P1!).
	noCWD := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`
	evStop, err := ParseEvent(strings.NewReader(noCWD), "claude", "stop", repo)
	if err != nil || evStop.AttributionCertain || evStop.UncertainReason != "missing_cwd" {
		t.Fatalf("expected missing cwd on Stop to be uncertain (missing_cwd), got %+v err=%v", evStop, err)
	}
}

func TestStopOutputDefaultZeroContinuation(t *testing.T) {
	clean := EncodeStopDefault(nil, 50)
	if string(clean) != "{}\n" {
		t.Fatalf("expected clean Stop to emit {}, got %q", clean)
	}
	msg := EncodeStopDefault([]string{"[ERROR] issue found"}, 50)
	var m map[string]any
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if _, hasDec := m["decision"]; hasDec {
		t.Fatalf("default Stop must NOT emit decision: %s", msg)
	}
	if _, hasCtx := m["additionalContext"]; hasCtx {
		t.Fatalf("default Stop must NOT emit additionalContext: %s", msg)
	}
}

func TestPostToolUseCWDValidationBothClients(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	extChild := filepath.Join(outside, "a", "b")
	if err := os.MkdirAll(extChild, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extChild, filepath.Join(repo, ".git", "link")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows: %v", err)
		}
		t.Fatal(err)
	}

	dotDotCases := map[string]string{
		"abs_link_dotdot":    filepath.Join(repo, ".git", "link") + "/../..",
		"abs_link_parent":    filepath.Join(repo, ".git", "link") + "/..",
		"rel_link_dotdot":    ".git/link/../..",
		"rel_missing_dotdot": "never/..",
		"abs_missing_dotdot": filepath.Join(repo, "never") + "/..",
		"backslash_dotdot":   `sub\..\..`,
	}
	otherCases := map[string]struct {
		cwd    string
		reason string
	}{
		"missing_dir":             {filepath.Join(repo, "never"), "cwd_not_existing_dir"},
		"rel_missing_dir":         {"never", "cwd_not_existing_dir"},
		"file_not_dir":            {filepath.Join(repo, "bad.json"), "cwd_not_existing_dir"},
		"escape_symlink":          {filepath.Join(repo, ".git", "link"), "cwd_outside_repo"},
		"escape_relative_symlink": {".git/link", "cwd_outside_repo"},
		"outside_abs":             {outside, "cwd_outside_repo"},
	}

	for _, client := range []string{"claude", "codex"} {
		build := func(cwd string) string {
			var payload map[string]any
			if client == "claude" {
				payload = map[string]any{
					"hook_event_name": "PostToolUse",
					"tool_name":       "Edit",
					"cwd":             cwd,
					"tool_input":      map[string]any{"file_path": "bad.json"},
				}
			} else {
				patch := "*** Begin Patch\n*** Update File: bad.json\n@@\n+x\n*** End Patch\n"
				payload = map[string]any{
					"hook_event_name": "PostToolUse",
					"tool_name":       "apply_patch",
					"cwd":             cwd,
					"tool_input":      map[string]any{"command": patch},
				}
			}
			b, _ := json.Marshal(payload)
			return string(b)
		}
		checkEvent := func(name, cwd, wantReason string) {
			t.Helper()
			ev, err := ParseEvent(strings.NewReader(build(cwd)), client, "post-tool", repo)
			if err != nil {
				t.Fatalf("%s/%s: unexpected err %v", client, name, err)
			}
			if ev.AttributionCertain || ev.UncertainReason != wantReason {
				t.Fatalf("%s/%s cwd=%q: expected uncertain %q, got %+v", client, name, cwd, wantReason, ev)
			}
			if len(ev.FileTargets) != 0 {
				t.Fatalf("%s/%s cwd=%q: must not parse relative targets on early uncertain exit, got %+v", client, name, cwd, ev.FileTargets)
			}
		}
		for name, cwd := range dotDotCases {
			checkEvent(name, cwd, "cwd_contains_parent_ref")
		}
		for name, tc := range otherCases {
			checkEvent(name, tc.cwd, tc.reason)
		}
	}
}
