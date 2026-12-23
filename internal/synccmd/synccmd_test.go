//go:build unix

package synccmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v (%s)", err, out)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func writeTestFile(t *testing.T, base, rel, content string, perm os.FileMode) {
	t.Helper()
	full := filepath.Join(base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, base, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(base, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func testFileExists(base, rel string) bool {
	_, err := os.Lstat(filepath.Join(base, filepath.FromSlash(rel)))
	return err == nil
}

func buildTestManifest(t *testing.T, srcDir, version string, relPaths []string) {
	t.Helper()
	type ent struct {
		Path      string `json:"path"`
		SHA256    string `json:"sha256"`
		SizeBytes int64  `json:"size_bytes"`
	}
	var files []ent
	for _, rel := range relPaths {
		data, err := os.ReadFile(filepath.Join(srcDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("manifest read %s: %v", rel, err)
		}
		files = append(files, ent{
			Path:      rel,
			SHA256:    sha256Hex(data),
			SizeBytes: int64(len(data)),
		})
	}
	m := map[string]any{
		"schema_version":   1,
		"rules_version":    version,
		"min_xzhi_version": "0.2.0",
		"files":            files,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, srcDir, "rules-manifest.json", string(append(b, '\n')), 0o644)
}

func newBaseRulesSource(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	real, err := filepath.EvalSymlinks(src)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, real, "sync/AGENTS.block.md", "<!-- xzhi-rules:enterprise-default -->\n## Rules\n- Zero intrusion.\n", 0o644)
	writeTestFile(t, real, "skills/README.md", "# Skills\n", 0o644)
	writeTestFile(t, real, "mcp/catalog.json", "{\n  \"schema_version\": 1,\n  \"servers\": []\n}\n", 0o644)
	return real
}

func newRichRulesSource(t *testing.T, version string, blockText string) string {
	t.Helper()
	src := newBaseRulesSource(t)
	writeTestFile(t, src, "sync/AGENTS.block.md", blockText, 0o644)
	writeTestFile(t, src, "skills/java-review/meta.json", `{
  "schema_version": 1,
  "id": "java-review",
  "owner": "platform-team",
  "version": "1.0.0",
  "clients": ["claude", "codex"],
  "risk_level": "low",
  "allow_scripts": false
}
`, 0o644)
	writeTestFile(t, src, "skills/java-review/SKILL.md", "# Java Review\nCheck DDD boundaries.\n", 0o644)
	writeTestFile(t, src, "skills/java-review/references/checklist.md", "- No cyclic deps\n", 0o644)
	writeTestFile(t, src, "skills/codex-only/meta.json", `{
  "schema_version": 1,
  "id": "codex-only",
  "owner": "platform-team",
  "version": "1.0.0",
  "clients": ["codex"],
  "risk_level": "low"
}
`, 0o644)
	writeTestFile(t, src, "skills/codex-only/SKILL.md", "# Codex Only\n", 0o644)
	writeTestFile(t, src, "mcp/catalog.json", `{
  "schema_version": 1,
  "servers": [
    {
      "id": "ddl-readonly",
      "read_only": true,
      "transport": "streamable-http",
      "url": "https://mcp.internal.example.com/ddl",
      "headers": {
        "Authorization": "Bearer ${DDL_MCP_TOKEN}"
      }
    },
    {
      "id": "knowledge-ro",
      "read_only": true,
      "transport": "stdio",
      "command": "knowledge-mcp",
      "args": ["--readonly"],
      "env": {
        "KNOWLEDGE_TOKEN": "${KNOWLEDGE_TOKEN}"
      },
      "clients": ["claude", "codex"]
    }
  ]
}
`, 0o644)
	buildTestManifest(t, src, version, []string{
		"sync/AGENTS.block.md",
		"skills/README.md",
		"skills/java-review/meta.json",
		"skills/java-review/SKILL.md",
		"skills/java-review/references/checklist.md",
		"skills/codex-only/meta.json",
		"skills/codex-only/SKILL.md",
		"mcp/catalog.json",
	})
	return src
}

func TestFullLifecycleAndPreservation(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newRichRulesSource(t, "2026.12.1", "<!-- xzhi-rules:enterprise-default -->\n## Rules v1\n- Never add governance plugins.\n")

	// Pre-existing manual content across managed targets AND protected files.
	manualAgentsBefore := "# Project Title\n\nManual intro.\n"
	manualAgentsAfter := "\n## Local Team Notes\nKeep me byte-exact.\n"
	manualAgents := manualAgentsBefore + manualAgentsAfter
	writeTestFile(t, repo, "AGENTS.md", manualAgents, 0o644)
	writeTestFile(t, repo, "AGENTS.override.md", "# Override\n", 0o644)
	writeTestFile(t, repo, "CLAUDE.md", "# Claude Local\nLocal note.\n", 0o644)
	writeTestFile(t, repo, ".claude/skills/my-custom/SKILL.md", "# Manual Skill\n", 0o644)
	writeTestFile(t, repo, ".mcp.json", "{\n  \"mcpServers\": {\n    \"user-tool\": {\n      \"type\": \"stdio\",\n      \"command\": \"user-cmd\"\n    }\n  }\n}\n", 0o644)
	manualTOML := "[projects.\"" + repo + "\"]\ntrust_level = \"trusted\"\n\n[mcp_servers.user-codex]\nurl = \"https://user.example.com/mcp\"\n"
	writeTestFile(t, repo, ".codex/config.toml", manualTOML, 0o644)
	hooksJSON := "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"xzhi check --stage=stop --client=codex\"}]}]}}\n"
	writeTestFile(t, repo, ".codex/hooks.json", hooksJSON, 0o644)
	settingsJSON := "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"xzhi check --stage=stop --client=claude\"}]}]}}\n"
	writeTestFile(t, repo, ".claude/settings.json", settingsJSON, 0o644)

	// 1. Dry-run writes nothing.
	res := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeDryRun})
	if res.ExitCode != 0 || res.Status != "ok" {
		t.Fatalf("dry-run failed: %+v", res)
	}
	if !res.ManifestVerified || res.SourceVersion != "2026.12.1" {
		t.Fatalf("expected manifest_verified=true version=2026.12.1, got %+v", res)
	}
	if res.SkillsCount != 2 || res.MCPServersCount != 2 {
		t.Fatalf("unexpected counts: skills=%d mcp=%d", res.SkillsCount, res.MCPServersCount)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), "AGENTS.override.md") {
		t.Fatalf("expected AGENTS.override.md note, got %v", res.Notes)
	}
	if readTestFile(t, repo, "AGENTS.md") != manualAgents {
		t.Fatal("dry-run must not modify AGENTS.md")
	}
	if testFileExists(repo, ".claude/skills/java-review/SKILL.md") {
		t.Fatal("dry-run must not create skill files")
	}

	// 2. Apply.
	res = Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 0 || res.Status != "ok" || !res.Changed {
		t.Fatalf("apply failed: %+v", res)
	}
	if len(res.Backups) == 0 {
		t.Fatal("expected backups for pre-existing modified files")
	}

	// Verify AGENTS.md preserved manual text and has meta + body.
	gotAgents := readTestFile(t, repo, "AGENTS.md")
	if !strings.HasPrefix(gotAgents, manualAgents) || !strings.Contains(gotAgents, "source_version=2026.12.1") || !strings.Contains(gotAgents, "Rules v1") {
		t.Fatalf("unexpected AGENTS.md: %q", gotAgents)
	}
	// Verify CLAUDE.md is a thin @AGENTS.md bridge (no full AGENTS body copy).
	gotClaude := readTestFile(t, repo, "CLAUDE.md")
	if !strings.Contains(gotClaude, "@AGENTS.md") || strings.Contains(gotClaude, "Rules v1") || !strings.HasPrefix(gotClaude, "# Claude Local\nLocal note.\n") {
		t.Fatalf("unexpected CLAUDE.md: %q", gotClaude)
	}
	// Verify skills routing.
	if !testFileExists(repo, ".claude/skills/java-review/SKILL.md") || !testFileExists(repo, ".codex/skills/java-review/SKILL.md") {
		t.Fatal("java-review skill should be synced to both clients")
	}
	if testFileExists(repo, ".claude/skills/codex-only") {
		t.Fatal("codex-only skill must NOT be synced to claude")
	}
	if !testFileExists(repo, ".codex/skills/codex-only/SKILL.md") {
		t.Fatal("codex-only skill should be synced to codex")
	}
	// Verify MCP merging preserves manual entries.
	gotMCP := readTestFile(t, repo, ".mcp.json")
	if !strings.Contains(gotMCP, `"user-tool"`) || !strings.Contains(gotMCP, `"ddl-readonly"`) || !strings.Contains(gotMCP, `"knowledge-ro"`) || !strings.Contains(gotMCP, "${DDL_MCP_TOKEN}") {
		t.Fatalf("unexpected .mcp.json: %s", gotMCP)
	}
	gotTOML := readTestFile(t, repo, ".codex/config.toml")
	if !strings.HasPrefix(gotTOML, manualTOML) || !strings.Contains(gotTOML, "[mcp_servers.ddl-readonly]") || !strings.Contains(gotTOML, "# xzhi:mcp:begin") || strings.Contains(gotTOML, "-->") {
		t.Fatalf("unexpected .codex/config.toml: %s", gotTOML)
	}
	// Protected files MUST remain byte-identical.
	if readTestFile(t, repo, ".codex/hooks.json") != hooksJSON {
		t.Fatal(".codex/hooks.json must NEVER be modified")
	}
	if readTestFile(t, repo, ".claude/settings.json") != settingsJSON {
		t.Fatal(".claude/settings.json must NEVER be modified")
	}
	if readTestFile(t, repo, "AGENTS.override.md") != "# Override\n" {
		t.Fatal("AGENTS.override.md must NEVER be modified")
	}

	// 3. Idempotent second apply.
	res2 := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if res2.ExitCode != 0 || res2.Status != "ok" || res2.Changed || !res2.Consistent {
		t.Fatalf("second apply should be idempotent (changed=false): %+v", res2)
	}

	// 4. Check clean -> 0.
	chk := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeCheck})
	if chk.ExitCode != 0 || chk.Status != "ok" || !chk.Consistent {
		t.Fatalf("check expected ok/0, got %+v", chk)
	}

	// 5. Tamper AGENTS.md controlled block -> check=1, apply=2 (refuse overwrite).
	tampered := strings.Replace(gotAgents, "Rules v1", "Rules TAMPERED", 1)
	writeTestFile(t, repo, "AGENTS.md", tampered, 0o644)
	chk = Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeCheck})
	if chk.ExitCode != 1 || chk.Status != "drift" {
		t.Fatalf("tampered check expected drift/1, got %+v", chk)
	}
	appErr := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if appErr.ExitCode != 2 || appErr.Status != "error" || len(appErr.Conflicts) == 0 {
		t.Fatalf("tampered apply expected error/2 with conflict, got %+v", appErr)
	}
	if readTestFile(t, repo, "AGENTS.md") != tampered {
		t.Fatal("conflicting apply must not overwrite AGENTS.md")
	}

	// Restore clean block before upgrade test.
	writeTestFile(t, repo, "AGENTS.md", gotAgents, 0o644)

	// 6. Clean rules pack upgrade v1 -> v2 succeeds smoothly.
	srcV2 := newRichRulesSource(t, "2026.12.2", "<!-- xzhi-rules:enterprise-default -->\n## Rules v2\n- Updated convention.\n")
	chkUp := Run(ctx, Options{Repo: repo, Source: srcV2, Client: ClientAll, Mode: ModeCheck})
	if chkUp.ExitCode != 1 || chkUp.Status != "drift" {
		t.Fatalf("upgrade check expected drift/1, got %+v", chkUp)
	}
	appUp := Run(ctx, Options{Repo: repo, Source: srcV2, Client: ClientAll, Mode: ModeApply})
	if appUp.ExitCode != 0 || appUp.Status != "ok" || !appUp.Changed {
		t.Fatalf("upgrade apply expected ok/0 changed=true, got %+v", appUp)
	}
	if !strings.Contains(readTestFile(t, repo, "AGENTS.md"), "Rules v2") {
		t.Fatal("AGENTS.md should be upgraded to v2")
	}

	// 7. Uninstall removes only managed content, preserving manual content byte-for-byte.
	un := Run(ctx, Options{Repo: repo, Source: srcV2, Client: ClientAll, Mode: ModeUninstall})
	if un.ExitCode != 0 || un.Status != "ok" {
		t.Fatalf("uninstall failed: %+v", un)
	}
	if readTestFile(t, repo, "AGENTS.md") != manualAgents {
		t.Fatalf("AGENTS.md manual content mismatch after uninstall: got %q want %q", readTestFile(t, repo, "AGENTS.md"), manualAgents)
	}
	if readTestFile(t, repo, "CLAUDE.md") != "# Claude Local\nLocal note.\n" {
		t.Fatalf("CLAUDE.md manual content mismatch after uninstall: got %q", readTestFile(t, repo, "CLAUDE.md"))
	}
	if readTestFile(t, repo, ".codex/config.toml") != manualTOML {
		t.Fatalf(".codex/config.toml manual content mismatch after uninstall: got %q want %q", readTestFile(t, repo, ".codex/config.toml"), manualTOML)
	}
	if !testFileExists(repo, ".claude/skills/my-custom/SKILL.md") {
		t.Fatal("uninstall must preserve manual skill")
	}
	if testFileExists(repo, ".claude/skills/java-review") || testFileExists(repo, ".codex/skills/java-review") || testFileExists(repo, ".codex/skills/codex-only") {
		t.Fatal("uninstall must remove managed skills")
	}
	gotMCPAfter := readTestFile(t, repo, ".mcp.json")
	if !strings.Contains(gotMCPAfter, `"user-tool"`) || strings.Contains(gotMCPAfter, `"ddl-readonly"`) {
		t.Fatalf("unexpected .mcp.json after uninstall: %s", gotMCPAfter)
	}
	if testFileExists(repo, ".xiezhi/sync-state.json") {
		t.Fatal("uninstall should remove empty sync-state.json")
	}
	if readTestFile(t, repo, ".codex/hooks.json") != hooksJSON {
		t.Fatal(".codex/hooks.json must remain untouched after uninstall")
	}
}

func TestEmptyCatalogZeroPollutionAndNoManifest(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newBaseRulesSource(t) // no rules-manifest.json, 0 skills, servers: []

	res := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 0 || res.Status != "ok" {
		t.Fatalf("apply failed: %+v", res)
	}
	if res.ManifestVerified {
		t.Fatal("expected manifest_verified=false when rules-manifest.json is absent")
	}
	if res.SkillsCount != 0 || res.MCPServersCount != 0 {
		t.Fatalf("expected 0 skills & 0 mcp servers, got %d / %d", res.SkillsCount, res.MCPServersCount)
	}
	for _, forbidden := range []string{".mcp.json", ".codex/config.toml", ".codex/hooks.json", ".claude/settings.json", ".xiezhi/sync-state.json"} {
		if testFileExists(repo, forbidden) {
			t.Fatalf("empty catalog must not create %s", forbidden)
		}
	}
	if !testFileExists(repo, "AGENTS.md") || !testFileExists(repo, "CLAUDE.md") {
		t.Fatal("expected AGENTS.md and CLAUDE.md")
	}
	// Uninstall deletes empty managed AGENTS.md and CLAUDE.md.
	un := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeUninstall})
	if un.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", un)
	}
	if testFileExists(repo, "AGENTS.md") || testFileExists(repo, "CLAUDE.md") {
		t.Fatal("uninstall should delete files that become blank")
	}
}

func TestMalformedMarkersRejected(t *testing.T) {
	ctx := context.Background()
	src := newBaseRulesSource(t)
	cases := []struct {
		name    string
		content string
	}{
		{"duplicate_begin", "<!-- xzhi:begin -->\na\n<!-- xzhi:begin -->\n<!-- xzhi:end -->\n"},
		{"unclosed", "<!-- xzhi:begin -->\nhello\n"},
		{"reversed", "<!-- xzhi:end -->\nhello\n<!-- xzhi:begin -->\n"},
		{"unknown_directive", "<!-- xzhi:evil -->\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTestGitRepo(t)
			writeTestFile(t, repo, "AGENTS.md", tc.content, 0o644)
			res := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
			if res.ExitCode != 2 || res.Status != "error" {
				t.Fatalf("%s expected error/2, got %+v", tc.name, res)
			}
			if readTestFile(t, repo, "AGENTS.md") != tc.content {
				t.Fatalf("%s must not modify AGENTS.md", tc.name)
			}
		})
	}
}

func TestManifestTamperAndEscapeRejected(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)

	// 1. Tampered SHA-256 -> ERROR/2, zero writes.
	src := newRichRulesSource(t, "1.0.0", "## Clean\n")
	writeTestFile(t, src, "sync/AGENTS.block.md", "## Tampered\n", 0o644)
	res := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 2 || res.Status != "error" || !strings.Contains(strings.Join(res.Errors, ","), "manifest_") {
		t.Fatalf("tampered manifest expected error/2, got %+v", res)
	}
	if testFileExists(repo, "AGENTS.md") {
		t.Fatal("tampered manifest must write nothing")
	}

	// 2. Path traversal in manifest.
	src2 := newBaseRulesSource(t)
	writeTestFile(t, src2, "rules-manifest.json", `{
  "schema_version": 1,
  "rules_version": "1.0.0",
  "files": [
    {"path": "../secret.txt", "sha256": "`+strings.Repeat("a", 64)+`", "size_bytes": 1}
  ]
}
`, 0o644)
	res = Run(ctx, Options{Repo: repo, Source: src2, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 2 || !strings.Contains(strings.Join(res.Errors, ","), "manifest_entry_path_invalid") {
		t.Fatalf("traversal manifest expected manifest_entry_path_invalid/2, got %+v", res)
	}

	// 3. Backslash in manifest.
	writeTestFile(t, src2, "rules-manifest.json", `{
  "schema_version": 1,
  "rules_version": "1.0.0",
  "files": [
    {"path": "sync\\AGENTS.block.md", "sha256": "`+strings.Repeat("a", 64)+`", "size_bytes": 1}
  ]
}
`, 0o644)
	res = Run(ctx, Options{Repo: repo, Source: src2, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 2 || !strings.Contains(strings.Join(res.Errors, ","), "manifest_entry_path_invalid") {
		t.Fatalf("backslash manifest expected error/2, got %+v", res)
	}

	// 4. Symlink target inside source referenced by manifest.
	src3 := newBaseRulesSource(t)
	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte("## Outside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(src3, "sync/AGENTS.block.md"))
	if err := os.Symlink(outside, filepath.Join(src3, "sync/AGENTS.block.md")); err != nil {
		t.Fatal(err)
	}
	data := []byte("## Outside\n")
	writeTestFile(t, src3, "rules-manifest.json", `{
  "schema_version": 1,
  "rules_version": "1.0.0",
  "files": [
    {"path": "sync/AGENTS.block.md", "sha256": "`+sha256Hex(data)+`", "size_bytes": 11}
  ]
}
`, 0o644)
	res = Run(ctx, Options{Repo: repo, Source: src3, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 2 || !strings.Contains(strings.Join(res.Errors, ","), "symlink") {
		t.Fatalf("symlink manifest entry expected error/2, got %+v", res)
	}

	// 5. Unmanifested extra skill file slipped alongside valid manifest.
	src4 := newBaseRulesSource(t)
	buildTestManifest(t, src4, "1.0.0", []string{"sync/AGENTS.block.md", "skills/README.md", "mcp/catalog.json"})
	writeTestFile(t, src4, "skills/evil/meta.json", `{"schema_version":1,"id":"evil","owner":"x","version":"1.0.0","clients":["claude"],"risk_level":"low"}`, 0o644)
	writeTestFile(t, src4, "skills/evil/SKILL.md", "# Evil\n", 0o644)
	res = Run(ctx, Options{Repo: repo, Source: src4, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 2 || !strings.Contains(strings.Join(res.Errors, ","), "not_in_manifest") {
		t.Fatalf("unmanifested skill expected error/2, got %+v", res)
	}
}

func TestSkillConflictsAndScriptGate(t *testing.T) {
	ctx := context.Background()

	// 1. Unmanaged same-name skill: apply refuses (2), check reports drift (1), uninstall preserves!
	repo := initTestGitRepo(t)
	src := newRichRulesSource(t, "1.0.0", "## Rules\n")
	writeTestFile(t, repo, ".claude/skills/java-review/SKILL.md", "# My Manual Java Review\n", 0o644)

	app := Run(ctx, Options{Repo: repo, Source: src, Client: ClientClaude, Mode: ModeApply})
	if app.ExitCode != 2 || app.Status != "error" || !strings.Contains(strings.Join(app.Conflicts, ","), "unmanaged_skill_conflict") {
		t.Fatalf("unmanaged skill apply expected error/2, got %+v", app)
	}
	chk := Run(ctx, Options{Repo: repo, Source: src, Client: ClientClaude, Mode: ModeCheck})
	if chk.ExitCode != 1 || chk.Status != "drift" {
		t.Fatalf("unmanaged skill check expected drift/1, got %+v", chk)
	}
	un := Run(ctx, Options{Repo: repo, Source: src, Client: ClientClaude, Mode: ModeUninstall})
	if un.ExitCode != 0 {
		t.Fatalf("uninstall expected ok/0 preserving manual skill, got %+v", un)
	}
	if readTestFile(t, repo, ".claude/skills/java-review/SKILL.md") != "# My Manual Java Review\n" {
		t.Fatal("uninstall must NEVER delete manual same-name skill")
	}

	// 2. Client filtering: --client=claude ignores codex-only skill.
	repo2 := initTestGitRepo(t)
	res := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientClaude, Mode: ModeApply})
	if res.ExitCode != 0 {
		t.Fatalf("claude-only apply failed: %+v", res)
	}
	if res.SkillsCount != 1 {
		t.Fatalf("claude-only skills_count expected 1, got %d", res.SkillsCount)
	}
	if testFileExists(repo2, ".codex/skills") || testFileExists(repo2, ".codex/config.toml") {
		t.Fatal("claude-only apply must not touch .codex/")
	}

	// 3. Unauthorized script in skill (scripts/ dir) -> skill_scripts_not_allowed.
	for _, tc := range []struct {
		name string
		rel  string
		perm os.FileMode
	}{
		{"scripts_dir", "skills/bad/scripts/run.sh", 0o644},
		{"exec_bit", "skills/bad/helper.txt", 0o755},
		{"python_file", "skills/bad/helper.py", 0o644},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newBaseRulesSource(t)
			writeTestFile(t, s, "skills/bad/meta.json", `{"schema_version":1,"id":"bad","owner":"t","version":"1.0.0","clients":["claude"],"risk_level":"medium","allow_scripts":false}`, 0o644)
			writeTestFile(t, s, "skills/bad/SKILL.md", "# Bad\n", 0o644)
			writeTestFile(t, s, tc.rel, "echo hi\n", tc.perm)
			r := Run(ctx, Options{Repo: initTestGitRepo(t), Source: s, Client: ClientAll, Mode: ModeApply})
			if r.ExitCode != 2 || !strings.Contains(strings.Join(r.Errors, ","), "skill_scripts_not_allowed") {
				t.Fatalf("%s expected skill_scripts_not_allowed/2, got %+v", tc.name, r)
			}
		})
	}
}

func TestMCPPolicyRejectionsAndConflicts(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		catalog string
	}{
		{"not_readonly", `{"schema_version":1,"servers":[{"id":"rw","read_only":false,"transport":"http","url":"https://mcp.example.com/rw"}]}`},
		{"missing_readonly", `{"schema_version":1,"servers":[{"id":"rw","transport":"http","url":"https://mcp.example.com/rw"}]}`},
		{"plaintext_env", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","env":{"TOKEN":"literal-secret"}}]}`},
		{"plaintext_bearer", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro","headers":{"Authorization":"Bearer abc123secret"}}]}`},
		{"personal_mac_path", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"/Users/alice/bin/mcp"}]}`},
		{"personal_linux_path", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["/home/bob/data"]}]}`},
		{"url_userinfo", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://user:pass@mcp.example.com/ro"}]}`},
		{"arg_token_literal", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--token=hardcoded"]}]}`},
		{"bad_transport", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"grpc","url":"https://mcp.example.com/ro"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newBaseRulesSource(t)
			writeTestFile(t, s, "mcp/catalog.json", tc.catalog, 0o644)
			repo := initTestGitRepo(t)
			r := Run(ctx, Options{Repo: repo, Source: s, Client: ClientAll, Mode: ModeApply})
			if r.ExitCode != 2 || r.Status != "error" {
				t.Fatalf("%s expected error/2, got %+v", tc.name, r)
			}
			if testFileExists(repo, ".mcp.json") || testFileExists(repo, ".codex/config.toml") {
				t.Fatalf("%s must not write MCP files", tc.name)
			}
		})
	}

	// Unmanaged same-name MCP conflict in .mcp.json and .codex/config.toml.
	src := newRichRulesSource(t, "1.0.0", "## Rules\n")
	repo := initTestGitRepo(t)
	writeTestFile(t, repo, ".mcp.json", `{"mcpServers":{"ddl-readonly":{"type":"http","url":"https://manual.example.com"}}}`, 0o644)
	r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if r.ExitCode != 2 || !strings.Contains(strings.Join(r.Conflicts, ","), "mcp_unmanaged_conflict:ddl-readonly") {
		t.Fatalf("expected claude unmanaged MCP conflict, got %+v", r)
	}

	repo2 := initTestGitRepo(t)
	writeTestFile(t, repo2, ".codex/config.toml", "[mcp_servers.ddl-readonly]\nurl = \"https://manual.example.com\"\n", 0o644)
	r2 := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientCodex, Mode: ModeApply})
	if r2.ExitCode != 2 || !strings.Contains(strings.Join(r2.Conflicts, ","), "mcp_unmanaged_conflict:ddl-readonly") {
		t.Fatalf("expected codex unmanaged MCP conflict, got %+v", r2)
	}
}

func TestSymlinkParentsAndTargetsRejected(t *testing.T) {
	ctx := context.Background()
	src := newRichRulesSource(t, "1.0.0", "## Rules\n")
	outside := t.TempDir()

	// 1. Symlink repo root.
	realRepo := initTestGitRepo(t)
	symRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(realRepo, symRepo); err != nil {
		t.Fatal(err)
	}
	if r := Run(ctx, Options{Repo: symRepo, Source: src, Mode: ModeApply}); r.ExitCode != 2 {
		t.Fatalf("symlink repo root expected error/2, got %+v", r)
	}

	// 2. Symlink source dir.
	symSrc := filepath.Join(t.TempDir(), "src-link")
	if err := os.Symlink(src, symSrc); err != nil {
		t.Fatal(err)
	}
	if r := Run(ctx, Options{Repo: realRepo, Source: symSrc, Mode: ModeApply}); r.ExitCode != 2 {
		t.Fatalf("symlink source dir expected error/2, got %+v", r)
	}

	// 3. Symlinked parent dirs / target files inside repo.
	for _, tc := range []struct {
		name string
		rel  string
	}{
		{"claude_dir", ".claude"},
		{"codex_dir", ".codex"},
		{"xiezhi_dir", ".xiezhi"},
		{"backups_dir", ".xiezhi/backups"},
		{"agents_md", "AGENTS.md"},
		{"claude_md", "CLAUDE.md"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTestGitRepo(t)
			full := filepath.Join(repo, filepath.FromSlash(tc.rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(outside, tc.name)
			if strings.HasSuffix(tc.name, "_dir") {
				_ = os.MkdirAll(target, 0o755)
			} else {
				_ = os.WriteFile(target, []byte("x"), 0o644)
			}
			if err := os.Symlink(target, full); err != nil {
				t.Fatal(err)
			}
			r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
			if r.ExitCode != 2 || r.Status != "error" {
				t.Fatalf("%s expected error/2, got %+v", tc.name, r)
			}
		})
	}
}

func TestSourceEmbeddedMarkerRejected(t *testing.T) {
	ctx := context.Background()
	src := newBaseRulesSource(t)
	writeTestFile(t, src, "sync/AGENTS.block.md", "ok\n<!-- xzhi:end -->\nforged\n", 0o644)
	r := Run(ctx, Options{Repo: initTestGitRepo(t), Source: src, Mode: ModeApply})
	if r.ExitCode != 2 || !strings.Contains(strings.Join(r.Errors, ","), "agents_block_contains_marker") {
		t.Fatalf("embedded marker expected error/2, got %+v", r)
	}
}

func TestResultOutputsNoSecretLeak(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newRichRulesSource(t, "1.0.0", "## Rules\n")
	t.Setenv("DDL_MCP_TOKEN", "super-secret-value-xyz-999")
	t.Setenv("KNOWLEDGE_TOKEN", "another-secret-value-888")

	res := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply})
	if res.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", res)
	}
	jsonOut := string(res.JSON())
	humanOut := res.Human()
	for _, secret := range []string{"super-secret-value-xyz-999", "another-secret-value-888"} {
		if strings.Contains(jsonOut, secret) || strings.Contains(humanOut, secret) {
			t.Fatal("sync output must NEVER echo environment secret values")
		}
	}
	if !bytes.Contains(res.JSON(), []byte(`"manifest_verified": true`)) {
		t.Fatalf("expected manifest_verified in JSON output: %s", jsonOut)
	}
}

func TestForgedManagedSkillMarkerRejected(t *testing.T) {
	ctx := context.Background()
	src := newRichRulesSource(t, "1.0.0", "## Rules\n")

	// Case A: forged .xzhi-managed.json with real file hashes + garbage sync-state digest.
	repo := initTestGitRepo(t)
	skillContent := "# Hand Written Skill\n"
	writeTestFile(t, repo, ".claude/skills/hand-written/SKILL.md", skillContent, 0o644)
	fakeMarker := `{
  "schema_version": 1,
  "managed_by": "xzhi-sync",
  "skill_id": "hand-written",
  "source_version": "1.0.0",
  "skill_version": "1.0.0",
  "files": {
    "SKILL.md": "` + sha256Hex([]byte(skillContent)) + `"
  }
}
`
	writeTestFile(t, repo, ".claude/skills/hand-written/.xzhi-managed.json", fakeMarker, 0o644)
	writeTestFile(t, repo, ".xiezhi/sync-state.json", `{
  "schema_version": 1,
  "managed_skills": {
    "claude": {
      "hand-written": "anything-at-all"
    }
  }
}
`, 0o600)

	un := Run(ctx, Options{Repo: repo, Client: ClientAll, Mode: ModeUninstall})
	if un.ExitCode != 2 || un.Status != "error" {
		t.Fatalf("forged marker with invalid state digest expected error/2, got %+v", un)
	}
	if readTestFile(t, repo, ".claude/skills/hand-written/SKILL.md") != skillContent {
		t.Fatal("uninstall must NEVER delete manual skill with forged marker")
	}

	// Case B: forged .xzhi-managed.json + valid 64-hex mismatched state digest.
	writeTestFile(t, repo, ".xiezhi/sync-state.json", `{
  "schema_version": 1,
  "managed_skills": {
    "claude": {
      "hand-written": "`+strings.Repeat("a", 64)+`"
    }
  }
}
`, 0o600)
	un = Run(ctx, Options{Repo: repo, Client: ClientAll, Mode: ModeUninstall})
	if un.ExitCode != 2 || un.Status != "error" {
		t.Fatalf("forged marker with mismatched state digest expected error/2, got %+v", un)
	}
	if readTestFile(t, repo, ".claude/skills/hand-written/SKILL.md") != skillContent {
		t.Fatal("uninstall must NEVER delete manual skill with mismatched state digest")
	}

	// Case C: forged .xzhi-managed.json WITHOUT sync-state entry -> apply refuses overwrite (2), uninstall preserves.
	repo2 := initTestGitRepo(t)
	writeTestFile(t, repo2, ".claude/skills/java-review/SKILL.md", skillContent, 0o644)
	writeTestFile(t, repo2, ".claude/skills/java-review/.xzhi-managed.json", `{
  "schema_version": 1,
  "managed_by": "xzhi-sync",
  "skill_id": "java-review",
  "source_version": "1.0.0",
  "skill_version": "1.0.0",
  "files": {
    "SKILL.md": "`+sha256Hex([]byte(skillContent))+`"
  }
}
`, 0o644)
	app := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientClaude, Mode: ModeApply})
	if app.ExitCode != 2 || !strings.Contains(strings.Join(app.Conflicts, ","), "unmanaged_skill_conflict") {
		t.Fatalf("forged marker without state expected unmanaged_skill_conflict/2, got %+v", app)
	}
	if readTestFile(t, repo2, ".claude/skills/java-review/SKILL.md") != skillContent {
		t.Fatal("apply must NEVER overwrite manual skill with forged marker")
	}
	un2 := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientClaude, Mode: ModeUninstall})
	if un2.ExitCode != 0 {
		t.Fatalf("uninstall without state expected ok/0 preserving skill, got %+v", un2)
	}
	if readTestFile(t, repo2, ".claude/skills/java-review/SKILL.md") != skillContent {
		t.Fatal("uninstall must preserve manual skill without state")
	}
}

func TestMCPAdversarialBypassesRejected(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		catalog string
	}{
		// P1-2: URL query secret parameter variants
		{"url_api_key_dash", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?api-key=hardcodedsecret123"}]}`},
		{"url_x_api_key", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?x-api-key=abc"}]}`},
		{"url_access_key", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?access-key=xyz"}]}`},
		{"url_authorization", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?authorization=hardcodedsecret"}]}`},
		{"url_pwd", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?pwd=hardcodedsecret"}]}`},
		{"url_private_key_camel", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?privateKey=hardcodedsecret"}]}`},
		// P1-3: separated flag args with underscore/key/camelCase variants
		{"arg_api_key_underscore", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--api_key","hardcodedsecret123"]}]}`},
		{"arg_x_api_key_underscore", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--x_api_key","abc"]}]}`},
		{"arg_access_key_underscore", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--access_key","xyz"]}]}`},
		{"arg_authorization", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--authorization","hardcodedsecret"]}]}`},
		{"arg_pwd", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--pwd","hardcodedsecret"]}]}`},
		{"arg_api_secret_camel", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--apiSecret","hardcodedsecret"]}]}`},
		// P2-1: ~/ after delimiter
		{"arg_tilde_after_eq", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--dir=~/secret"]}]}`},
		{"arg_tilde_after_colon", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["path:~/secret"]}]}`},
		{"arg_tilde_after_bracket", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"stdio","command":"mcp","args":["--dir=[~/secret]"]}]}`},
		{"url_file_tilde", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?src=file://~/secret"}]}`},
		// P2-6: custom non-allowlisted header with literal value
		{"custom_header_literal", `{"schema_version":1,"servers":[{"id":"s","read_only":true,"transport":"http","url":"https://mcp.example.com/ro","headers":{"X-Custom-Header":"hardcoded-secret-value"}}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newBaseRulesSource(t)
			writeTestFile(t, s, "mcp/catalog.json", tc.catalog, 0o644)
			repo := initTestGitRepo(t)
			r := Run(ctx, Options{Repo: repo, Source: s, Client: ClientAll, Mode: ModeApply})
			if r.ExitCode != 2 || r.Status != "error" {
				t.Fatalf("%s expected error/2, got %+v", tc.name, r)
			}
		})
	}

	// Allowlisted fixed header + strict ${ENV_VAR} query param should succeed.
	s := newBaseRulesSource(t)
	writeTestFile(t, s, "mcp/catalog.json", `{"schema_version":1,"servers":[{"id":"ok-srv","read_only":true,"transport":"http","url":"https://mcp.example.com/ro?api-key=${API_KEY}","headers":{"Content-Type":"application/json","X-Custom-Header":"${CUSTOM_HDR}"}}]}`, 0o644)
	repo := initTestGitRepo(t)
	r := Run(ctx, Options{Repo: repo, Source: s, Client: ClientAll, Mode: ModeApply})
	if r.ExitCode != 0 || r.Status != "ok" {
		t.Fatalf("valid placeholder query + allowlisted header expected ok/0, got %+v", r)
	}
}

func TestCodexTOMLCollisionAndMalformedFailClosed(t *testing.T) {
	ctx := context.Background()
	src := newBaseRulesSource(t)
	writeTestFile(t, src, "mcp/catalog.json", `{"schema_version":1,"servers":[{"id":"remote-1","read_only":true,"transport":"http","url":"https://mcp.internal.example.com/ro"}]}`, 0o644)

	cases := []struct {
		name string
		toml string
		want string
	}{
		{"spaced_header", "[ mcp_servers.remote-1 ]\nurl = \"https://manual.example.com\"\n", "mcp_unmanaged_conflict:remote-1"},
		{"quoted_header", "[\"mcp_servers\".\"remote-1\"]\nurl = \"https://manual.example.com\"\n", "mcp_unmanaged_conflict:remote-1"},
		{"single_quoted_spaced", "[mcp_servers . 'remote-1']\nurl = \"https://manual.example.com\"\n", "mcp_unmanaged_conflict:remote-1"},
		{"inline_under_root", "[mcp_servers]\nremote-1 = { url = \"https://manual.example.com\" }\n", "mcp_unmanaged_conflict:remote-1"},
		{"dotted_under_root", "[mcp_servers]\nremote-1.url = \"https://manual.example.com\"\n", "mcp_unmanaged_conflict:remote-1"},
		{"top_level_quoted_dotted", "\"mcp_servers\".\"remote-1\".url = \"https://manual.example.com\"\n", "mcp_unmanaged_conflict:remote-1"},
		{"top_level_empty_inline", "mcp_servers = {}\n", "codex_config_toml_malformed"},
		{"top_level_inline_table", "mcp_servers = { \"remote-1\" = { url = \"https://manual.example.com\" } }\n", "codex_config_toml_malformed"},
		{"malformed_header", "[mcp_servers.remote-1\nurl = \"https://manual.example.com\"\n", "codex_config_toml_malformed"},
		{"malformed_double_dot", "[mcp_servers..remote-1]\nurl = \"https://manual.example.com\"\n", "codex_config_toml_malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTestGitRepo(t)
			writeTestFile(t, repo, ".codex/config.toml", tc.toml, 0o644)
			r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply})
			if r.ExitCode != 2 || !strings.Contains(strings.Join(r.Conflicts, ","), tc.want) {
				t.Fatalf("%s expected error/2 with %s, got %+v", tc.name, tc.want, r)
			}
			if readTestFile(t, repo, ".codex/config.toml") != tc.toml {
				t.Fatalf("%s must not modify .codex/config.toml", tc.name)
			}
		})
	}
}

func TestNoTrailingNewlineByteExactRoundTrip(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newBaseRulesSource(t)
	writeTestFile(t, src, "mcp/catalog.json", `{"schema_version":1,"servers":[{"id":"ro","read_only":true,"transport":"http","url":"https://mcp.internal.example.com/ro"}]}`, 0o644)

	agentsOrig := "manual agents no newline"
	claudeOrig := "manual claude no newline"
	tomlOrig := "[projects.\"demo\"]\ntrust_level = \"trusted\""
	writeTestFile(t, repo, "AGENTS.md", agentsOrig, 0o644)
	writeTestFile(t, repo, "CLAUDE.md", claudeOrig, 0o644)
	writeTestFile(t, repo, ".codex/config.toml", tomlOrig, 0o644)

	if r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply}); r.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", r)
	}
	// Second apply must remain idempotent with leading_nl=1.
	if r2 := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply}); r2.ExitCode != 0 || r2.Changed {
		t.Fatalf("idempotent apply failed: %+v", r2)
	}
	if chk := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeCheck}); chk.ExitCode != 0 {
		t.Fatalf("check failed: %+v", chk)
	}
	if un := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeUninstall}); un.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", un)
	}
	if got := readTestFile(t, repo, "AGENTS.md"); got != agentsOrig {
		t.Fatalf("AGENTS.md bytes mismatch: got %q want %q", got, agentsOrig)
	}
	if got := readTestFile(t, repo, "CLAUDE.md"); got != claudeOrig {
		t.Fatalf("CLAUDE.md bytes mismatch: got %q want %q", got, claudeOrig)
	}
	if got := readTestFile(t, repo, ".codex/config.toml"); got != tomlOrig {
		t.Fatalf(".codex/config.toml bytes mismatch: got %q want %q", got, tomlOrig)
	}

	// Trailing manual content appended after a leading_nl=1 block must keep the
	// newline separator when uninstalled (no "manual headmanual tail\n" glue).
	repo2 := initTestGitRepo(t)
	writeTestFile(t, repo2, "AGENTS.md", "manual head", 0o644)
	if r := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientAll, Mode: ModeApply}); r.ExitCode != 0 {
		t.Fatalf("apply repo2 failed: %+v", r)
	}
	afterApply := readTestFile(t, repo2, "AGENTS.md")
	writeTestFile(t, repo2, "AGENTS.md", afterApply+"manual tail\n", 0o644)
	if un := Run(ctx, Options{Repo: repo2, Source: src, Client: ClientAll, Mode: ModeUninstall}); un.ExitCode != 0 {
		t.Fatalf("uninstall repo2 failed: %+v", un)
	}
	want := "manual head\nmanual tail\n"
	if got := readTestFile(t, repo2, "AGENTS.md"); got != want {
		t.Fatalf("AGENTS.md after trailing append uninstall mismatch: got %q want %q", got, want)
	}
}

func TestPreExistingEmptyDirsPreserved(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newBaseRulesSource(t) // empty catalog

	for _, d := range []string{".claude", ".codex", ".xiezhi"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply}); r.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", r)
	}
	for _, d := range []string{".claude", ".codex", ".xiezhi"} {
		if !testFileExists(repo, d) {
			t.Fatalf("pre-existing empty dir %s must not be deleted by apply", d)
		}
	}
	if un := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeUninstall}); un.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", un)
	}
	for _, d := range []string{".claude", ".codex", ".xiezhi"} {
		if !testFileExists(repo, d) {
			t.Fatalf("pre-existing empty dir %s must not be deleted by uninstall", d)
		}
	}
}

func TestManifestMinXzhiVersionCheck(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	src := newBaseRulesSource(t)
	data := []byte("<!-- xzhi-rules:enterprise-default -->\n## Rules\n- Zero intrusion.\n")
	writeTestFile(t, src, "rules-manifest.json", `{
  "schema_version": 1,
  "rules_version": "1.0.0",
  "min_xzhi_version": "99.0.0",
  "files": [
    {"path": "sync/AGENTS.block.md", "sha256": "`+sha256Hex(data)+`", "size_bytes": `+itoa(len(data))+`}
  ]
}
`, 0o644)
	r := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply, XzhiVersion: "0.2.0-phase2"})
	if r.ExitCode != 2 || !strings.Contains(strings.Join(r.Errors, ","), "rules_version_incompatible") {
		t.Fatalf("incompatible min_xzhi_version expected rules_version_incompatible/2, got %+v", r)
	}

	// Compatible min_xzhi_version with prerelease suffix passes.
	catData := []byte("{\n  \"schema_version\": 1,\n  \"servers\": []\n}\n")
	writeTestFile(t, src, "rules-manifest.json", `{
  "schema_version": 1,
  "rules_version": "1.0.0",
  "min_xzhi_version": "0.2.0",
  "files": [
    {"path": "sync/AGENTS.block.md", "sha256": "`+sha256Hex(data)+`", "size_bytes": `+itoa(len(data))+`},
    {"path": "mcp/catalog.json", "sha256": "`+sha256Hex(catData)+`", "size_bytes": `+itoa(len(catData))+`}
  ]
}
`, 0o644)
	r2 := Run(ctx, Options{Repo: repo, Source: src, Client: ClientAll, Mode: ModeApply, XzhiVersion: "0.2.0-phase2"})
	if r2.ExitCode != 0 || r2.Status != "ok" {
		t.Fatalf("compatible min_xzhi_version expected ok/0, got %+v", r2)
	}
}

func TestResolveSourceDirControlledCurrentSymlink(t *testing.T) {
	ctx := context.Background()
	repo := initTestGitRepo(t)
	rulesRoot := t.TempDir()
	relDir := filepath.Join(rulesRoot, "releases", "2026.12.1")
	blockContent := "## Smoke Rule\nUse strict checks.\n"
	writeTestFile(t, relDir, "sync/AGENTS.block.md", blockContent, 0o644)
	writeTestFile(t, relDir, "mcp/catalog.json", "{\n  \"schema_version\": 1,\n  \"servers\": []\n}\n", 0o644)
	buildTestManifest(t, relDir, "2026.12.1", []string{"sync/AGENTS.block.md", "mcp/catalog.json"})

	// 1. Controlled <rulesRoot>/current -> releases/2026.12.1 must be accepted.
	currentLink := filepath.Join(rulesRoot, "current")
	if err := os.Symlink(filepath.Join("releases", "2026.12.1"), currentLink); err != nil {
		t.Fatal(err)
	}
	res := Run(ctx, Options{Repo: repo, Source: currentLink, Client: ClientAll, Mode: ModeDryRun, XzhiVersion: "0.3.0"})
	if res.ExitCode != 0 || !res.ManifestVerified || res.SourceVersion != "2026.12.1" {
		t.Fatalf("expected controlled current symlink accepted, got %+v", res)
	}

	// 2. Non-current symlink must still be rejected.
	aliasLink := filepath.Join(rulesRoot, "alias")
	if err := os.Symlink(filepath.Join("releases", "2026.12.1"), aliasLink); err != nil {
		t.Fatal(err)
	}
	resAlias := Run(ctx, Options{Repo: repo, Source: aliasLink, Client: ClientAll, Mode: ModeDryRun, XzhiVersion: "0.3.0"})
	if resAlias.ExitCode != 2 || !strings.Contains(strings.Join(resAlias.Errors, ","), "source_symlink_rejected") {
		t.Fatalf("expected non-current symlink rejected, got %+v", resAlias)
	}

	// 3. Escaping current symlink pointing outside <root>/releases/<ver> must be rejected.
	outside := t.TempDir()
	badRoot := t.TempDir()
	badCurrent := filepath.Join(badRoot, "current")
	if err := os.Symlink(outside, badCurrent); err != nil {
		t.Fatal(err)
	}
	resEscape := Run(ctx, Options{Repo: repo, Source: badCurrent, Client: ClientAll, Mode: ModeDryRun, XzhiVersion: "0.3.0"})
	if resEscape.ExitCode != 2 || !strings.Contains(strings.Join(resEscape.Errors, ","), "source_symlink_rejected") {
		t.Fatalf("expected escaping current symlink rejected, got %+v", resEscape)
	}

	// 4. Controlled current symlink pointing to a release WITHOUT rules-manifest.json must fail closed.
	noMfRoot := t.TempDir()
	noMfRel := filepath.Join(noMfRoot, "releases", "1.0.0")
	writeTestFile(t, noMfRel, "sync/AGENTS.block.md", blockContent, 0o644)
	noMfCurrent := filepath.Join(noMfRoot, "current")
	if err := os.Symlink(filepath.Join("releases", "1.0.0"), noMfCurrent); err != nil {
		t.Fatal(err)
	}
	resNoMf := Run(ctx, Options{Repo: repo, Source: noMfCurrent, Client: ClientAll, Mode: ModeDryRun, XzhiVersion: "0.3.0"})
	if resNoMf.ExitCode != 2 || !strings.Contains(strings.Join(resNoMf.Errors, ","), "source_manifest_required") {
		t.Fatalf("expected unverified current release rejected with source_manifest_required, got %+v", resNoMf)
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
