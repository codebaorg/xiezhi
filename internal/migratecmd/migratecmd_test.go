//go:build unix

package migratecmd

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"xiezhi/internal/config"
	"xiezhi/internal/newcmd"
	"xiezhi/internal/verdict"
)

func writeRepoConfig(t *testing.T, repo, content string) string {
	t.Helper()
	p := filepath.Join(repo, ".xiezhi", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDryRunZeroWritesAndApplyBackupIdempotent(t *testing.T) {
	repo := t.TempDir()
	minimal := `schema_version: 1
rules:
  gitleaks: block
`
	cfgPath := writeRepoConfig(t, repo, minimal)

	// Dry-run must not modify file or create backups.
	res := Run(Options{Repo: repo, ToVersion: 1, ToVersionSet: true, DryRun: true})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || !res.Changed || res.Applied {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != minimal {
		t.Fatalf("dry-run modified config.yaml")
	}
	if _, err := os.Stat(filepath.Join(repo, BackupsDirRel)); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create backups dir")
	}

	// Apply writes backup + canonical config.
	res = Run(Options{Repo: repo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || !res.Changed || !res.Applied {
		t.Fatalf("unexpected apply result: %+v", res)
	}
	if res.BackupPath == "" {
		t.Fatalf("expected backup path after apply")
	}
	bakBytes, err := os.ReadFile(res.BackupPath)
	if err != nil || string(bakBytes) != minimal {
		t.Fatalf("backup content mismatch: err=%v content=%q", err, string(bakBytes))
	}
	if _, err := config.LoadConfigFile(cfgPath); err != nil {
		t.Fatalf("migrated config failed strict load: %v", err)
	}

	// Second apply is strictly idempotent: changed=false, no extra backup.
	backupsBefore, _ := os.ReadDir(filepath.Join(repo, BackupsDirRel))
	res2 := Run(Options{Repo: repo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res2.Status != verdict.StatusPass || res2.ExitCode != 0 || res2.Changed || res2.Applied || res2.BackupPath != "" {
		t.Fatalf("expected idempotent no-op on second apply, got %+v", res2)
	}
	backupsAfter, _ := os.ReadDir(filepath.Join(repo, BackupsDirRel))
	if len(backupsAfter) != len(backupsBefore) {
		t.Fatalf("idempotent apply created extra backup: before=%d after=%d", len(backupsBefore), len(backupsAfter))
	}
}

func TestNewSkeletonConfigIsImmediatelyIdempotent(t *testing.T) {
	for _, name := range []string{"fresh-demo", "true", "false", "null"} {
		t.Run(name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "skel-"+name)
			nres := newcmd.Run(context.Background(), newcmd.Options{
				OutDir:      outDir,
				Name:        name,
				GroupID:     "com.example.demo",
				JavaVersion: "21",
				Apply:       true,
			})
			if nres.Status != verdict.StatusPass {
				t.Fatalf("newcmd apply failed: %+v", nres)
			}
			mres := Run(Options{Repo: outDir, ToVersion: 1, ToVersionSet: true, DryRun: true})
			if mres.Status != verdict.StatusPass || mres.Changed || mres.Reason != "already_up_to_date" {
				t.Fatalf("name=%q expected migrate dry-run PASS already_up_to_date changed=false, got %+v", name, mres)
			}
			mres2 := Run(Options{Repo: outDir, ToVersion: 1, ToVersionSet: true, Apply: true})
			if mres2.Status != verdict.StatusPass || mres2.Changed || mres2.Applied || mres2.BackupPath != "" {
				t.Fatalf("name=%q fresh xzhi new config should already be canonical (changed=false), got %+v", name, mres2)
			}
		})
	}
}

func TestDeprecatedPathHintMessageWarning(t *testing.T) {
	repo := t.TempDir()
	raw := `schema_version: 1
rules:
  gitleaks: block
path_hints:
  - id: mq-idempotency
    glob: "**/mq/**"
    message: "legacy custom hint"
`
	cfgPath := writeRepoConfig(t, repo, raw)
	res := Run(Options{Repo: repo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusPass || !res.Changed || !res.Applied {
		t.Fatalf("expected deprecated field cleanup, got %+v", res)
	}
	if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "path_hints[].message") {
		t.Fatalf("expected warning about deprecated path_hints[].message, got %+v", res.Warnings)
	}
	after, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(after), "legacy custom hint") {
		t.Fatalf("deprecated message must be removed from canonical YAML:\n%s", string(after))
	}
	cfg, err := config.LoadConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("canonical config failed strict load: %v", err)
	}
	if len(cfg.PathHintSpecs) != 1 || cfg.PathHintSpecs[0].ID != "mq-idempotency" {
		t.Fatalf("structured path hint spec should be preserved: %+v", cfg.PathHintSpecs)
	}
}

func TestCanonicalYAMLRoundTrip(t *testing.T) {
	orig := config.Default()
	orig.Project.Name = "demo"
	orig.Project.BuildTool = "mvnd"
	orig.Project.JavaRuntime = config.JavaRuntimeConfig{
		MvndJDK:       "21",
		BuildJDK:      "8",
		RuleRunnerJDK: "21",
	}
	orig.Rules.PMD = "block"
	orig.Rules.Spotless = "off"
	orig.PathHints = []string{"mq-idempotency", "api-contract"}
	orig.PathHintSpecs = []config.PathHintSpec{{ID: "mq-idempotency", Glob: "**/mq/**"}}

	rendered := RenderCanonicalYAML(orig)
	parsed, err := config.ParseYAMLBytes(rendered)
	if err != nil {
		t.Fatalf("canonical YAML failed strict parse: %v\n%s", err, string(rendered))
	}
	if !reflect.DeepEqual(orig, parsed) {
		t.Fatalf("round-trip mismatch:\norig:   %+v\nparsed: %+v", orig, parsed)
	}

	// P2-1: Negative integer strings must be quoted and round-trip cleanly.
	if got := yamlScalar("-1"); got != `"-1"` {
		t.Fatalf("expected yamlScalar(\"-1\") to be quoted, got %q", got)
	}
	negCfg := config.Default()
	negCfg.Project.Name = "-1"
	negCfg.Project.JavaRuntime.BuildJDK = "-1"
	negRendered := RenderCanonicalYAML(negCfg)
	negParsed, err := config.ParseYAMLBytes(negRendered)
	if err != nil {
		t.Fatalf("negative integer string round-trip failed: %v\n%s", err, string(negRendered))
	}
	if negParsed.Project.Name != "-1" || negParsed.Project.JavaRuntime.BuildJDK != "-1" {
		t.Fatalf("negative integer string mismatch: %+v", negParsed.Project)
	}
}

func TestRejectsUnknownFieldsGitleaksDowngradeAndUnsupportedVersion(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		toV  int
	}{
		{
			name: "unknown field",
			yaml: "schema_version: 1\nextra_field: bad\nrules:\n  gitleaks: block\n",
			toV:  1,
		},
		{
			name: "gitleaks warn",
			yaml: "schema_version: 1\nrules:\n  gitleaks: warn\n",
			toV:  1,
		},
		{
			name: "gitleaks off",
			yaml: "schema_version: 1\nrules:\n  gitleaks: off\n",
			toV:  1,
		},
		{
			name: "allow_continue false with retries > 0",
			yaml: "schema_version: 1\nagent_hooks:\n  allow_continue: false\n  stop_max_retries: 1\n",
			toV:  1,
		},
		{
			name: "unsupported target version 2 on production CLI",
			yaml: "schema_version: 1\nrules:\n  gitleaks: block\n",
			toV:  2,
		},
		{
			name: "unsupported target version 0",
			yaml: "schema_version: 1\nrules:\n  gitleaks: block\n",
			toV:  0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			cfgPath := writeRepoConfig(t, repo, tc.yaml)
			res := Run(Options{Repo: repo, ToVersion: tc.toV, ToVersionSet: true, Apply: true})
			if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Applied {
				t.Fatalf("expected fail-closed ERROR/2 with no apply, got %+v", res)
			}
			after, _ := os.ReadFile(cfgPath)
			if string(after) != tc.yaml {
				t.Fatalf("config.yaml must not be modified on rejection")
			}
			if _, err := os.Stat(filepath.Join(repo, BackupsDirRel)); !os.IsNotExist(err) {
				t.Fatalf("rejected migration must not create backup dir")
			}
		})
	}
}

func TestPathTraversalSymlinkAndContainmentRejected(t *testing.T) {
	base := t.TempDir()
	other := t.TempDir()
	otherCfg := writeRepoConfig(t, other, "schema_version: 1\nrules:\n  gitleaks: block\n")

	// Raw .. and backslash rejected.
	for _, bad := range []string{base + "/../x", base + `\x`, base + "/bad\nx"} {
		res := Run(Options{Repo: bad, ToVersion: 1, ToVersionSet: true})
		if res.Status != verdict.StatusError || res.ExitCode != 2 {
			t.Fatalf("expected ERROR/2 for %q, got %+v", bad, res)
		}
	}

	// Config outside repo rejected.
	repo := filepath.Join(base, "repo")
	_ = os.MkdirAll(repo, 0o755)
	res := Run(Options{Repo: repo, ConfigPath: otherCfg, ToVersion: 1, ToVersionSet: true})
	if res.Status != verdict.StatusError || res.Reason != "config_outside_repo" {
		t.Fatalf("expected config_outside_repo, got %+v", res)
	}

	// Symlink config.yaml rejected.
	symCfgRepo := filepath.Join(base, "sym-cfg")
	_ = os.MkdirAll(filepath.Join(symCfgRepo, ".xiezhi"), 0o755)
	_ = os.Symlink(otherCfg, filepath.Join(symCfgRepo, ".xiezhi", "config.yaml"))
	res = Run(Options{Repo: symCfgRepo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusError || res.Reason != "config_symlink_rejected" {
		t.Fatalf("expected config_symlink_rejected, got %+v", res)
	}

	// Symlink .xiezhi dir rejected.
	symDirRepo := filepath.Join(base, "sym-dir")
	_ = os.MkdirAll(symDirRepo, 0o755)
	_ = os.Symlink(filepath.Join(other, ".xiezhi"), filepath.Join(symDirRepo, ".xiezhi"))
	res = Run(Options{Repo: symDirRepo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusError || res.Reason != "config_parent_symlink_rejected" {
		t.Fatalf("expected config_parent_symlink_rejected, got %+v", res)
	}

	// Symlink .xiezhi/backups rejected even in dry-run!
	symBakRepo := filepath.Join(base, "sym-bak")
	writeRepoConfig(t, symBakRepo, "schema_version: 1\nrules:\n  gitleaks: block\n")
	_ = os.Symlink(other, filepath.Join(symBakRepo, ".xiezhi", "backups"))
	res = Run(Options{Repo: symBakRepo, ToVersion: 1, ToVersionSet: true, DryRun: true})
	if res.Status != verdict.StatusError || res.Reason != "backup_dir_symlink_rejected" {
		t.Fatalf("expected backup_dir_symlink_rejected in dry-run, got %+v", res)
	}

	// P1-4: Ancestor symlink for --repo and --config must be rejected fail-closed with zero writes.
	ancBox := filepath.Join(base, "anc-box")
	ancReal := filepath.Join(ancBox, "real")
	ancRepo := filepath.Join(ancBox, "other", "therepo")
	_ = os.MkdirAll(ancReal, 0o755)
	origYAML := "schema_version: 1\nrules:\n  gitleaks: block\n"
	ancCfg := writeRepoConfig(t, ancRepo, origYAML)
	if err := os.Symlink(filepath.Join(ancBox, "other"), filepath.Join(ancReal, "linkparent")); err != nil {
		t.Fatal(err)
	}
	viaLinkRepo := filepath.Join(ancReal, "linkparent", "therepo")
	res = Run(Options{Repo: viaLinkRepo, ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "repo_symlink_parent_rejected" {
		t.Fatalf("expected repo_symlink_parent_rejected/2 for --repo ancestor symlink, got %+v", res)
	}
	res = Run(Options{ConfigPath: filepath.Join(viaLinkRepo, ".xiezhi", "config.yaml"), ToVersion: 1, ToVersionSet: true, Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "repo_symlink_parent_rejected" {
		t.Fatalf("expected repo_symlink_parent_rejected/2 for --config ancestor symlink, got %+v", res)
	}
	afterAnc, _ := os.ReadFile(ancCfg)
	if string(afterAnc) != origYAML {
		t.Fatalf("ancestor symlink migration must not modify target config")
	}
}

func TestSimulatedV1ToV2MigrationAndSafetyInvariants(t *testing.T) {
	// Mock v2 validator rewrites schema_version: 2 -> 1 solely to reuse strict config parser in test.
	validateV2 := func(data []byte) (config.Config, error) {
		s := string(data)
		if !strings.Contains(s, "schema_version: 2\n") {
			return config.Config{}, config.ErrYAMLSyntax
		}
		v1 := strings.Replace(s, "schema_version: 2\n", "schema_version: 1\n", 1)
		return config.ParseYAMLBytes([]byte(v1))
	}
	renderV2 := func(cfg config.Config) []byte {
		cfg.SchemaVersion = 2
		return RenderCanonicalYAML(cfg)
	}

	// 1. Safe v1 -> v2 upgrade succeeds, backs up, and re-run is idempotent.
	safeReg := &registry{
		maxVersion: 2,
		steps: map[int]migrationStep{
			1: {
				FromVersion: 1,
				ToVersion:   2,
				Apply: func(cfg config.Config) (config.Config, []Change, []string, error) {
					cfg.SchemaVersion = 2
					return cfg, []Change{{Field: "schema_version", Action: "migrate", From: "1", To: "2"}}, nil, nil
				},
				Validate: validateV2,
				Render:   renderV2,
			},
		},
	}

	repo := t.TempDir()
	cfgPath := writeRepoConfig(t, repo, string(RenderCanonicalYAML(config.Default())))
	res := runWithRegistry(Options{Repo: repo, ToVersion: 2, ToVersionSet: true, Apply: true}, safeReg)
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || !res.Changed || !res.Applied || res.FromVersion != 1 || res.ToVersion != 2 {
		t.Fatalf("expected safe v1->v2 PASS, got %+v", res)
	}
	if res.BackupPath == "" {
		t.Fatalf("expected backup on v1->v2 apply")
	}
	got, _ := os.ReadFile(cfgPath)
	if !strings.HasPrefix(string(got), "schema_version: 2\n") {
		t.Fatalf("expected schema_version: 2 after migration:\n%s", string(got))
	}
	// Idempotent re-run on v2 -> v2.
	res2 := runWithRegistry(Options{Repo: repo, ToVersion: 2, ToVersionSet: true, Apply: true}, safeReg)
	if res2.Status != verdict.StatusPass || res2.Changed || res2.Applied || res2.BackupPath != "" {
		t.Fatalf("expected idempotent v2->v2 no-op, got %+v", res2)
	}

	// 2. Safety invariants block malicious v1 -> v2 mutations (zero writes, zero backups).
	invariantCases := []struct {
		name       string
		mutate     func(cfg *config.Config)
		wantReason string
	}{
		{
			name:       "downgrade gitleaks",
			mutate:     func(cfg *config.Config) { cfg.Rules.Gitleaks = "warn" },
			wantReason: "invariant_gitleaks_must_be_block",
		},
		{
			name: "flip allow_continue false to true",
			mutate: func(cfg *config.Config) {
				cfg.AgentHooks.AllowContinue = true
				cfg.AgentHooks.StopMaxRetries = 1
			},
			wantReason: "invariant_allow_continue_weakened",
		},
		{
			name: "increase stop_max_retries from 0",
			mutate: func(cfg *config.Config) {
				cfg.AgentHooks.StopMaxRetries = 1
			},
			wantReason: "invariant_stop_max_retries_weakened",
		},
	}
	for _, tc := range invariantCases {
		t.Run(tc.name, func(t *testing.T) {
			badReg := &registry{
				maxVersion: 2,
				steps: map[int]migrationStep{
					1: {
						FromVersion: 1,
						ToVersion:   2,
						Apply: func(cfg config.Config) (config.Config, []Change, []string, error) {
							cfg.SchemaVersion = 2
							tc.mutate(&cfg)
							return cfg, nil, nil, nil
						},
						Validate: validateV2,
						Render:   renderV2,
					},
				},
			}
			r := t.TempDir()
			orig := string(RenderCanonicalYAML(config.Default()))
			p := writeRepoConfig(t, r, orig)
			mr := runWithRegistry(Options{Repo: r, ToVersion: 2, ToVersionSet: true, Apply: true}, badReg)
			if mr.Status != verdict.StatusError || mr.ExitCode != 2 || mr.Reason != tc.wantReason || mr.Applied {
				t.Fatalf("expected %s/2, got %+v", tc.wantReason, mr)
			}
			after, _ := os.ReadFile(p)
			if string(after) != orig {
				t.Fatalf("failed invariant must not write config")
			}
			if _, err := os.Stat(filepath.Join(r, BackupsDirRel)); !os.IsNotExist(err) {
				t.Fatalf("failed invariant must not create backup dir")
			}
		})
	}
}
