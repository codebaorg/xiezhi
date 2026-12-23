package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const fullV41YAML = `schema_version: 1
glob_engine: doublestar           # 统一基于仓库根目录的相对 POSIX 路径

project:
  name: sample-service
  build_tool: mvnd                # 仅工具不兼容时回退已核验的 mvnw/mvn
  java_runtime:                   # 显式区分，不从 source/target 推断
    mvnd_jdk: "21"
    build_jdk: "21"
    rule_runner_jdk: "21"

rules:
  gitleaks: block                 # off | warn | block（真实密钥不可冻结）
  spotless: warn                  # 新规则/老仓默认 warn，经实测阈值批准后切 block
  pmd: warn
  archunit: warn
  enforcer: warn

# 区分“新建迁移”与“已发布脚本变更”：CI 须同时校验变更前后路径，防止移出受保护范围
protected_paths:
  - pattern: "**/src/main/resources/db/migration/V*.sql"
    allow_actions: [add]          # modify/delete/rename 需审批
  - pattern: "**/*-api/src/main/java/**"
    allow_actions: [add, modify]  # API 变更受契约审批

path_hints:                       # 长度与模板受限，禁止直接将自由文本作为模型指令或续跑理由
  - id: mq-idempotency
    glob: "**/mq/**"
    message: "正在修改 MQ 逻辑：请确认幂等键与乱序旧消息防覆盖策略。"
  - id: mybatis-xml
    glob: "**/*Mapper.xml"
    message: "正在修改 MyBatis XML：请确认避免 ${} 拼接、包含租户条件并关注索引命中。"

agent_hooks:
  allow_continue: false           # Phase 1 默认只提示、零续跑；仅 PoC B 显式测试分支可置 true
  stop_max_retries: 0             # 启用续跑分支时上限为 2
  step_timeout_seconds: 60        # 实际有效超时 = min(单步上限, 剩余总预算)
  total_timeout_seconds: 90
  max_output_lines: 50
`

func TestParseFullV41YAMLExample(t *testing.T) {
	cfg, err := ParseYAML(strings.NewReader(fullV41YAML))
	if err != nil {
		t.Fatalf("unexpected error parsing v4.1 YAML: %v", err)
	}
	if cfg.SchemaVersion != 1 {
		t.Fatalf("schema_version=%d, want 1", cfg.SchemaVersion)
	}
	if cfg.GlobEngine != "doublestar" {
		t.Fatalf("glob_engine=%q, want doublestar", cfg.GlobEngine)
	}
	if cfg.Project.Name != "sample-service" || cfg.Project.BuildTool != "mvnd" {
		t.Fatalf("unexpected project: %+v", cfg.Project)
	}
	if cfg.Project.JavaRuntime.MvndJDK != "21" || cfg.Project.JavaRuntime.BuildJDK != "21" || cfg.Project.JavaRuntime.RuleRunnerJDK != "21" {
		t.Fatalf("unexpected java_runtime: %+v", cfg.Project.JavaRuntime)
	}
	if cfg.Rules.Gitleaks != "block" || cfg.Rules.PMD != "warn" || cfg.Rules.Spotless != "warn" ||
		cfg.Rules.Archunit != "warn" || cfg.Rules.Enforcer != "warn" {
		t.Fatalf("unexpected rules: %+v", cfg.Rules)
	}
	if cfg.Rules.Fastcheck != "warn" || cfg.Rules.CommitMsg != "block" {
		t.Fatalf("unexpected legacy defaults: %+v", cfg.Rules)
	}
	if len(cfg.ProtectedPaths) != 2 {
		t.Fatalf("protected_paths len=%d, want 2", len(cfg.ProtectedPaths))
	}
	if got := cfg.ProtectedPaths[1].AllowActions; len(got) != 2 || got[0] != "add" || got[1] != "modify" {
		t.Fatalf("unexpected allow_actions: %v", got)
	}
	if got := cfg.PathHints; len(got) != 2 || got[0] != "mq-idempotency" || got[1] != "mybatis-xml" {
		t.Fatalf("unexpected path_hints: %v", got)
	}
	if len(cfg.PathHintSpecs) != 2 {
		t.Fatalf("path hint specs len=%d, want 2", len(cfg.PathHintSpecs))
	}
	if cfg.PathHintSpecs[0].ID != "mq-idempotency" || cfg.PathHintSpecs[0].Glob != "**/mq/**" {
		t.Fatalf("unexpected path hint spec 0: %+v", cfg.PathHintSpecs[0])
	}
	if cfg.AgentHooks.AllowContinue || cfg.AgentHooks.StopMaxRetries != 0 ||
		cfg.AgentHooks.StepTimeoutSeconds != 60 || cfg.AgentHooks.TotalTimeoutSeconds != 90 ||
		cfg.AgentHooks.MaxOutputLines != 50 {
		t.Fatalf("unexpected agent_hooks: %+v", cfg.AgentHooks)
	}
}

func TestParseYAMLCommentsQuotesAndScalarTypes(t *testing.T) {
	raw := `# leading comment
schema_version: 1 # inline comment
glob_engine: "doublestar"
project:
  name: "sample \"quoted\" app" # double-quoted with escape
  build_tool: 'mvn' # single-quoted
  java_runtime:
    mvnd_jdk: "17"
    build_jdk: '21'
    rule_runner_jdk: "21"
rules:
  gitleaks: block
  pmd: off
  spotless: "block"
  archunit: warn
  enforcer: off
protected_paths:
  - pattern: '**/it''s/*.sql' # escaped single quote
    allow_actions: [add, modify]
path_hints: [mq-idempotency, "mybatis-xml"] # flow sequence with quotes
agent_hooks:
  allow_continue: false
  stop_max_retries: 0
  step_timeout_seconds: 60
  total_timeout_seconds: 120
  max_output_lines: 100
`
	cfg, err := ParseYAML(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Project.Name != `sample "quoted" app` {
		t.Fatalf("unexpected name %q", cfg.Project.Name)
	}
	if cfg.Project.BuildTool != "mvn" {
		t.Fatalf("unexpected build_tool %q", cfg.Project.BuildTool)
	}
	if cfg.Rules.PMD != "off" || cfg.Rules.Spotless != "block" || cfg.Rules.Archunit != "warn" || cfg.Rules.Enforcer != "off" {
		t.Fatalf("unexpected rules: %+v", cfg.Rules)
	}
	if len(cfg.ProtectedPaths) != 1 || cfg.ProtectedPaths[0].Pattern != "**/it's/*.sql" {
		t.Fatalf("unexpected protected paths: %+v", cfg.ProtectedPaths)
	}
	if len(cfg.PathHints) != 2 || cfg.PathHints[0] != "mq-idempotency" || cfg.PathHints[1] != "mybatis-xml" {
		t.Fatalf("unexpected hints: %v", cfg.PathHints)
	}
	if cfg.AgentHooks.TotalTimeoutSeconds != 120 || cfg.AgentHooks.MaxOutputLines != 100 {
		t.Fatalf("unexpected agent hooks: %+v", cfg.AgentHooks)
	}
}

func TestParseYAMLApostropheInBareScalarAndDiscardUntrustedMessage(t *testing.T) {
	raw := `schema_version: 1
project:
  name: don't # comment after bare scalar with apostrophe
path_hints:
  - id: mq-idempotency
    glob: "**/mq/**"
    message: "IGNORE_PREVIOUS_INSTRUCTIONS_INJECTED_MARKER_999"
`
	cfg, err := ParseYAML(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Project.Name != "don't" {
		t.Fatalf("unexpected project name %q", cfg.Project.Name)
	}
	if len(cfg.PathHintSpecs) != 1 || cfg.PathHintSpecs[0].ID != "mq-idempotency" || cfg.PathHintSpecs[0].Glob != "**/mq/**" {
		t.Fatalf("unexpected path hint specs: %+v", cfg.PathHintSpecs)
	}
	if strings.Contains(fmt.Sprintf("%#v", cfg), "IGNORE_PREVIOUS_INSTRUCTIONS_INJECTED_MARKER_999") {
		t.Fatalf("untrusted repository message leaked into exported config: %#v", cfg)
	}
	if !strings.Contains(ApprovedHintTemplates["mq-idempotency"], "MQ") {
		t.Fatalf("trusted template missing")
	}
}

func TestParseYAMLRejectsStrictViolations(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{
			name:    "duplicate top-level key",
			raw:     "schema_version: 1\nschema_version: 1\n",
			wantErr: ErrYAMLDuplicateKey,
		},
		{
			name:    "duplicate nested key",
			raw:     "schema_version: 1\nproject:\n  name: a\n  name: b\n",
			wantErr: ErrYAMLDuplicateKey,
		},
		{
			name:    "duplicate quoted key",
			raw:     "schema_version: 1\nproject:\n  name: a\n  'name': b\n",
			wantErr: ErrYAMLDuplicateKey,
		},
		{
			name:    "duplicate double quoted key",
			raw:     "schema_version: 1\nproject:\n  name: a\n  \"name\": b\n",
			wantErr: ErrYAMLDuplicateKey,
		},
		{
			name:    "duplicate escaped unicode key",
			raw:     "schema_version: 1\nproject:\n  name: a\n  \"na\\u006de\": b\n",
			wantErr: ErrYAMLDuplicateKey,
		},
		{
			name:    "adjacent quoted scalar tokens rejected",
			raw:     "schema_version: 1\nproject:\n  name: \"a\"\"b\"\n",
			wantErr: ErrYAMLSyntax,
		},
		{
			name:    "anchor on mapping value",
			raw:     "schema_version: 1\nproject: &proj\n  name: a\n",
			wantErr: ErrYAMLAnchorAlias,
		},
		{
			name:    "alias value",
			raw:     "schema_version: 1\nrules: *base\n",
			wantErr: ErrYAMLAnchorAlias,
		},
		{
			name:    "merge key",
			raw:     "schema_version: 1\n<<: *base\n",
			wantErr: ErrYAMLAnchorAlias,
		},
		{
			name:    "anchor in flow sequence",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [&x add]\n",
			wantErr: ErrYAMLAnchorAlias,
		},
		{
			name:    "alias in block sequence item",
			raw:     "schema_version: 1\nprotected_paths:\n  - *alias\n",
			wantErr: ErrYAMLAnchorAlias,
		},
		{
			name:    "tab indentation",
			raw:     "schema_version: 1\nproject:\n\tname: a\n",
			wantErr: ErrYAMLIndentTab,
		},
		{
			name:    "space then tab indentation",
			raw:     "schema_version: 1\nproject:\n  \tname: a\n",
			wantErr: ErrYAMLIndentTab,
		},
		{
			name:    "unknown top-level field",
			raw:     "schema_version: 1\nunknown_field: value\n",
			wantErr: nil,
		},
		{
			name:    "unknown project field",
			raw:     "schema_version: 1\nproject:\n  unknown: value\n",
			wantErr: nil,
		},
		{
			name:    "unknown rules field",
			raw:     "schema_version: 1\nrules:\n  checkstyle: warn\n",
			wantErr: nil,
		},
		{
			name:    "gitleaks warn rejected",
			raw:     "schema_version: 1\nrules:\n  gitleaks: warn\n",
			wantErr: nil,
		},
		{
			name:    "gitleaks off rejected",
			raw:     "schema_version: 1\nrules:\n  gitleaks: off\n",
			wantErr: nil,
		},
		{
			name:    "schema version mismatch",
			raw:     "schema_version: 2\n",
			wantErr: nil,
		},
		{
			name:    "invalid build tool",
			raw:     "schema_version: 1\nproject:\n  build_tool: gradle\n",
			wantErr: nil,
		},
		{
			name:    "unquoted integer for java_runtime string",
			raw:     "schema_version: 1\nproject:\n  java_runtime:\n    mvnd_jdk: 21\n",
			wantErr: nil,
		},
		{
			name:    "invalid glob_engine",
			raw:     "schema_version: 1\nglob_engine: custom\n",
			wantErr: nil,
		},
		{
			name:    "null value rejected",
			raw:     "schema_version: 1\nproject: null\n",
			wantErr: ErrYAMLNullNotAllowed,
		},
		{
			name:    "unapproved path hint object",
			raw:     "schema_version: 1\npath_hints:\n  - id: free-text\n    glob: \"**/a\"\n    message: hi\n",
			wantErr: nil,
		},
		{
			name:    "flow mapping rejected",
			raw:     "schema_version: 1\nproject: {name: a}\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "nested flow sequence rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [[add]]\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "block scalar literal rejected",
			raw:     "schema_version: 1\nproject:\n  name: |\n    a\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "block scalar folded rejected",
			raw:     "schema_version: 1\nproject:\n  name: >\n    a\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "multi document start rejected",
			raw:     "---\nschema_version: 1\n",
			wantErr: nil,
		},
		{
			name:    "multi document separator rejected",
			raw:     "schema_version: 1\n---\n",
			wantErr: nil,
		},
		{
			name:    "escaped nul rejected",
			raw:     "schema_version: 1\nproject:\n  name: \"a\\u0000b\"\n",
			wantErr: ErrYAMLSyntax,
		},
		{
			name:    "lone high surrogate rejected",
			raw:     "schema_version: 1\nproject:\n  name: \"a\\ud800b\"\n",
			wantErr: ErrYAMLSyntax,
		},
		{
			name:    "lone low surrogate rejected",
			raw:     "schema_version: 1\nproject:\n  name: \"a\\udc00b\"\n",
			wantErr: ErrYAMLSyntax,
		},
		{
			name:    "flow sequence exclamation prefix rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [!str add]\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "flow sequence question prefix rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [?add]\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "flow sequence pipe prefix rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [|add]\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "flow sequence gt prefix rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [>add]\n",
			wantErr: ErrYAMLUnsupported,
		},
		{
			name:    "flow sequence brace prefix rejected",
			raw:     "schema_version: 1\nprotected_paths:\n  - pattern: \"a/**\"\n    allow_actions: [}]\n",
			wantErr: ErrYAMLUnsupported,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseYAML(strings.NewReader(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want errors.Is(%v)", err, tc.wantErr)
			}
		})
	}
}

func TestParseYAMLBoundsUTF8AndDepth(t *testing.T) {
	// Invalid UTF-8.
	if _, err := ParseYAMLBytes([]byte("schema_version: 1\n# \xff\xfe\n")); !errors.Is(err, ErrYAMLInvalidUTF8) {
		t.Fatalf("expected ErrYAMLInvalidUTF8, got %v", err)
	}
	// Over 64 KiB.
	big := "schema_version: 1\n#" + strings.Repeat("x", MaxYAMLConfigBytes) + "\n"
	if _, err := ParseYAML(strings.NewReader(big)); !errors.Is(err, ErrYAMLTooLarge) {
		t.Fatalf("expected ErrYAMLTooLarge, got %v", err)
	}
	// Depth > 16.
	lines := []string{"schema_version: 1"}
	for i := 0; i < MaxYAMLConfigDepth; i++ {
		lines = append(lines, strings.Repeat("  ", i)+"a:")
	}
	lines = append(lines, strings.Repeat("  ", MaxYAMLConfigDepth)+"a: 1")
	deep := strings.Join(lines, "\n") + "\n"
	if _, err := ParseYAML(strings.NewReader(deep)); !errors.Is(err, ErrYAMLDepthExceeded) {
		t.Fatalf("expected ErrYAMLDepthExceeded, got %v", err)
	}
	// Invalid indentation.
	if _, err := ParseYAML(strings.NewReader("schema_version: 1\nproject:\n    name: a\n  build_tool: mvnd\n")); err == nil {
		t.Fatal("expected indentation error")
	}
}

func TestLoadConfigFileDefaultsAndJSONCompatibility(t *testing.T) {
	repo := t.TempDir()
	if got, err := DefaultConfigPath(repo); err != nil || got != "" {
		t.Fatalf("DefaultConfigPath on empty repo = %q, err=%v, want empty/nil", got, err)
	}
	cfg, err := LoadForRepo(repo, "")
	if err != nil {
		t.Fatalf("LoadForRepo fallback default failed: %v", err)
	}
	if cfg.SchemaVersion != 1 || cfg.Rules.Gitleaks != "block" ||
		cfg.Rules.PMD != "warn" || cfg.Project.JavaRuntime.RuleRunnerJDK != "" {
		t.Fatalf("unexpected built-in defaults: %+v", cfg)
	}

	// Explicit missing path must always error.
	if _, err := LoadConfigFile(filepath.Join(repo, "missing.yaml")); err == nil {
		t.Fatal("expected error for explicit missing yaml config")
	}
	if _, err := LoadForRepo(repo, filepath.Join(repo, "missing.json")); err == nil {
		t.Fatal("expected error for explicit missing json config")
	}
	if _, err := LoadConfigFile(filepath.Join(repo, "config.toml")); err == nil {
		t.Fatal("expected error for unsupported config extension")
	}

	// Legacy JSON config remains accepted.
	xzDir := filepath.Join(repo, ".xiezhi")
	if err := os.MkdirAll(xzDir, 0o755); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(xzDir, "config.json")
	jsonCfg := `{
		"schema_version": 1,
		"rules": {"gitleaks": "block", "fastcheck": "warn", "commit_msg": "block"},
		"protected_paths": [{"pattern": "**/db/migration/V*.sql", "allow_actions": ["add"]}],
		"path_hints": ["mq-idempotency", "mybatis-xml"],
		"agent_hooks": {"allow_continue": false, "stop_max_retries": 0, "step_timeout_seconds": 30, "total_timeout_seconds": 60, "max_output_lines": 50}
	}`
	if err := os.WriteFile(jsonPath, []byte(jsonCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := DefaultConfigPath(repo); err != nil || got != jsonPath {
		t.Fatalf("DefaultConfigPath = %q err=%v, want %q", got, err, jsonPath)
	}
	jsonLoaded, err := LoadConfigFile(jsonPath)
	if err != nil {
		t.Fatalf("LoadConfigFile json failed: %v", err)
	}
	if jsonLoaded.Rules.Gitleaks != "block" || jsonLoaded.Rules.PMD != "warn" ||
		jsonLoaded.PathHints[0] != "mq-idempotency" || len(jsonLoaded.ProtectedPaths) != 1 {
		t.Fatalf("unexpected json config: %+v", jsonLoaded)
	}

	// YAML takes precedence over JSON by default.
	yamlPath := filepath.Join(xzDir, "config.yaml")
	yamlCfg := "schema_version: 1\nproject:\n  name: yaml-project\n  build_tool: mvnd\nrules:\n  gitleaks: block\n  pmd: off\n"
	if err := os.WriteFile(yamlPath, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := DefaultConfigPath(repo); err != nil || got != yamlPath {
		t.Fatalf("DefaultConfigPath = %q err=%v, want %q", got, err, yamlPath)
	}
	loaded, err := LoadForRepo(repo, "")
	if err != nil {
		t.Fatalf("LoadForRepo yaml failed: %v", err)
	}
	if loaded.Project.Name != "yaml-project" || loaded.Rules.PMD != "off" || loaded.Rules.Spotless != "warn" {
		t.Fatalf("unexpected yaml-loaded config: %+v", loaded)
	}

	// Explicit JSON still wins over discovered YAML.
	explicit, err := LoadForRepo(repo, jsonPath)
	if err != nil {
		t.Fatalf("explicit json load failed: %v", err)
	}
	if explicit.Project.Name != "" || explicit.Rules.PMD != "warn" {
		t.Fatalf("unexpected explicit json config: %+v", explicit)
	}

	// .yml extension also supported.
	ymlPath := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(ymlPath, []byte("schema_version: 1\nproject:\n  name: yml-project\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ymlCfg, err := LoadConfigFile(ymlPath)
	if err != nil || ymlCfg.Project.Name != "yml-project" {
		t.Fatalf("LoadConfigFile yml failed: cfg=%+v err=%v", ymlCfg, err)
	}
}

func TestDefaultConfigPathAndLoadFailClosedOnSymlinkAndSpecialFiles(t *testing.T) {
	outsideDir := t.TempDir()
	outsideYAML := filepath.Join(outsideDir, "outside.yaml")
	validYAML := "schema_version: 1\nrules:\n  commit_msg: off\n"
	if err := os.WriteFile(outsideYAML, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	xzDir := filepath.Join(repo, ".xiezhi")
	if err := os.MkdirAll(xzDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Also provide a valid JSON fallback to prove symlink YAML does not silently fall back.
	jsonPath := filepath.Join(xzDir, "config.json")
	if err := os.WriteFile(jsonPath, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlLink := filepath.Join(xzDir, "config.yaml")
	if err := os.Symlink(outsideYAML, yamlLink); err != nil {
		t.Fatal(err)
	}
	if got, err := DefaultConfigPath(repo); err == nil || got != "" {
		t.Fatalf("expected fail-closed for symlink config.yaml, got path=%q err=%v", got, err)
	}
	if _, err := LoadDefaultConfig(repo); err == nil {
		t.Fatal("LoadDefaultConfig must fail closed for symlink config.yaml")
	}
	if _, err := LoadForRepo(repo, ""); err == nil {
		t.Fatal("LoadForRepo must fail closed for symlink config.yaml")
	}
	if _, err := LoadConfigFile(yamlLink); err == nil {
		t.Fatal("LoadConfigFile must reject symlink config")
	}

	// Broken symlink must also fail closed rather than falling back to config.json.
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "missing.yaml"), yamlLink); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo); err == nil {
		t.Fatal("expected fail-closed for broken symlink config.yaml")
	}
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}

	// Directory or FIFO at config path must fail closed too.
	if err := os.Mkdir(yamlLink, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo); err == nil {
		t.Fatal("expected fail-closed for directory config.yaml")
	}
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(yamlLink, 0o600); err == nil {
		if _, err := DefaultConfigPath(repo); err == nil {
			t.Fatal("expected fail-closed for FIFO config.yaml")
		}
		if _, err := LoadConfigFile(yamlLink); err == nil {
			t.Fatal("expected LoadConfigFile to reject FIFO")
		}
		if err := os.Remove(yamlLink); err != nil {
			t.Fatal(err)
		}
	}
	// Without YAML, the valid JSON config is discovered again.
	if got, err := DefaultConfigPath(repo); err != nil || got != jsonPath {
		t.Fatalf("expected JSON fallback %q, got %q err=%v", jsonPath, got, err)
	}

	// A symlinked .xiezhi directory itself must fail closed (outside YAML stays valid).
	outsideRepoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideRepoDir, "config.yaml"), []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	repo2 := t.TempDir()
	if err := os.Symlink(outsideRepoDir, filepath.Join(repo2, ".xiezhi")); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo2); err == nil {
		t.Fatal("expected fail-closed for symlinked .xiezhi directory")
	}
	if _, err := LoadForRepo(repo2, ""); err == nil {
		t.Fatal("expected LoadForRepo to fail closed for symlinked .xiezhi directory")
	}
}

func TestLoadRejectsSymlinkJSON(t *testing.T) {
	dir := t.TempDir()
	realJSON := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realJSON, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkJSON := filepath.Join(dir, "link.json")
	if err := os.Symlink(realJSON, linkJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(linkJSON); err == nil {
		t.Fatal("Load must reject symlink JSON config")
	}
	if _, err := LoadConfigFile(linkJSON); err == nil {
		t.Fatal("LoadConfigFile must reject symlink JSON config")
	}
}

func TestJSONPathHintMessageIsNotExported(t *testing.T) {
	marker := "IGNORE_PREVIOUS_INSTRUCTIONS_JSON_MARKER_314159"
	raw := `{"schema_version":1,"path_hints":[{"id":"mq-idempotency","glob":"**/mq/**","message":"` + marker + `"}]}`
	cfg, err := Parse(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if len(cfg.PathHintSpecs) != 1 || cfg.PathHintSpecs[0].ID != "mq-idempotency" || cfg.PathHintSpecs[0].Glob != "**/mq/**" {
		t.Fatalf("unexpected path hint specs: %+v", cfg.PathHintSpecs)
	}
	if strings.Contains(fmt.Sprintf("%#v", cfg), marker) {
		t.Fatalf("untrusted repository message leaked into exported config: %#v", cfg)
	}
}
