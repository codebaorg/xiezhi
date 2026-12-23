package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"xiezhi/internal/strictjson"
)

const (
	SchemaVersion          = 1
	MaxConfigBytes         = 256 << 10 // 256 KiB
	DefaultStepSec         = 30
	DefaultTotalSec        = 60
	DefaultMaxLines        = 50
	DefaultConfigYAMLRel   = ".xiezhi/config.yaml"
	DefaultConfigJSONRel   = ".xiezhi/config.json"
	maxProjectNameLen      = 256
	maxJavaRuntimeSpecLen  = 256
	maxPathHintMessageLen  = 256
	defaultGlobEngine      = "doublestar"
	maxPathHintGlobMessage = 4096
)

// ApprovedHintTemplates maps controlled template IDs to trusted short guidance strings.
var ApprovedHintTemplates = map[string]string{
	"mq-idempotency":  "MQ 变更提醒：请确认幂等键与乱序旧消息防覆盖策略。",
	"mybatis-xml":     "MyBatis XML 提醒：请避免 ${} 拼接、确认租户条件并关注索引命中。",
	"domain-boundary": "Domain 层提醒：请保持领域模型纯净，避免依赖 Spring/MyBatis/基础设施层。",
	"migration-sql":   "数据库迁移提醒：已发布脚本禁止修改/删除，请仅新增迁移并确认可回滚。",
	"api-contract":    "契约接口提醒：请确认兼容旧调用方，避免破坏性变更。",
}

// Config is the validated configuration (.xiezhi/config.yaml or .xiezhi/config.json).
type Config struct {
	SchemaVersion  int             `json:"schema_version"`
	GlobEngine     string          `json:"glob_engine"`
	Project        ProjectConfig   `json:"project"`
	Rules          RulesConfig     `json:"rules"`
	ProtectedPaths []ProtectedPath `json:"protected_paths"`
	PathHints      []string        `json:"path_hints"`
	PathHintSpecs  []PathHintSpec  `json:"-"`
	AgentHooks     AgentHooksCfg   `json:"agent_hooks"`
}

type ProjectConfig struct {
	Name        string            `json:"name"`
	BuildTool   string            `json:"build_tool"`
	JavaRuntime JavaRuntimeConfig `json:"java_runtime"`
}

type JavaRuntimeConfig struct {
	MvndJDK       string `json:"mvnd_jdk"`
	BuildJDK      string `json:"build_jdk"`
	RuleRunnerJDK string `json:"rule_runner_jdk"`
}

type RulesConfig struct {
	Gitleaks  string `json:"gitleaks"`
	Fastcheck string `json:"fastcheck"`
	CommitMsg string `json:"commit_msg"`
	PMD       string `json:"pmd"`
	Spotless  string `json:"spotless"`
	Archunit  string `json:"archunit"`
	Enforcer  string `json:"enforcer"`
}

type ProtectedPath struct {
	Pattern      string   `json:"pattern"`
	AllowActions []string `json:"allow_actions"`
}

// PathHintSpec is an optional structured path_hints entry exposing only {id, glob}.
// Repository input may carry a message field; it is shape-validated and discarded,
// never exported. Trusted guidance text always comes from ApprovedHintTemplates[id].
type PathHintSpec struct {
	ID   string `json:"id"`
	Glob string `json:"glob"`
}

type AgentHooksCfg struct {
	AllowContinue       bool `json:"allow_continue"`
	StopMaxRetries      int  `json:"stop_max_retries"`
	StepTimeoutSeconds  int  `json:"step_timeout_seconds"`
	TotalTimeoutSeconds int  `json:"total_timeout_seconds"`
	MaxOutputLines      int  `json:"max_output_lines"`
}

// Default returns the built-in safe defaults when no config file is provided.
func Default() Config {
	return Config{
		SchemaVersion: SchemaVersion,
		GlobEngine:    defaultGlobEngine,
		Rules: RulesConfig{
			Gitleaks:  "block",
			Fastcheck: "warn",
			CommitMsg: "block",
			PMD:       "warn",
			Spotless:  "warn",
			Archunit:  "warn",
			Enforcer:  "warn",
		},
		ProtectedPaths: []ProtectedPath{
			{Pattern: "**/src/main/resources/db/migration/V*.sql", AllowActions: []string{"add"}},
			{Pattern: "**/*-api/src/main/java/**", AllowActions: []string{"add", "modify"}},
		},
		PathHints: []string{"mq-idempotency", "mybatis-xml", "domain-boundary", "migration-sql", "api-contract"},
		AgentHooks: AgentHooksCfg{
			AllowContinue:       false,
			StopMaxRetries:      0,
			StepTimeoutSeconds:  DefaultStepSec,
			TotalTimeoutSeconds: DefaultTotalSec,
			MaxOutputLines:      DefaultMaxLines,
		},
	}
}

// Load reads and strictly validates a JSON config file.
// An explicit missing path always returns an error (never silently falls back).
func Load(path string) (Config, error) {
	f, err := openRegularConfigFile(path)
	if err != nil {
		return Config{}, err
	}
	defer f.Close()
	return Parse(f)
}

// LoadConfigFile loads an explicit config file, choosing the strict parser by extension.
// Explicit missing or unreadable paths always return an error (never fall back silently).
func LoadConfigFile(path string) (Config, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		f, err := openRegularConfigFile(path)
		if err != nil {
			return Config{}, err
		}
		defer f.Close()
		return ParseYAML(f)
	case ".json":
		return Load(path)
	default:
		return Config{}, fmt.Errorf("unsupported_config_extension")
	}
}

func openRegularConfigFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("config_symlink_rejected")
		}
		return nil, fmt.Errorf("config_open_failed")
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("config_stat_failed")
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("config_not_regular_file")
	}
	return f, nil
}

// DefaultConfigPath probes repoRoot for .xiezhi/config.yaml then .xiezhi/config.json.
// It returns "" when no default config file exists. Existing symlinks, broken links,
// directories, FIFOs, or stat errors fail closed with an explicit error instead of
// silently falling back to the built-in defaults.
func DefaultConfigPath(repoRoot string) (string, error) {
	if repoRoot == "" {
		return "", nil
	}
	xzDir := filepath.Join(repoRoot, ".xiezhi")
	dfi, err := os.Lstat(xzDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("config_dir_stat_failed")
	}
	if dfi.Mode()&os.ModeSymlink != 0 || !dfi.IsDir() {
		return "", fmt.Errorf("config_dir_not_regular_directory")
	}
	candidates := []string{
		filepath.Join(repoRoot, filepath.FromSlash(DefaultConfigYAMLRel)),
		filepath.Join(repoRoot, filepath.FromSlash(DefaultConfigJSONRel)),
	}
	for _, p := range candidates {
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", fmt.Errorf("config_path_stat_failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("config_path_not_regular")
		}
		return p, nil
	}
	return "", nil
}

// LoadDefaultConfig loads the discovered default config for repoRoot, or returns the
// built-in safe defaults when no config file exists. Invalid discovered files still error.
func LoadDefaultConfig(repoRoot string) (Config, error) {
	p, err := DefaultConfigPath(repoRoot)
	if err != nil {
		return Config{}, err
	}
	if p == "" {
		return Default(), nil
	}
	return LoadConfigFile(p)
}

// LoadForRepo loads explicitPath when provided (missing => ERROR), otherwise probes the
// repository default path and falls back to the built-in safe defaults when absent.
func LoadForRepo(repoRoot, explicitPath string) (Config, error) {
	if explicitPath != "" {
		return LoadConfigFile(explicitPath)
	}
	return LoadDefaultConfig(repoRoot)
}

func Parse(r io.Reader) (Config, error) {
	data, err := strictjson.ReadBounded(r, MaxConfigBytes)
	if err != nil {
		return Config{}, fmt.Errorf("invalid_config: %w", err)
	}
	// Reject explicit JSON null on any top-level config field.
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return Config{}, fmt.Errorf("invalid_config: %w", err)
	}
	var rawTop map[string]json.RawMessage
	if err := json.Unmarshal(strictjson.TrimJSONSpace(data), &rawTop); err != nil {
		return Config{}, fmt.Errorf("invalid_config: %w", strictjson.ErrInvalidJSONSyntax)
	}
	if rv, ok := rawTop["rules"]; ok {
		if err := strictjson.RejectNullKeys(rv, nil); err != nil {
			return Config{}, fmt.Errorf("invalid_config_rules: %w", err)
		}
	}
	if av, ok := rawTop["agent_hooks"]; ok {
		if err := strictjson.RejectNullKeys(av, nil); err != nil {
			return Config{}, fmt.Errorf("invalid_config_agent_hooks: %w", err)
		}
	}
	if pv, ok := rawTop["protected_paths"]; ok {
		var elems []json.RawMessage
		if err := json.Unmarshal(strictjson.TrimJSONSpace(pv), &elems); err != nil {
			return Config{}, fmt.Errorf("invalid_config_protected_paths")
		}
		for _, el := range elems {
			if bytes.Equal(strictjson.TrimJSONSpace(el), []byte("null")) {
				return Config{}, fmt.Errorf("invalid_config_protected_paths: %w", strictjson.ErrNullNotAllowed)
			}
			if err := strictjson.RejectNullKeys(el, nil); err != nil {
				return Config{}, fmt.Errorf("invalid_config_protected_paths: %w", err)
			}
		}
	}
	if pv, ok := rawTop["project"]; ok {
		if err := strictjson.RejectNullKeys(pv, nil); err != nil {
			return Config{}, fmt.Errorf("invalid_config_project: %w", err)
		}
		var rawProj map[string]json.RawMessage
		if err := json.Unmarshal(strictjson.TrimJSONSpace(pv), &rawProj); err != nil {
			return Config{}, fmt.Errorf("invalid_config_project: %w", strictjson.ErrInvalidJSONSyntax)
		}
		if jr, ok := rawProj["java_runtime"]; ok {
			if err := strictjson.RejectNullKeys(jr, nil); err != nil {
				return Config{}, fmt.Errorf("invalid_config_java_runtime: %w", err)
			}
		}
	}

	var w configWire
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{
		MaxBytes: MaxConfigBytes, MaxDepth: 16, MaxElements: 4000,
	}, &w); err != nil {
		return Config{}, fmt.Errorf("invalid_config: %w", err)
	}
	return w.toConfig()
}

type configWire struct {
	SchemaVersion  *int                `json:"schema_version"`
	GlobEngine     *string             `json:"glob_engine"`
	Project        *projectWire        `json:"project"`
	Rules          *rulesWire          `json:"rules"`
	ProtectedPaths []protectedPathWire `json:"protected_paths"`
	PathHints      []json.RawMessage   `json:"path_hints"`
	AgentHooks     *agentHooksWire     `json:"agent_hooks"`
}

type projectWire struct {
	Name        *string          `json:"name"`
	BuildTool   *string          `json:"build_tool"`
	JavaRuntime *javaRuntimeWire `json:"java_runtime"`
}

type javaRuntimeWire struct {
	MvndJDK       *string `json:"mvnd_jdk"`
	BuildJDK      *string `json:"build_jdk"`
	RuleRunnerJDK *string `json:"rule_runner_jdk"`
}

type rulesWire struct {
	Gitleaks  *string `json:"gitleaks"`
	Fastcheck *string `json:"fastcheck"`
	CommitMsg *string `json:"commit_msg"`
	PMD       *string `json:"pmd"`
	Spotless  *string `json:"spotless"`
	Archunit  *string `json:"archunit"`
	Enforcer  *string `json:"enforcer"`
}

type protectedPathWire struct {
	Pattern      *string  `json:"pattern"`
	AllowActions []string `json:"allow_actions"`
}

type agentHooksWire struct {
	AllowContinue       *bool `json:"allow_continue"`
	StopMaxRetries      *int  `json:"stop_max_retries"`
	StepTimeoutSeconds  *int  `json:"step_timeout_seconds"`
	TotalTimeoutSeconds *int  `json:"total_timeout_seconds"`
	MaxOutputLines      *int  `json:"max_output_lines"`
}

type pathHintWire struct {
	ID      *string `json:"id"`
	Glob    *string `json:"glob"`
	Message *string `json:"message"`
}

func (w configWire) toConfig() (Config, error) {
	if w.SchemaVersion == nil || *w.SchemaVersion != SchemaVersion {
		return Config{}, fmt.Errorf("unsupported_schema_version")
	}
	cfg := Default()
	if w.GlobEngine != nil {
		if *w.GlobEngine != defaultGlobEngine {
			return Config{}, fmt.Errorf("unsupported_glob_engine")
		}
		cfg.GlobEngine = *w.GlobEngine
	}
	if w.Project != nil {
		p := cfg.Project
		if w.Project.Name != nil {
			if err := validateBoundedConfigText(*w.Project.Name, maxProjectNameLen); err != nil {
				return Config{}, fmt.Errorf("invalid_project_name")
			}
			p.Name = *w.Project.Name
		}
		if w.Project.BuildTool != nil {
			switch *w.Project.BuildTool {
			case "", "mvnd", "mvn":
				p.BuildTool = *w.Project.BuildTool
			default:
				return Config{}, fmt.Errorf("invalid_build_tool")
			}
		}
		if w.Project.JavaRuntime != nil {
			jr := p.JavaRuntime
			if w.Project.JavaRuntime.MvndJDK != nil {
				if err := validateBoundedConfigText(*w.Project.JavaRuntime.MvndJDK, maxJavaRuntimeSpecLen); err != nil {
					return Config{}, fmt.Errorf("invalid_java_runtime")
				}
				jr.MvndJDK = *w.Project.JavaRuntime.MvndJDK
			}
			if w.Project.JavaRuntime.BuildJDK != nil {
				if err := validateBoundedConfigText(*w.Project.JavaRuntime.BuildJDK, maxJavaRuntimeSpecLen); err != nil {
					return Config{}, fmt.Errorf("invalid_java_runtime")
				}
				jr.BuildJDK = *w.Project.JavaRuntime.BuildJDK
			}
			if w.Project.JavaRuntime.RuleRunnerJDK != nil {
				if err := validateBoundedConfigText(*w.Project.JavaRuntime.RuleRunnerJDK, maxJavaRuntimeSpecLen); err != nil {
					return Config{}, fmt.Errorf("invalid_java_runtime")
				}
				jr.RuleRunnerJDK = *w.Project.JavaRuntime.RuleRunnerJDK
			}
			p.JavaRuntime = jr
		}
		cfg.Project = p
	}
	if w.Rules != nil {
		if w.Rules.Gitleaks != nil {
			if *w.Rules.Gitleaks != "block" {
				return Config{}, fmt.Errorf("gitleaks_rule_must_be_block")
			}
			cfg.Rules.Gitleaks = *w.Rules.Gitleaks
		}
		if w.Rules.Fastcheck != nil {
			if !validRuleLevel(*w.Rules.Fastcheck) {
				return Config{}, fmt.Errorf("invalid_fastcheck_level")
			}
			cfg.Rules.Fastcheck = *w.Rules.Fastcheck
		}
		if w.Rules.CommitMsg != nil {
			if !validRuleLevel(*w.Rules.CommitMsg) {
				return Config{}, fmt.Errorf("invalid_commit_msg_level")
			}
			cfg.Rules.CommitMsg = *w.Rules.CommitMsg
		}
		if w.Rules.PMD != nil {
			if !validRuleLevel(*w.Rules.PMD) {
				return Config{}, fmt.Errorf("invalid_pmd_level")
			}
			cfg.Rules.PMD = *w.Rules.PMD
		}
		if w.Rules.Spotless != nil {
			if !validRuleLevel(*w.Rules.Spotless) {
				return Config{}, fmt.Errorf("invalid_spotless_level")
			}
			cfg.Rules.Spotless = *w.Rules.Spotless
		}
		if w.Rules.Archunit != nil {
			if !validRuleLevel(*w.Rules.Archunit) {
				return Config{}, fmt.Errorf("invalid_archunit_level")
			}
			cfg.Rules.Archunit = *w.Rules.Archunit
		}
		if w.Rules.Enforcer != nil {
			if !validRuleLevel(*w.Rules.Enforcer) {
				return Config{}, fmt.Errorf("invalid_enforcer_level")
			}
			cfg.Rules.Enforcer = *w.Rules.Enforcer
		}
	}
	if w.ProtectedPaths != nil {
		pp := make([]ProtectedPath, 0, len(w.ProtectedPaths))
		for _, p := range w.ProtectedPaths {
			if p.Pattern == nil || p.AllowActions == nil {
				return Config{}, fmt.Errorf("protected_path_missing_required_field")
			}
			if err := ValidateGlob(*p.Pattern); err != nil {
				return Config{}, err
			}
			acts := make([]string, 0, len(p.AllowActions))
			for _, a := range p.AllowActions {
				if !validAction(a) {
					return Config{}, fmt.Errorf("invalid_protected_action")
				}
				acts = append(acts, strings.ToLower(a))
			}
			pp = append(pp, ProtectedPath{Pattern: *p.Pattern, AllowActions: acts})
		}
		cfg.ProtectedPaths = pp
	}
	if w.PathHints != nil {
		seen := make(map[string]struct{}, len(w.PathHints))
		hints := make([]string, 0, len(w.PathHints))
		specs := make([]PathHintSpec, 0)
		for _, raw := range w.PathHints {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
				return Config{}, fmt.Errorf("invalid_path_hints: %w", strictjson.ErrNullNotAllowed)
			}
			switch trimmed[0] {
			case '"':
				var id string
				if err := json.Unmarshal(trimmed, &id); err != nil {
					return Config{}, fmt.Errorf("invalid_path_hints")
				}
				if _, ok := ApprovedHintTemplates[id]; !ok {
					return Config{}, fmt.Errorf("unapproved_path_hint_id")
				}
				if _, dup := seen[id]; dup {
					return Config{}, fmt.Errorf("duplicate_path_hint_id")
				}
				seen[id] = struct{}{}
				hints = append(hints, id)
			case '{':
				var ph pathHintWire
				if err := strictjson.UnmarshalStrict(trimmed, strictjson.Options{
					MaxBytes: maxPathHintGlobMessage, MaxDepth: 4, MaxElements: 64,
				}, &ph); err != nil {
					return Config{}, fmt.Errorf("invalid_path_hint_entry: %w", err)
				}
				if ph.ID == nil || ph.Glob == nil {
					return Config{}, fmt.Errorf("path_hint_missing_required_field")
				}
				// Repository-supplied message text is never trusted/exported: validate
				// shape only, then discard it and use ApprovedHintTemplates[id].
				if ph.Message != nil {
					if err := validatePathHintMessage(*ph.Message); err != nil {
						return Config{}, err
					}
				}
				id := *ph.ID
				if _, ok := ApprovedHintTemplates[id]; !ok {
					return Config{}, fmt.Errorf("unapproved_path_hint_id")
				}
				if _, dup := seen[id]; dup {
					return Config{}, fmt.Errorf("duplicate_path_hint_id")
				}
				if err := ValidateGlob(*ph.Glob); err != nil {
					return Config{}, fmt.Errorf("invalid_path_hint_glob")
				}
				seen[id] = struct{}{}
				hints = append(hints, id)
				specs = append(specs, PathHintSpec{ID: id, Glob: *ph.Glob})
			default:
				return Config{}, fmt.Errorf("invalid_path_hints")
			}
		}
		cfg.PathHints = hints
		cfg.PathHintSpecs = specs
	}
	if w.AgentHooks != nil {
		ah := cfg.AgentHooks
		if w.AgentHooks.AllowContinue != nil {
			ah.AllowContinue = *w.AgentHooks.AllowContinue
		}
		if w.AgentHooks.StopMaxRetries != nil {
			ah.StopMaxRetries = *w.AgentHooks.StopMaxRetries
		}
		if w.AgentHooks.StepTimeoutSeconds != nil {
			ah.StepTimeoutSeconds = *w.AgentHooks.StepTimeoutSeconds
		}
		if w.AgentHooks.TotalTimeoutSeconds != nil {
			ah.TotalTimeoutSeconds = *w.AgentHooks.TotalTimeoutSeconds
		}
		if w.AgentHooks.MaxOutputLines != nil {
			ah.MaxOutputLines = *w.AgentHooks.MaxOutputLines
		}
		if !ah.AllowContinue && ah.StopMaxRetries != 0 {
			return Config{}, fmt.Errorf("stop_max_retries_must_be_zero_when_disabled")
		}
		if ah.AllowContinue && (ah.StopMaxRetries < 1 || ah.StopMaxRetries > 2) {
			return Config{}, fmt.Errorf("stop_max_retries_out_of_range")
		}
		if ah.StepTimeoutSeconds < 1 || ah.StepTimeoutSeconds > 60 {
			return Config{}, fmt.Errorf("step_timeout_out_of_range")
		}
		if ah.TotalTimeoutSeconds < ah.StepTimeoutSeconds || ah.TotalTimeoutSeconds > 120 {
			return Config{}, fmt.Errorf("total_timeout_out_of_range")
		}
		if ah.MaxOutputLines < 1 || ah.MaxOutputLines > 100 {
			return Config{}, fmt.Errorf("max_output_lines_out_of_range")
		}
		cfg.AgentHooks = ah
	}
	return cfg, nil
}

func validRuleLevel(s string) bool {
	return s == "off" || s == "warn" || s == "block"
}

// validAction supports the canonical action set (copy is checked as add; specify "add").
func validAction(s string) bool {
	switch strings.ToLower(s) {
	case "add", "modify", "delete", "rename":
		return true
	default:
		return false
	}
}

func validateBoundedConfigText(s string, maxRunes int) error {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxRunes {
		return fmt.Errorf("invalid_text_length")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("invalid_control_character")
		}
	}
	return nil
}

func validatePathHintMessage(s string) error {
	if s == "" {
		return fmt.Errorf("path_hint_message_empty")
	}
	return validateBoundedConfigText(s, maxPathHintMessageLen)
}
