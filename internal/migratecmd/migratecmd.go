// Package migratecmd implements `xzhi migrate`: safe schema_version evolution
// for .xiezhi/config.yaml (NOT database migration).
//
// Security guarantees:
//   - Dry-run is the default mode and performs strictly zero writes.
//   - Apply creates an atomic backup under .xiezhi/backups/ before atomically
//     replacing the target file (temp file + fsync + rename).
//   - Rejects raw "..", "\", control chars, symlinks, and non-regular files via
//     Lstat + os.OpenRoot + O_NOFOLLOW|O_NONBLOCK.
//   - Enforces strict YAML parsing (via internal/config) both before and after
//     migration, rejecting unknown fields, duplicate keys, anchors, and nulls.
//   - Safety invariants fail-closed (ERROR/2, zero writes):
//       * rules.gitleaks must remain "block"
//       * agent_hooks.allow_continue must never silently flip false -> true
//       * agent_hooks.stop_max_retries must never silently increase from 0 -> >0
//   - Repeated --apply runs are strictly idempotent (changed: false, no backup).
//   - Output reports only changed fields and versions, never raw file contents
//     or environment variables.
package migratecmd

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"xiezhi/internal/config"
	"xiezhi/internal/verdict"
)

const (
	// CurrentSchemaVersion is the production target schema version exposed by the CLI.
	CurrentSchemaVersion = config.SchemaVersion // 1
	ModeDryRun           = "dry-run"
	ModeApply            = "apply"
	DefaultConfigRel     = config.DefaultConfigYAMLRel // ".xiezhi/config.yaml"
	BackupsDirRel        = ".xiezhi/backups"
	MaxConfigBytes       = config.MaxYAMLConfigBytes // 64 KiB
	maxPathLen           = 4096
)

// Options configures a single `xzhi migrate` invocation.
type Options struct {
	Repo         string
	ConfigPath   string
	ToVersion    int
	ToVersionSet bool
	DryRun       bool
	Apply        bool
}

// Change describes a single schema/normalization change without leaking file contents.
type Change struct {
	Field  string `json:"field"`
	Action string `json:"action"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Note   string `json:"note,omitempty"`
}

// Result is the structured output of `xzhi migrate`.
type Result struct {
	SchemaVersion int            `json:"schema_version"`
	Mode          string         `json:"mode"`
	Status        verdict.Status `json:"status"`
	ExitCode      int            `json:"exit_code"`
	Reason        string         `json:"reason"`
	ConfigPath    string         `json:"config_path,omitempty"`
	FromVersion   int            `json:"from_version,omitempty"`
	ToVersion     int            `json:"to_version,omitempty"`
	Changed       bool           `json:"changed"`
	Applied       bool           `json:"applied,omitempty"`
	BackupPath    string         `json:"backup_path,omitempty"`
	Changes       []Change       `json:"changes"`
	Warnings      []string       `json:"warnings,omitempty"`
	Errors        []string       `json:"errors,omitempty"`
}

// JSON renders Result as indented JSON with a trailing newline.
func (r Result) JSON() []byte {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return []byte(`{"schema_version":1,"status":"ERROR","exit_code":2,"reason":"json_marshal_failed"}` + "\n")
	}
	return append(b, '\n')
}

// Human renders Result in a concise human-readable form.
func (r Result) Human() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xzhi migrate mode=%s status=%s reason=%s changed=%t", r.Mode, r.Status, r.Reason, r.Changed)
	if r.FromVersion > 0 || r.ToVersion > 0 {
		fmt.Fprintf(&b, " version=%d->%d", r.FromVersion, r.ToVersion)
	}
	b.WriteByte('\n')
	if r.ConfigPath != "" {
		fmt.Fprintf(&b, "config: %s\n", r.ConfigPath)
	}
	if r.BackupPath != "" {
		fmt.Fprintf(&b, "backup: %s\n", r.BackupPath)
	}
	for _, c := range r.Changes {
		line := fmt.Sprintf("  %-10s %s", c.Action, c.Field)
		if c.From != "" || c.To != "" {
			line += fmt.Sprintf(" (%s -> %s)", c.From, c.To)
		}
		if c.Note != "" {
			line += " [" + c.Note + "]"
		}
		b.WriteString(line + "\n")
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "error: %s\n", e)
	}
	return b.String()
}

// migrationStep transforms a validated config snapshot from FromVersion to ToVersion.
type migrationStep struct {
	FromVersion int
	ToVersion   int
	Apply       func(cfg config.Config) (next config.Config, changes []Change, warnings []string, err error)
	Validate    func(data []byte) (config.Config, error)
	Render      func(cfg config.Config) []byte
}

type registry struct {
	maxVersion int
	steps      map[int]migrationStep // keyed by FromVersion
}

func defaultRegistry() *registry {
	return &registry{
		maxVersion: CurrentSchemaVersion,
		steps:      map[int]migrationStep{},
	}
}

// Run validates and optionally migrates .xiezhi/config.yaml using the
// production schema registry (currently capped at schema_version: 1).
func Run(opts Options) Result {
	return runWithRegistry(opts, defaultRegistry())
}

func runWithRegistry(opts Options, reg *registry) Result {
	res := Result{
		SchemaVersion: CurrentSchemaVersion,
		Mode:          ModeDryRun,
		Status:        verdict.StatusError,
		ExitCode:      2,
		Changes:       []Change{},
	}
	if opts.DryRun && opts.Apply {
		res.Reason = "conflicting_modes"
		res.Errors = append(res.Errors, "conflicting_modes")
		return res
	}
	if opts.Apply {
		res.Mode = ModeApply
	}

	toVer := CurrentSchemaVersion
	if opts.ToVersionSet || opts.ToVersion != 0 {
		toVer = opts.ToVersion
	}
	res.ToVersion = toVer
	if toVer < 1 || toVer > reg.maxVersion {
		res.Reason = "unsupported_target_version"
		res.Errors = append(res.Errors, "unsupported_target_version")
		return res
	}

	rootDir, cfgRel, backupRootDir, backupDirRel, err := resolvePaths(opts)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.ConfigPath = filepath.Join(rootDir, filepath.FromSlash(cfgRel))

	if err := preflightDirs(rootDir, cfgRel, backupRootDir, backupDirRel); err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		res.Reason = "open_root_failed"
		res.Errors = append(res.Errors, "open_root_failed")
		return res
	}
	defer root.Close()

	raw, perm, err := readRegularBounded(root, cfgRel, MaxConfigBytes)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	beforeCfg, fromVer, err := parseStrictInput(raw, reg)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.FromVersion = fromVer

	if fromVer > toVer {
		res.Reason = "downgrade_not_supported"
		res.Errors = append(res.Errors, "downgrade_not_supported")
		return res
	}

	curCfg := beforeCfg
	var changes []Change
	var warnings []string
	var targetStep migrationStep
	hasTargetStep := false
	if toVer > 1 {
		for _, step := range reg.steps {
			if step.ToVersion == toVer {
				targetStep = step
				hasTargetStep = true
				break
			}
		}
	}

	// Check deprecated fields on v1 source configs.
	if fromVer == 1 && hasDeprecatedPathHintMessage(raw) {
		changes = append(changes, Change{
			Field:  "path_hints[].message",
			Action: "deprecated",
			Note:   "untrusted_message_discarded_use_approved_id",
		})
		warnings = append(warnings, "deprecated_field: path_hints[].message is ignored; use approved hint IDs only")
	}

	for v := fromVer; v < toVer; v++ {
		step, ok := reg.steps[v]
		if !ok {
			res.Reason = "migration_path_missing"
			res.Errors = append(res.Errors, "migration_path_missing")
			return res
		}
		nextCfg, sc, sw, sErr := step.Apply(curCfg)
		if sErr != nil {
			res.Reason = sErr.Error()
			res.Errors = append(res.Errors, sErr.Error())
			return res
		}
		changes = append(changes, sc...)
		warnings = append(warnings, sw...)
		curCfg = nextCfg
		targetStep = step
		hasTargetStep = true
	}

	// Safety invariants must hold before serialization and after re-parsing.
	if err := checkSafetyInvariants(beforeCfg, curCfg); err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	var outBytes []byte
	if hasTargetStep && targetStep.Render != nil {
		outBytes = targetStep.Render(curCfg)
	} else {
		outBytes = RenderCanonicalYAML(curCfg)
	}

	var reparsed config.Config
	if hasTargetStep && targetStep.Validate != nil {
		reparsed, err = targetStep.Validate(outBytes)
	} else {
		reparsed, err = config.ParseYAMLBytes(outBytes)
	}
	if err != nil {
		res.Reason = "migrated_config_invalid"
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	if err := checkSafetyInvariants(beforeCfg, reparsed); err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	if bytes.Equal(raw, outBytes) {
		res.Status = verdict.StatusPass
		res.ExitCode = 0
		res.Reason = "already_up_to_date"
		res.Changed = false
		res.Warnings = warnings
		return res
	}

	if len(changes) == 0 {
		changes = append(changes, Change{
			Field:  "config.yaml",
			Action: "normalize",
			From:   fmt.Sprintf("schema_version:%d", fromVer),
			To:     fmt.Sprintf("schema_version:%d", toVer),
			Note:   "canonical_yaml_formatting_and_explicit_defaults",
		})
	} else if !reflect.DeepEqual(beforeCfg, reparsed) && fromVer == toVer {
		changes = append(changes, Change{
			Field:  "config.yaml",
			Action: "normalize",
			Note:   "canonical_defaults_applied",
		})
	}
	res.Changes = changes
	res.Warnings = warnings
	res.Changed = true

	if res.Mode == ModeDryRun {
		res.Status = verdict.StatusPass
		res.ExitCode = 0
		res.Reason = "dry_run_migration_planned"
		return res
	}

	backupPath, err := writeBackupAtomic(backupRootDir, backupDirRel, path.Base(cfgRel), raw, perm)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.BackupPath = backupPath

	if err := atomicWriteConfig(root, cfgRel, outBytes, perm); err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	res.Applied = true
	res.Status = verdict.StatusPass
	res.ExitCode = 0
	res.Reason = "migration_applied"
	return res
}

func resolvePaths(opts Options) (rootDir, cfgRel, backupRootDir, backupDirRel string, err error) {
	if opts.Repo != "" {
		if err := validateRawPath(opts.Repo); err != nil {
			return "", "", "", "", errors.New("repo_path_invalid")
		}
	}
	if opts.ConfigPath != "" {
		if err := validateRawPath(opts.ConfigPath); err != nil {
			return "", "", "", "", errors.New("config_path_invalid")
		}
	}

	if opts.ConfigPath != "" {
		cfgAbs, aErr := filepath.Abs(opts.ConfigPath)
		if aErr != nil {
			return "", "", "", "", errors.New("config_path_invalid")
		}
		if ext := strings.ToLower(filepath.Ext(cfgAbs)); ext != ".yaml" && ext != ".yml" {
			return "", "", "", "", errors.New("unsupported_config_extension")
		}
		if opts.Repo != "" {
			repoAbs, rErr := filepath.Abs(opts.Repo)
			if rErr != nil {
				return "", "", "", "", errors.New("repo_path_invalid")
			}
			rel, relErr := filepath.Rel(repoAbs, cfgAbs)
			if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				return "", "", "", "", errors.New("config_outside_repo")
			}
			relSlash := filepath.ToSlash(rel)
			return repoAbs, relSlash, repoAbs, BackupsDirRel, nil
		}
		cfgDir := filepath.Dir(cfgAbs)
		cfgBase := filepath.Base(cfgAbs)
		if filepath.Base(cfgDir) == ".xiezhi" {
			repoAbs := filepath.Dir(cfgDir)
			return repoAbs, ".xiezhi/" + cfgBase, repoAbs, BackupsDirRel, nil
		}
		return cfgDir, cfgBase, cfgDir, BackupsDirRel, nil
	}

	repo := opts.Repo
	if repo == "" {
		wd, wErr := os.Getwd()
		if wErr != nil {
			return "", "", "", "", errors.New("repo_cwd_failed")
		}
		repo = wd
	}
	repoAbs, aErr := filepath.Abs(repo)
	if aErr != nil {
		return "", "", "", "", errors.New("repo_path_invalid")
	}
	return repoAbs, DefaultConfigRel, repoAbs, BackupsDirRel, nil
}

func validateRawPath(raw string) error {
	if raw == "" || len(raw) > maxPathLen || !utf8.ValidString(raw) {
		return errors.New("invalid_path")
	}
	if strings.ContainsRune(raw, '\\') {
		return errors.New("invalid_path")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid_path")
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." {
			return errors.New("invalid_path")
		}
	}
	return nil
}

func isVerifiedDarwinRootAlias(p string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	var want string
	switch p {
	case "/tmp":
		want = "/private/tmp"
	case "/var":
		want = "/private/var"
	default:
		return false
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	return resolved == want
}

func validateNoSymlinkChain(absPath string) error {
	if !filepath.IsAbs(absPath) {
		return errors.New("path_not_absolute")
	}
	cleaned := filepath.Clean(absPath)
	rel, err := filepath.Rel("/", cleaned)
	if err != nil {
		return errors.New("path_invalid")
	}
	if rel == "." {
		return nil
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path_invalid")
		}
		cur += "/" + seg
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return errors.New("path_not_found")
			}
			return errors.New("path_stat_failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if i == 0 && isVerifiedDarwinRootAlias(cur) {
				continue
			}
			if i == len(segs)-1 {
				return errors.New("symlink_rejected")
			}
			return errors.New("symlink_parent_rejected")
		}
		if i < len(segs)-1 && !fi.IsDir() {
			return errors.New("parent_not_directory")
		}
	}
	return nil
}

func preflightDirs(rootDir, cfgRel, backupRootDir, backupDirRel string) error {
	if err := validateNoSymlinkChain(rootDir); err != nil {
		switch err.Error() {
		case "path_not_found":
			return errors.New("repo_not_found")
		case "symlink_rejected":
			return errors.New("repo_symlink_rejected")
		case "symlink_parent_rejected":
			return errors.New("repo_symlink_parent_rejected")
		case "parent_not_directory":
			return errors.New("repo_parent_not_directory")
		default:
			return errors.New("repo_stat_failed")
		}
	}
	rfi, err := os.Lstat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("repo_not_found")
		}
		return errors.New("repo_stat_failed")
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return errors.New("repo_symlink_rejected")
	}
	if !rfi.IsDir() {
		return errors.New("repo_not_directory")
	}

	// Check every parent directory component of cfgRel inside rootDir.
	parts := strings.Split(cfgRel, "/")
	cur := rootDir
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return errors.New("config_not_found")
			}
			return errors.New("config_parent_stat_failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("config_parent_symlink_rejected")
		}
		if !fi.IsDir() {
			return errors.New("config_parent_not_directory")
		}
	}

	// Preflight backup dir path components (if they exist).
	bParts := strings.Split(backupDirRel, "/")
	bCur := backupRootDir
	for _, p := range bParts {
		bCur = filepath.Join(bCur, p)
		fi, lErr := os.Lstat(bCur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				break
			}
			return errors.New("backup_dir_stat_failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("backup_dir_symlink_rejected")
		}
		if !fi.IsDir() {
			return errors.New("backup_dir_not_directory")
		}
	}
	return nil
}

func readRegularBounded(root *os.Root, rel string, maxBytes int64) ([]byte, os.FileMode, error) {
	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, errors.New("config_not_found")
		}
		return nil, 0, errors.New("config_stat_failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, 0, errors.New("config_symlink_rejected")
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, errors.New("config_not_regular_file")
	}
	if fi.Size() > maxBytes {
		return nil, 0, errors.New("config_too_large")
	}

	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, 0, errors.New("config_symlink_rejected")
		}
		return nil, 0, errors.New("config_open_failed")
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, 0, errors.New("config_stat_failed")
	}
	if !ffi.Mode().IsRegular() {
		return nil, 0, errors.New("config_not_regular_file")
	}
	if ffi.Size() > maxBytes {
		return nil, 0, errors.New("config_too_large")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, 0, errors.New("config_read_failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, 0, errors.New("config_too_large")
	}
	return data, ffi.Mode().Perm(), nil
}

func parseStrictInput(raw []byte, reg *registry) (config.Config, int, error) {
	sv, ok := peekSchemaVersion(raw)
	if !ok {
		// Delegate to strict parser so malformed YAML/unknown errors surface cleanly.
		_, err := config.ParseYAMLBytes(raw)
		if err != nil {
			return config.Config{}, 0, err
		}
		return config.Config{}, 0, errors.New("missing_schema_version")
	}
	if sv == 1 {
		cfg, err := config.ParseYAMLBytes(raw)
		if err != nil {
			return config.Config{}, 1, err
		}
		return cfg, 1, nil
	}
	if sv > 1 && sv <= reg.maxVersion {
		// Look up the step that targets sv to reuse its validator.
		for _, step := range reg.steps {
			if step.ToVersion == sv && step.Validate != nil {
				cfg, err := step.Validate(raw)
				if err != nil {
					return config.Config{}, sv, err
				}
				return cfg, sv, nil
			}
		}
	}
	return config.Config{}, sv, errors.New("unsupported_schema_version")
}

func peekSchemaVersion(raw []byte) (int, bool) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "schema_version:") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "schema_version:"))
			if idx := strings.IndexByte(rest, '#'); idx >= 0 {
				rest = strings.TrimSpace(rest[:idx])
			}
			v, err := strconv.Atoi(rest)
			if err != nil {
				return 0, false
			}
			return v, true
		}
	}
	return 0, false
}

func hasDeprecatedPathHintMessage(raw []byte) bool {
	inHints := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			inHints = strings.HasPrefix(trimmed, "path_hints:")
			continue
		}
		if inHints {
			check := strings.TrimLeft(trimmed, "- ")
			if strings.HasPrefix(check, "message:") {
				return true
			}
		}
	}
	return false
}

func checkSafetyInvariants(before, after config.Config) error {
	if after.Rules.Gitleaks != "block" {
		return errors.New("invariant_gitleaks_must_be_block")
	}
	if before.Rules.Gitleaks == "block" && after.Rules.Gitleaks != "block" {
		return errors.New("invariant_gitleaks_downgrade_rejected")
	}
	if !before.AgentHooks.AllowContinue && after.AgentHooks.AllowContinue {
		return errors.New("invariant_allow_continue_weakened")
	}
	if before.AgentHooks.StopMaxRetries == 0 && after.AgentHooks.StopMaxRetries > 0 {
		return errors.New("invariant_stop_max_retries_weakened")
	}
	return nil
}

// RenderCanonicalYAML serializes a validated Config into deterministic strict
// schema_version: 1 YAML matching `internal/config.ParseYAMLBytes`.
func RenderCanonicalYAML(cfg config.Config) []byte {
	var b bytes.Buffer
	sv := cfg.SchemaVersion
	if sv == 0 {
		sv = config.SchemaVersion
	}
	fmt.Fprintf(&b, "schema_version: %d\n", sv)
	ge := cfg.GlobEngine
	if ge == "" {
		ge = "doublestar"
	}
	fmt.Fprintf(&b, "glob_engine: %s\n", yamlScalar(ge))

	if cfg.Project.Name != "" || cfg.Project.BuildTool != "" ||
		cfg.Project.JavaRuntime.MvndJDK != "" || cfg.Project.JavaRuntime.BuildJDK != "" || cfg.Project.JavaRuntime.RuleRunnerJDK != "" {
		b.WriteString("project:\n")
		if cfg.Project.Name != "" {
			fmt.Fprintf(&b, "  name: %s\n", strconv.Quote(cfg.Project.Name))
		}
		if cfg.Project.BuildTool != "" {
			fmt.Fprintf(&b, "  build_tool: %s\n", yamlScalar(cfg.Project.BuildTool))
		}
		jr := cfg.Project.JavaRuntime
		if jr.MvndJDK != "" || jr.BuildJDK != "" || jr.RuleRunnerJDK != "" {
			b.WriteString("  java_runtime:\n")
			if jr.MvndJDK != "" {
				fmt.Fprintf(&b, "    mvnd_jdk: %s\n", yamlScalar(jr.MvndJDK))
			}
			if jr.BuildJDK != "" {
				fmt.Fprintf(&b, "    build_jdk: %s\n", yamlScalar(jr.BuildJDK))
			}
			if jr.RuleRunnerJDK != "" {
				fmt.Fprintf(&b, "    rule_runner_jdk: %s\n", yamlScalar(jr.RuleRunnerJDK))
			}
		}
	}

	b.WriteString("rules:\n")
	fmt.Fprintf(&b, "  gitleaks: %s\n", yamlScalar(cfg.Rules.Gitleaks))
	fmt.Fprintf(&b, "  fastcheck: %s\n", yamlScalar(cfg.Rules.Fastcheck))
	fmt.Fprintf(&b, "  commit_msg: %s\n", yamlScalar(cfg.Rules.CommitMsg))
	fmt.Fprintf(&b, "  pmd: %s\n", yamlScalar(cfg.Rules.PMD))
	fmt.Fprintf(&b, "  spotless: %s\n", yamlScalar(cfg.Rules.Spotless))
	fmt.Fprintf(&b, "  archunit: %s\n", yamlScalar(cfg.Rules.Archunit))
	fmt.Fprintf(&b, "  enforcer: %s\n", yamlScalar(cfg.Rules.Enforcer))

	if len(cfg.ProtectedPaths) == 0 {
		b.WriteString("protected_paths: []\n")
	} else {
		b.WriteString("protected_paths:\n")
		for _, pp := range cfg.ProtectedPaths {
			fmt.Fprintf(&b, "  - pattern: %s\n", strconv.Quote(pp.Pattern))
			b.WriteString("    allow_actions: [")
			for i, a := range pp.AllowActions {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(strconv.Quote(a))
			}
			b.WriteString("]\n")
		}
	}

	if len(cfg.PathHints) == 0 {
		b.WriteString("path_hints: []\n")
	} else {
		specByID := make(map[string]string, len(cfg.PathHintSpecs))
		for _, s := range cfg.PathHintSpecs {
			specByID[s.ID] = s.Glob
		}
		b.WriteString("path_hints:\n")
		for _, id := range cfg.PathHints {
			if g, ok := specByID[id]; ok {
				fmt.Fprintf(&b, "  - id: %s\n", yamlScalar(id))
				fmt.Fprintf(&b, "    glob: %s\n", strconv.Quote(g))
			} else {
				fmt.Fprintf(&b, "  - %s\n", yamlScalar(id))
			}
		}
	}

	b.WriteString("agent_hooks:\n")
	fmt.Fprintf(&b, "  allow_continue: %t\n", cfg.AgentHooks.AllowContinue)
	fmt.Fprintf(&b, "  stop_max_retries: %d\n", cfg.AgentHooks.StopMaxRetries)
	fmt.Fprintf(&b, "  step_timeout_seconds: %d\n", cfg.AgentHooks.StepTimeoutSeconds)
	fmt.Fprintf(&b, "  total_timeout_seconds: %d\n", cfg.AgentHooks.TotalTimeoutSeconds)
	fmt.Fprintf(&b, "  max_output_lines: %d\n", cfg.AgentHooks.MaxOutputLines)
	return b.Bytes()
}

func yamlScalar(s string) string {
	if s == "" {
		return `""`
	}
	if s == "true" || s == "false" || s == "null" || s == "~" {
		return strconv.Quote(s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '/' {
			continue
		}
		return strconv.Quote(s)
	}
	// Quote integer and negative integer strings so YAML keeps them as strings.
	intStart := 0
	if s[0] == '-' {
		intStart = 1
	}
	if intStart < len(s) {
		allDigits := true
		for i := intStart; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return strconv.Quote(s)
		}
	}
	return s
}

func writeBackupAtomic(backupRootDir, backupDirRel, baseName string, data []byte, perm os.FileMode) (string, error) {
	bRoot, err := os.OpenRoot(backupRootDir)
	if err != nil {
		return "", errors.New("backup_root_open_failed")
	}
	defer bRoot.Close()

	if err := ensureParentDirs(bRoot, backupDirRel+"/placeholder"); err != nil {
		return "", errors.New("backup_dir_create_failed")
	}
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	base := backupDirRel + "/" + ts + "-" + baseName + ".bak"
	for n := 0; n < 1000; n++ {
		candidate := base
		if n > 0 {
			candidate = fmt.Sprintf("%s.%d", base, n)
		}
		f, openErr := bRoot.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
		if openErr != nil {
			if errors.Is(openErr, os.ErrExist) {
				continue
			}
			return "", errors.New("backup_write_failed")
		}
		cleanup := func() {
			_ = f.Close()
			_ = bRoot.Remove(candidate)
		}
		if _, err := f.Write(data); err != nil {
			cleanup()
			return "", errors.New("backup_write_failed")
		}
		if err := f.Chmod(perm); err != nil {
			cleanup()
			return "", errors.New("backup_write_failed")
		}
		if err := f.Sync(); err != nil {
			cleanup()
			return "", errors.New("backup_write_failed")
		}
		if err := f.Close(); err != nil {
			_ = bRoot.Remove(candidate)
			return "", errors.New("backup_write_failed")
		}
		return filepath.Join(backupRootDir, filepath.FromSlash(candidate)), nil
	}
	return "", errors.New("backup_collision_limit_exceeded")
}

func ensureParentDirs(root *os.Root, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, err := root.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return errors.New("symlink_parent_rejected")
			}
			if !fi.IsDir() {
				return errors.New("parent_not_directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if mkErr := root.Mkdir(cur, 0o755); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				fi2, lErr := root.Lstat(cur)
				if lErr != nil || fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
					return errors.New("parent_not_directory")
				}
				continue
			}
			return mkErr
		}
	}
	return nil
}

func atomicWriteConfig(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") {
		return errors.New("target_path_invalid")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("target_path_invalid")
		}
	}
	if err := ensureParentDirs(root, rel); err != nil {
		return err
	}
	dir := path.Dir(rel)
	base := path.Base(rel)
	var tmpRel string
	var f *os.File
	for attempt := 0; attempt < 32; attempt++ {
		suf, err := randomHex(8)
		if err != nil {
			return err
		}
		name := "." + base + ".xzhi-tmp-" + suf
		if dir == "." {
			tmpRel = name
		} else {
			tmpRel = dir + "/" + name
		}
		var oErr error
		f, oErr = root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
		if oErr == nil {
			break
		}
		if errors.Is(oErr, os.ErrExist) {
			continue
		}
		return oErr
	}
	if f == nil {
		return errors.New("temp_file_create_failed")
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if fi, err := root.Lstat(rel); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = root.Remove(tmpRel)
			return errors.New("target_not_regular")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
