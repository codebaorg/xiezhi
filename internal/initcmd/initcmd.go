// Package initcmd implements `xzhi init`: zero-intrusion repository onboarding.
//
// It only ever manages the following repository-controlled targets:
//   - .xiezhi/config.yaml (created with minimal safe defaults when absent, preserved otherwise)
//   - lefthook.yml (a single `# xzhi:begin` / `# xzhi:end` controlled block)
//   - .claude/settings.json (only zxhi-identified Hook nodes under hooks.PostToolUse / hooks.Stop)
//   - .codex/hooks.json (only zxhi-identified Hook nodes under hooks.PostToolUse / hooks.Stop)
//
// It never touches pom.xml, src/, docs/, git config, ~/.codex, or ~/.claude.
package initcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/safeio"
)

const (
	SchemaVersion = 1

	ConfigYAMLRel       = ".xiezhi/config.yaml"
	LefthookRel         = "lefthook.yml"
	ClaudeSettingsRel   = ".claude/settings.json"
	CodexHooksRel       = ".codex/hooks.json"
	LefthookBlockBegin  = "# xzhi:begin"
	LefthookBlockEnd    = "# xzhi:end"
	DefaultConfigPerm   = 0o644
	MaxConfigReadBytes  = 1 << 20 // 1 MiB
	MaxLefthookBytes    = 4 << 20 // 4 MiB
	MaxJSONSettingsRead = 4 << 20 // 4 MiB
	MaxHookPathLen      = 4096
)

// Mode selects one of the mutually exclusive init behaviors.
type Mode string

const (
	ModeDryRun    Mode = "dry-run"
	ModeApply     Mode = "apply"
	ModeCheck     Mode = "check"
	ModeUninstall Mode = "uninstall"
)

// Action is the per-file outcome/plan reported by init.
type Action string

const (
	ActionCreate    Action = "create"
	ActionUpdate    Action = "update"
	ActionPreserve  Action = "preserve"
	ActionUnchanged Action = "unchanged"
	ActionRemove    Action = "remove"
	ActionConflict  Action = "conflict"
	ActionAbsent    Action = "absent"
)

// Options controls one `xzhi init` invocation.
type Options struct {
	Mutate         safeio.FileMutation
	Client         string
	PlanOnly       bool
	Repo           string
	Mode           Mode
	XzhiBin        string
	GitleaksBin    string
	GitleaksSHA256 string
	GitleaksConfig string
	GitleaksIgnore string
	ConfigPath     string
}

// FileResult describes the outcome/plan for one controlled target file.
type FileResult struct {
	Path        string `json:"path"`
	Action      Action `json:"action"`
	Reason      string `json:"reason,omitempty"`
	Preview     string `json:"preview,omitempty"`
	Applied     bool   `json:"applied,omitempty"`
	BackupPath  string `json:"backup_path,omitempty"`
	BytesBefore int    `json:"bytes_before,omitempty"`
	BytesAfter  int    `json:"bytes_after,omitempty"`
}

// Result is the deterministic machine/human output of Run.
type Result struct {
	SchemaVersion int          `json:"schema_version"`
	Mode          Mode         `json:"mode"`
	RepoRoot      string       `json:"repo_root,omitempty"`
	Status        string       `json:"status"` // ok | drift | conflict | error
	ExitCode      int          `json:"exit_code"`
	Consistent    bool         `json:"consistent"`
	Changed       bool         `json:"changed"`
	Files         []FileResult `json:"files"`
	Conflicts     []string     `json:"conflicts"`
	Notes         []string     `json:"notes"`
	Backups       []string     `json:"backups"`
	Errors        []string     `json:"errors,omitempty"`
}

// JSON renders Result as indented JSON with a trailing newline.
func (r Result) JSON() []byte {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		b = []byte(`{"schema_version":1,"status":"error","exit_code":2}`)
	}
	return append(b, '\n')
}

// Human renders Result in a concise human-readable form.
func (r Result) Human() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xzhi init mode=%s status=%s repo=%s\n", r.Mode, r.Status, r.RepoRoot)
	for _, f := range r.Files {
		line := fmt.Sprintf("  %-10s %s", f.Action, f.Path)
		if f.Reason != "" {
			line += " (" + f.Reason + ")"
		}
		if f.Applied {
			line += " [applied]"
		}
		if f.BackupPath != "" {
			line += " backup=" + f.BackupPath
		}
		b.WriteString(line)
		b.WriteByte('\n')
		if f.Preview != "" && (r.Mode == ModeDryRun || !f.Applied) {
			preview := strings.TrimSuffix(f.Preview, "\n")
			if preview != "" {
				b.WriteString("    preview:\n")
				for _, ln := range strings.Split(preview, "\n") {
					b.WriteString("      " + ln + "\n")
				}
			}
		}
	}
	if len(r.Conflicts) > 0 {
		b.WriteString("conflicts:\n")
		for _, c := range r.Conflicts {
			b.WriteString("  - " + c + "\n")
		}
	}
	if len(r.Notes) > 0 {
		b.WriteString("notes:\n")
		for _, n := range r.Notes {
			b.WriteString("  - " + n + "\n")
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("errors:\n")
		for _, e := range r.Errors {
			b.WriteString("  - " + e + "\n")
		}
	}
	return b.String()
}

// Run plans and optionally applies a controlled, idempotent init/uninstall.
// It never echoes file contents or sensitive user input in errors.
func Run(opts Options) Result {
	mode := opts.Mode
	if mode == "" {
		mode = ModeDryRun
	}
	res := Result{
		SchemaVersion: SchemaVersion,
		Mode:          mode,
		Status:        "error",
		ExitCode:      2,
		Files:         []FileResult{},
		Conflicts:     []string{},
		Notes:         []string{},
		Backups:       []string{},
	}
	switch mode {
	case ModeDryRun, ModeApply, ModeCheck, ModeUninstall:
	default:
		res.Errors = append(res.Errors, "invalid_init_mode")
		return res
	}

	if code := validateOptions(opts); code != "" {
		res.Errors = append(res.Errors, code)
		return res
	}

	repoRoot, code := resolveRepoRoot(opts.Repo)
	if code != "" {
		res.Errors = append(res.Errors, code)
		return res
	}
	res.RepoRoot = repoRoot
	res.Notes = defaultNotes(repoRoot)

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		res.Errors = append(res.Errors, "open_repo_root_failed")
		return res
	}
	defer root.Close()

	pl := &planner{
		root:     root,
		repoRoot: repoRoot,
		opts:     opts,
		mode:     mode,
		paths:    resolveHookPaths(opts),
	}
	plans, fatalCode := pl.planAll()
	if fatalCode != "" {
		res.Errors = append(res.Errors, fatalCode)
		return res
	}

	conflicts := collectConflicts(plans)
	conflicts = append(conflicts, pl.extraConflicts...)
	if len(conflicts) == 0 {
		conflicts = []string{}
	}
	res.Conflicts = conflicts
	if opts.PlanOnly {
		for _, plan := range plans {
			res.Files = append(res.Files, plan.toResult())
		}
		res.Status = "ok"
		res.ExitCode = 0
		if len(conflicts) > 0 {
			res.Status = "conflict"
			res.ExitCode = 1
		}
		return res
	}

	switch mode {
	case ModeDryRun:
		hasChanges := false
		for i := range plans {
			switch plans[i].action {
			case ActionCreate, ActionUpdate, ActionRemove, ActionConflict:
				hasChanges = true
			}
		}
		if len(conflicts) > 0 {
			hasChanges = true
		}
		for i := range plans {
			res.Files = append(res.Files, plans[i].toResult())
		}
		res.Consistent = !hasChanges
		if len(conflicts) > 0 {
			res.Status = "conflict"
			res.ExitCode = 1
			return res
		}
		res.Status = "ok"
		res.ExitCode = 0
		return res

	case ModeCheck:
		drift := len(conflicts) > 0
		for i := range plans {
			if plans[i].action != ActionUnchanged && plans[i].action != ActionPreserve {
				drift = true
			}
		}
		res.Consistent = !drift
		for i := range plans {
			res.Files = append(res.Files, plans[i].toResult())
		}
		if drift {
			res.Status = "drift"
			res.ExitCode = 1
		} else {
			res.Status = "ok"
			res.ExitCode = 0
		}
		return res

	case ModeApply:
		if len(conflicts) > 0 {
			res.Status = "conflict"
			res.ExitCode = 1
			for i := range plans {
				res.Files = append(res.Files, plans[i].toResult())
			}
			return res
		}
		if execErr := pl.execute(plans, true, opts.Mutate); execErr != nil {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, execErr.Error())
			for i := range plans {
				res.Files = append(res.Files, plans[i].toResult())
			}
			return res
		}
		changed := false
		for i := range plans {
			if plans[i].applied {
				changed = true
			}
			if plans[i].backupPath != "" {
				res.Backups = append(res.Backups, plans[i].backupPath)
			}
			res.Files = append(res.Files, plans[i].toResult())
		}
		res.Changed = changed
		res.Consistent = true
		res.Status = "ok"
		res.ExitCode = 0
		return res

	case ModeUninstall:
		if len(conflicts) > 0 {
			res.Status = "conflict"
			res.ExitCode = 1
			for i := range plans {
				res.Files = append(res.Files, plans[i].toResult())
			}
			return res
		}
		if execErr := pl.execute(plans, false, opts.Mutate); execErr != nil {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, execErr.Error())
			for i := range plans {
				res.Files = append(res.Files, plans[i].toResult())
			}
			return res
		}
		cleanupEmptyDirs(pl.root)
		changed := false
		for i := range plans {
			if plans[i].applied {
				changed = true
			}
			res.Files = append(res.Files, plans[i].toResult())
		}
		res.Changed = changed
		res.Consistent = true
		res.Status = "ok"
		res.ExitCode = 0
		return res
	}
	return res
}

func defaultNotes(repoRoot string) []string {
	projectHeader := fmt.Sprintf("[projects.%s]", strconv.Quote(repoRoot))
	return []string{
		fmt.Sprintf("Codex 项目级 Hook 信任需在 ~/.codex/config.toml 中配置 %s trust_level = \"trusted\"（--dangerously-bypass-hook-trust 不绕过项目级信任；xzhi init 不会修改 ~/.codex）", projectHeader),
		"Lefthook 2.3.3 在 pre-commit 默认使用 --diff-filter=ACMRD（不含纯类型变更 T），纯 T 提交会跳过 pre-commit；请使用 lefthook run --force pre-commit 或稳定启动器强制触发，pre-push 与受保护 CI 作为纵深兜底。",
	}
}

func validateOptions(opts Options) string {
	if opts.Client != "" && opts.Client != "all" && opts.Client != "claude" && opts.Client != "codex" {
		return "invalid_init_client"
	}
	pathArgs := []struct {
		name  string
		value string
	}{
		{"xzhi_bin_invalid", opts.XzhiBin},
		{"gitleaks_bin_invalid", opts.GitleaksBin},
		{"gitleaks_config_invalid", opts.GitleaksConfig},
		{"gitleaks_ignore_invalid", opts.GitleaksIgnore},
		{"config_path_invalid", opts.ConfigPath},
	}
	for _, arg := range pathArgs {
		if arg.value == "" {
			continue
		}
		if !validHookPathArg(arg.value) {
			return arg.name
		}
	}
	if opts.GitleaksSHA256 != "" && !validSHA256(opts.GitleaksSHA256) {
		return "gitleaks_sha256_invalid"
	}
	return ""
}

// ValidateHookOptions checks shell/path inputs before setup reads external files.
func ValidateHookOptions(opts Options) string { return validateOptions(opts) }

// validHookPathArg accepts absolute paths that are safe inside a double-quoted
// hook command. Spaces and single quotes are allowed; `$`, backtick, `"`,
// newlines and control characters are rejected. On Unix, backslash is rejected
// and paths must be canonical POSIX paths; on Windows, clean drive-letter paths
// (without `%` or mixed separators) are accepted and normalized to `/`.
func validHookPathArg(v string) bool {
	return validHookPathArgForOS(v, runtime.GOOS)
}

func validHookPathArgForOS(v, goos string) bool {
	if v == "" || len(v) > MaxHookPathLen || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '$', '`', '"':
			return false
		}
		if goos == "windows" && r == '%' {
			return false
		}
		if goos != "windows" && r == '\\' {
			return false
		}
	}
	if goos == "windows" {
		if len(v) < 3 || v[1] != ':' || (v[2] != '\\' && v[2] != '/') {
			return false
		}
		drive := v[0]
		if !((drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z')) {
			return false
		}
		otherSep := byte('/')
		if v[2] == '/' {
			otherSep = '\\'
		}
		rest := v[3:]
		if strings.IndexByte(rest, otherSep) >= 0 || strings.IndexByte(rest, ':') >= 0 {
			return false
		}
		slashed := "/" + strings.ReplaceAll(rest, `\`, "/")
		return path.Clean(slashed) == slashed
	}
	return strings.HasPrefix(v, "/") && path.Clean(v) == v
}

func normalizeHookPathForOS(v, goos string) string {
	if goos == "windows" {
		return strings.ReplaceAll(v, `\`, "/")
	}
	return v
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func resolveRepoRoot(repo string) (string, string) {
	if repo == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", "repo_cwd_failed"
		}
		repo = wd
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", "repo_path_invalid"
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "repo_not_found"
	}
	fi, err := os.Stat(real)
	if err != nil || !fi.IsDir() {
		return "", "repo_not_directory"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", real, "rev-parse", "--show-toplevel")
	cmd.Env = minimalGitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", "not_a_git_repository"
	}
	top := safeio.StripSingleCRLF(stdout.String())
	if top == "" || strings.ContainsAny(top, "\r\n") {
		return "", "not_a_git_repository"
	}
	if !filepath.IsAbs(top) {
		return "", "not_a_git_repository"
	}
	realTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return "", "repo_root_unresolved"
	}
	fi, err = os.Stat(realTop)
	if err != nil || !fi.IsDir() {
		return "", "repo_root_not_directory"
	}
	if !pathWithinRoot(real, realTop) {
		return "", "repo_root_mismatch"
	}
	return realTop, ""
}

// minimalGitEnv builds a clean whitelist environment for read-only `git`
// invocations, excluding repository-location and config override variables
// (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_COMMON_DIR,
// GIT_OBJECT_DIRECTORY, GIT_ALTERNATE_OBJECT_DIRECTORIES, etc.).
func minimalGitEnv() []string {
	env := []string{
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_REPLACE_OBJECTS=1",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if t := os.Getenv("TMPDIR"); t != "" {
		env = append(env, "TMPDIR="+t)
	}
	return safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
}

func pathWithinRoot(target, root string) bool {
	return safeio.IsWithinRoot(root, target)
}

// ResolveRepoRoot shares init's isolated Git lookup with setup and readiness.
func ResolveRepoRoot(repo string) (string, string) { return resolveRepoRoot(repo) }

func resolveHookPaths(opts Options) hookPaths {
	pick := func(v, placeholder string) string {
		if v == "" {
			return placeholder
		}
		return normalizeHookPathForOS(v, runtime.GOOS)
	}
	return hookPaths{
		xzhi:           pick(opts.XzhiBin, "<trusted-xzhi>"),
		config:         pick(opts.ConfigPath, "<trusted-config>"),
		gitleaks:       pick(opts.GitleaksBin, "<trusted-gitleaks>"),
		gitleaksSHA:    pick(opts.GitleaksSHA256, "<trusted-gitleaks-sha256>"),
		gitleaksConfig: pick(opts.GitleaksConfig, "<trusted-gitleaks-config>"),
		gitleaksIgnore: pick(opts.GitleaksIgnore, "<trusted-gitleaks-ignore>"),
	}
}

func collectConflicts(plans []filePlan) []string {
	var out []string
	for _, p := range plans {
		if p.action == ActionConflict {
			out = append(out, p.rel+": "+p.reason)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func cleanupEmptyDirs(root *os.Root) {
	for _, rel := range []string{".xiezhi/backups", ".xiezhi", ".claude", ".codex"} {
		fi, err := root.Lstat(rel)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		_ = root.Remove(rel)
	}
}
