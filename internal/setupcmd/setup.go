// Package setupcmd coordinates existing init/sync planners and owned Git hooks.
package setupcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"xiezhi/internal/architecture"
	"xiezhi/internal/initcmd"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/synccmd"
)

const StatePath = ".git/xzhi-setup-state.json"

var events = []string{"pre-commit", "commit-msg", "pre-push"}

type Options struct {
	Repo, Manifest, RulesPack, Launcher, Version, Client, Mode, Architecture string
	GitleaksBin, GitleaksSHA256, GitleaksConfig, GitleaksIgnore              string
}

type Result struct {
	SchemaVersion int                    `json:"schema_version"`
	RepoRoot      string                 `json:"repo_root,omitempty"`
	Mode          string                 `json:"mode"`
	Status        string                 `json:"status"`
	ExitCode      int                    `json:"exit_code"`
	Changed       bool                   `json:"changed"`
	Readiness     map[string]string      `json:"readiness"`
	Candidate     *architecture.Bindings `json:"architecture_candidate,omitempty"`
	PolicyDigest  string                 `json:"policy_digest,omitempty"`
	BindingSHA256 string                 `json:"binding_sha256,omitempty"`
	Init          *initcmd.Result        `json:"init,omitempty"`
	Sync          *synccmd.Result        `json:"sync,omitempty"`
	Error         string                 `json:"error,omitempty"`

	rawRepo  string // caller's --repo for Human() next-step commands
	client   string // caller's --client for Human() next-step commands
	archFlag string // caller's --architecture for Human() next-step commands
}

type State struct {
	SchemaVersion  int               `json:"schema_version"`
	Manifest       string            `json:"manifest"`
	ManifestSHA256 string            `json:"manifest_sha256"`
	RulesPack      string            `json:"rules_pack"`
	RulesSHA256    string            `json:"rules_sha256"`
	Client         string            `json:"client"`
	Hooks          map[string]string `json:"hooks"`
	BindingSHA256  string            `json:"binding_sha256,omitempty"`
	BindingOwned   bool              `json:"binding_owned,omitempty"`
}

// QuoteCLIArg quotes a CLI argument for the current OS shell using a strict safe allowlist.
func QuoteCLIArg(s string) string {
	return QuoteCLIArgForOS(s, runtime.GOOS)
}

func escapePowerShellSingleQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201a', '\u201b':
			b.WriteRune(r)
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// QuoteCLIArgForOS quotes a CLI argument for the target OS shell (PowerShell on Windows, POSIX sh elsewhere).
// Only arguments with no leading #/~ (or @ on PowerShell) composed solely of strict safe characters remain unquoted.
func QuoteCLIArgForOS(s, goos string) string {
	if s == "" {
		return "."
	}
	if goos == "windows" {
		if isSafeUnquotedArg(s, true) {
			return s
		}
		return escapePowerShellSingleQuoted(s)
	}
	if isSafeUnquotedArg(s, false) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeUnquotedArg(s string, windows bool) bool {
	if s == "" {
		return false
	}
	if s[0] == '#' || s[0] == '~' || (windows && s[0] == '@') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '/' || c == ':' || c == '-' ||
			(windows && c == '\\')
		if !ok {
			return false
		}
	}
	return true
}

func (r Result) repoArg() string {
	if r.rawRepo != "" {
		return QuoteCLIArg(r.rawRepo)
	}
	return "."
}

func (r Result) clientFlag() string {
	// Only echo validated client values so malformed input can never inject shell tokens.
	if r.client == "claude" || r.client == "codex" {
		return " --client " + r.client
	}
	return ""
}

func (r Result) archFlagArg() string {
	if r.archFlag != "" {
		return " --architecture " + QuoteCLIArg(r.archFlag)
	}
	return ""
}

func (r Result) JSON() []byte { b, _ := json.MarshalIndent(r, "", "  "); return append(b, '\n') }
func (r Result) Human() string {
	summary := fmt.Sprintf("xzhi setup mode=%s status=%s git_hooks=%s architecture=%s agent_hosts=UNVERIFIED\n", r.Mode, r.Status, r.Readiness["git_hooks"], r.Readiness["architecture"])
	if r.Error != "" {
		summary += r.Error + "\n"
	} else {
		summary += "\n"
	}
	if r.Init != nil {
		for _, c := range r.Init.Conflicts {
			summary += "init conflict: " + c + "\n"
		}
		for _, e := range r.Init.Errors {
			summary += "init error: " + e + "\n"
		}
	}
	if r.Sync != nil {
		for _, c := range r.Sync.Conflicts {
			summary += "sync conflict: " + c + "\n"
		}
		for _, e := range r.Sync.Errors {
			summary += "sync error: " + e + "\n"
		}
	}
	if r.Candidate != nil {
		b, _ := json.MarshalIndent(r.Candidate, "", "  ")
		summary += "Architecture candidate (requires confirmation)\n" + string(b) + "\n"
	}
	repoArg := r.repoArg()
	setupBase := "xzhi setup --repo " + repoArg + r.clientFlag()
	if r.Error != "" {
		summary += "Hint: " + errorHint(r.Error, repoArg, setupBase, r.archFlagArg()) + "\n"
		return summary
	}
	switch r.Mode {
	case "dry-run":
		if r.Candidate != nil {
			summary += "Next: 请先审阅上方架构候选绑定并保存为 archunit-bindings.json，再执行 " + setupBase + " --architecture archunit-bindings.json --apply（或省略 --architecture 仅先应用 Git hooks）\n"
		} else {
			summary += "Next: 确认上述改动无误后执行 " + setupBase + r.archFlagArg() + " --apply\n"
		}
	case "apply":
		if r.Status == "ready" || r.Status == "incomplete" || r.Status == "ok" {
			docCmd := "xzhi doctor --repo " + repoArg + " --stage pre-commit --strict"
			if r.Candidate != nil {
				summary += "Next: 运行 " + docCmd + " 验证首条检查已就绪；确认架构候选绑定并保存为 archunit-bindings.json 后，可执行 " + setupBase + " --architecture archunit-bindings.json --apply 补全架构检查\n"
			} else {
				summary += "Next: 运行 " + docCmd + " 验证首条检查已就绪\n"
			}
		}
	}
	return summary
}

func errorHint(code, repoArg, setupBase, archFlagArg string) string {
	switch code {
	case "custom_hooks_path_requires_manual_integration":
		return "检测到目标仓库（" + repoArg + "）自定义 git config core.hooksPath，请先核对并选择手工集成或取消该配置后再重试"
	case "existing_hook_conflict":
		return "目标仓库（" + repoArg + "）的 .git/hooks/ 存在非 xzhi 托管的钩子文件，请先备份或迁移后再执行 setup"
	case "shared_or_nonstandard_git_directory":
		return "仅支持独立标准 Git 仓库目录（不支持 linked worktree 或非标准 .git 目录）"
	case "setup_client_change_requires_uninstall":
		return "切换 --client 前请先执行 xzhi setup --repo " + repoArg + " --uninstall"
	case "architecture_binding_conflict":
		return "仓库已有手动维护的架构绑定文件，请移除 --architecture 或手工更新该文件"
	case "init_preflight_failed", "sync_preflight_failed":
		return "请先处理上述 conflict/error 后重新运行 " + setupBase + archFlagArg + " --dry-run"
	default:
		return "请先修复上述错误后重新运行 " + setupBase + archFlagArg + " --dry-run"
	}
}

func cleanEnv() []string {
	out := []string{}
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if !strings.HasPrefix(strings.ToUpper(k), "GIT_") && !strings.HasPrefix(strings.ToUpper(k), "LEFTHOOK") {
			out = append(out, e)
		}
	}
	return append(out, "GIT_TERMINAL_PROMPT=0")
}

// CheckHookDir performs a read-only preflight of the repository's Git directory and hooks configuration.
func CheckHookDir(ctx context.Context, repo string) error {
	return hookDir(ctx, repo)
}

// CheckUnmanagedHooks checks for existing unmanaged Git hooks when no setup state is present.
func CheckUnmanagedHooks(repo string) error {
	root, err := os.OpenRoot(repo)
	if err != nil {
		return errors.New("open_repo_failed")
	}
	defer root.Close()
	hookPaths := make([]string, 0, len(events))
	for _, event := range events {
		hookPaths = append(hookPaths, ".git/hooks/"+event)
	}
	snapshots, err := capture(root, hookPaths)
	if err != nil {
		return errors.New("setup_snapshot_failed")
	}
	for _, event := range events {
		if snapshots[".git/hooks/"+event].data != nil {
			return errors.New("existing_hook_conflict")
		}
	}
	return nil
}

func hookDir(ctx context.Context, repo string) error {
	fi, err := os.Lstat(filepath.Join(repo, ".git"))
	if err != nil || !fi.IsDir() || safeio.IsReparsePoint(fi) {
		return errors.New("shared_or_nonstandard_git_directory")
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "worktree", "list", "--porcelain", "-z")
	cmd.Env = cleanEnv()
	worktrees, err := cmd.Output()
	if err != nil {
		return errors.New("worktree_lookup_failed")
	}
	count := 0
	for _, field := range bytes.Split(worktrees, []byte{0}) {
		if bytes.HasPrefix(field, []byte("worktree ")) {
			count++
		}
	}
	if count != 1 {
		return errors.New("shared_or_nonstandard_git_directory")
	}
	cmd = exec.CommandContext(ctx, "git", "-C", repo, "config", "--get", "core.hooksPath")
	cmd.Env = cleanEnv()
	if out, err := cmd.Output(); err == nil || len(out) > 0 {
		return errors.New("custom_hooks_path_requires_manual_integration")
	} else {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return errors.New("hooks_path_lookup_failed")
		}
	}
	cmd = exec.CommandContext(ctx, "git", "-C", repo, "rev-parse", "--git-path", "hooks")
	cmd.Env = cleanEnv()
	out, err := cmd.Output()
	if err != nil {
		return errors.New("hooks_path_lookup_failed")
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		p = filepath.Join(repo, p)
	}
	if filepath.Clean(p) != filepath.Join(repo, ".git", "hooks") {
		return errors.New("shared_or_nonstandard_git_directory")
	}
	fi, err = os.Lstat(p)
	if err == nil && (!fi.IsDir() || safeio.IsReparsePoint(fi)) {
		return errors.New("hooks_directory_invalid")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("hooks_directory_invalid")
	}
	return nil
}

func ReadState(repo string) (State, error) {
	data, err := architecture.Read(filepath.Join(repo, StatePath))
	if err != nil {
		return State{}, err
	}
	return parseState(data)
}

func parseState(data []byte) (State, error) {
	var s State
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{MaxBytes: architecture.MaxBytes, MaxDepth: 8, MaxElements: 128}, &s); err != nil || s.SchemaVersion != 1 || len(s.Hooks) != 3 || (s.Client != "claude" && s.Client != "codex" && s.Client != "all") {
		return s, errors.New("setup_state_invalid")
	}
	if s.BindingOwned && !xzruntime.ValidToolSHA256(s.BindingSHA256) {
		return s, errors.New("setup_state_invalid")
	}
	for _, e := range events {
		if !xzruntime.ValidToolSHA256(s.Hooks[e]) {
			return s, errors.New("setup_state_invalid")
		}
	}
	return s, nil
}

func hookScript(launcher, repo, event string) []byte {
	// Both paths have already passed init's shell-path validation.
	return []byte("#!/bin/sh\n# xzhi managed Git hook\nexec \"" + filepath.ToSlash(launcher) + "\" hook-run --repo \"" + filepath.ToSlash(repo) + "\" --event " + event + " -- \"$@\"\n")
}

func Run(ctx context.Context, o Options) (res Result) {
	if o.Mode == "" {
		o.Mode = "dry-run"
	}
	if o.Client == "" {
		o.Client = "all"
	}
	res = Result{
		SchemaVersion: 1,
		Mode:          o.Mode,
		Status:        "error",
		ExitCode:      2,
		Readiness:     map[string]string{"runtime": "UNVERIFIED", "git_hooks": "NOT_READY", "architecture": "UNCONFIRMED", "claude": "UNVERIFIED", "codex": "UNVERIFIED"},
		rawRepo:       o.Repo,
		client:        o.Client,
		archFlag:      o.Architecture,
	}
	fail := func(code string) Result { res.Error = code; res.Status = "error"; res.ExitCode = 2; return res }
	if o.Mode != "dry-run" && o.Mode != "apply" && o.Mode != "check" && o.Mode != "uninstall" {
		return fail("invalid_setup_mode")
	}
	if code := initcmd.ValidateHookOptions(initcmd.Options{Client: o.Client, XzhiBin: o.Launcher, GitleaksBin: o.GitleaksBin, GitleaksSHA256: o.GitleaksSHA256, GitleaksConfig: o.GitleaksConfig, GitleaksIgnore: o.GitleaksIgnore}); code != "" {
		return fail(code)
	}
	repo, code := initcmd.ResolveRepoRoot(o.Repo)
	if code != "" {
		return fail(code)
	}
	o.Repo = repo
	res.RepoRoot = repo
	if err := hookDir(ctx, repo); err != nil {
		return fail(err.Error())
	}
	root, err := os.OpenRoot(repo)
	if err != nil {
		return fail("open_repo_failed")
	}
	defer root.Close()
	if o.Mode == "apply" || o.Mode == "uninstall" {
		gitRoot, err := root.OpenRoot(".git")
		if err != nil {
			return fail("git_directory_invalid")
		}
		defer gitRoot.Close()
		lock, err := safeio.OpenLockFile(filepath.Join(repo, ".git"), gitRoot, "xzhi-setup.lock")
		if err != nil {
			return fail("setup_lock_failed")
		}
		defer lock.Close()
		if err := safeio.TryLockExclusive(lock); err != nil {
			return fail("setup_busy")
		}
		defer safeio.UnlockFile(lock)
	}
	managedPaths := []string{architecture.FileName}
	for _, event := range events {
		managedPaths = append(managedPaths, ".git/hooks/"+event)
	}
	managedPaths = append(managedPaths, synccmd.StatePath, StatePath)
	snapshots, err := capture(root, managedPaths)
	if err != nil {
		return fail("setup_snapshot_failed")
	}
	var old State
	hadState := snapshots[StatePath].data != nil
	if hadState {
		old, err = parseState(snapshots[StatePath].data)
		if err != nil {
			return fail("setup_state_invalid")
		}
	}
	if hadState && o.Mode != "uninstall" && old.Client != o.Client {
		return fail("setup_client_change_requires_uninstall")
	}
	for _, event := range events {
		b := snapshots[".git/hooks/"+event].data
		if b != nil && (!hadState || architecture.Digest(b) != old.Hooks[event]) {
			return fail("existing_hook_conflict")
		}
		if hadState && b == nil {
			if o.Mode == "uninstall" {
				return fail("managed_hook_drift")
			}
		}
	}
	if o.Mode == "uninstall" && !hadState {
		res.Status = "absent"
		res.ExitCode = 0
		return res
	}
	var manifest xzruntime.Manifest
	var manifestData []byte
	var pack rulespack.Pack
	if o.Mode != "uninstall" {
		o.Manifest, err = xzruntime.ResolveManifestPath(o.Manifest)
		if err != nil {
			return fail(err.Error())
		}
		manifest, err = xzruntime.LoadManifest(o.Manifest)
		if err != nil {
			return fail("manifest_invalid")
		}
		for _, entry := range manifest.Tools {
			if err := xzruntime.VerifyTool(entry); err != nil {
				return fail("manifest_tool_verify_failed")
			}
		}
		for _, name := range []string{"xzhi", "gitleaks", "lefthook"} {
			if _, ok := manifest.Tools[name]; !ok {
				return fail("manifest_" + name + "_missing")
			}
		}
		manifestData, err = architecture.Read(o.Manifest)
		if err != nil {
			return fail("manifest_unreadable")
		}
		if o.Launcher == "" {
			o.Launcher = filepath.Join(filepath.Dir(o.Manifest), "bin", "xzhi-launcher")
			if strings.EqualFold(filepath.Ext(manifest.Tools["xzhi"].Path), ".exe") {
				o.Launcher += ".exe"
			}
		}
		launcherInfo, launcherErr := os.Lstat(o.Launcher)
		if launcherErr != nil || safeio.IsReparsePoint(launcherInfo) || !safeio.IsExecutableFile(o.Launcher, launcherInfo) {
			return fail("launcher_not_executable")
		}
		if o.RulesPack == "" {
			o.RulesPack = os.Getenv(rulespack.EnvRulesPack)
		}
		pack, err = rulespack.Verify(rulespack.VerifyOptions{PackDir: o.RulesPack, CurrentXzhiVersion: o.Version})
		if err != nil {
			return fail("rules_pack_invalid")
		}
		o.RulesPack = pack.ResolvedDir
		if o.GitleaksBin == "" {
			o.GitleaksBin = manifest.Tools["gitleaks"].Path
			o.GitleaksSHA256 = manifest.Tools["gitleaks"].SHA256
		}
		if o.GitleaksConfig == "" {
			o.GitleaksConfig, _ = pack.FilePath("gitleaks/default.toml")
		}
		if o.GitleaksIgnore == "" {
			o.GitleaksIgnore, _ = pack.FilePath("gitleaks/approved.ignore")
		}
		if o.GitleaksConfig == "" || o.GitleaksIgnore == "" || o.GitleaksSHA256 == "" {
			return fail("trusted_gitleaks_parameters_required")
		}
		if err := xzruntime.VerifyTool(xzruntime.ToolEntry{Path: o.GitleaksBin, Version: "configured", SHA256: o.GitleaksSHA256}); err != nil {
			return fail("gitleaks_verify_failed")
		}
		for _, p := range []string{o.GitleaksConfig, o.GitleaksIgnore} {
			if _, err := architecture.Read(p); err != nil {
				return fail("gitleaks_config_invalid")
			}
		}
		res.Readiness["runtime"] = "READY"
	} else {
		o.Client = old.Client
	}
	initOpts := initcmd.Options{Repo: repo, Mode: initcmd.ModeApply, PlanOnly: true, Client: o.Client, XzhiBin: o.Launcher, ConfigPath: filepath.Join(repo, initcmd.ConfigYAMLRel), GitleaksBin: o.GitleaksBin, GitleaksSHA256: o.GitleaksSHA256, GitleaksConfig: o.GitleaksConfig, GitleaksIgnore: o.GitleaksIgnore}
	syncOpts := synccmd.Options{Repo: repo, Source: o.RulesPack, Client: synccmd.Client(o.Client), Mode: synccmd.ModeApply, ManifestPath: o.Manifest}
	if o.Mode == "uninstall" {
		initOpts.Mode = initcmd.ModeUninstall
		syncOpts.Mode = synccmd.ModeUninstall
		syncOpts.Source = ""
	}
	ir := initcmd.Run(initOpts)
	res.Init = &ir
	if ir.ExitCode != 0 || len(ir.Conflicts) > 0 {
		return fail("init_preflight_failed")
	}
	// Plan sync once and reuse the exact validated plan during commit (avoids running rulesync twice).
	syncPlan := synccmd.PlanSync(ctx, syncOpts)
	sr := syncPlan.Result
	res.Sync = &sr
	if sr.ExitCode != 0 || len(sr.Conflicts) > 0 {
		return fail("sync_preflight_failed")
	}
	var binding []byte
	originalBinding := snapshots[architecture.FileName].data
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "ls-files", "-z", "--", architecture.FileName)
	cmd.Env = cleanEnv()
	tracked, err := cmd.Output()
	if err != nil {
		return fail("architecture_tracking_lookup_failed")
	}
	owned := old.BindingOwned && len(tracked) == 0
	if owned && architecture.Digest(originalBinding) != old.BindingSHA256 {
		return fail("architecture_binding_drift")
	}
	if o.Mode != "uninstall" {
		binding = originalBinding
		if o.Architecture != "" {
			binding, err = architecture.Read(o.Architecture)
			if err != nil {
				return fail(err.Error())
			}
			if !bytes.Equal(binding, originalBinding) {
				if (originalBinding != nil || len(tracked) != 0) && !owned {
					return fail("architecture_binding_conflict")
				}
				owned = true
			}
		}
		if binding != nil {
			b, e := architecture.Parse(binding)
			if e != nil {
				return fail(e.Error())
			}
			declaration, ok := pack.FilePath(architecture.PolicyName)
			if !ok {
				return fail("architecture_binding_not_supported")
			}
			dec, e := architecture.Read(declaration)
			if e != nil {
				return fail(e.Error())
			}
			config, e := architecture.Read(pack.ArchUnitConfigPath())
			if e != nil {
				return fail(e.Error())
			}
			if _, e := architecture.Apply(config, dec, b); e != nil {
				return fail(e.Error())
			}
			res.BindingSHA256 = architecture.Digest(binding)
			res.PolicyDigest = architecture.PolicyDigest(pack.ManifestSHA256, res.BindingSHA256)
			res.Readiness["architecture"] = "CONFIGURED"
		} else {
			candidate, e := architecture.Scan(repo)
			if e != nil {
				return fail(e.Error())
			}
			res.Candidate = &candidate
		}
	}
	desired := map[string][]byte{}
	if o.Mode != "uninstall" {
		for _, event := range events {
			desired[".git/hooks/"+event] = hookScript(o.Launcher, repo, event)
		}
		state := State{SchemaVersion: 1, Manifest: o.Manifest, ManifestSHA256: architecture.Digest(manifestData), RulesPack: o.RulesPack, RulesSHA256: pack.ManifestSHA256, Client: o.Client, Hooks: map[string]string{}, BindingSHA256: res.BindingSHA256, BindingOwned: owned}
		for _, event := range events {
			state.Hooks[event] = architecture.Digest(desired[".git/hooks/"+event])
		}
		desired[StatePath], _ = json.MarshalIndent(state, "", "  ")
		desired[StatePath] = append(desired[StatePath], '\n')
		if owned {
			desired[architecture.FileName] = binding
		}
	} else {
		for _, event := range events {
			desired[".git/hooks/"+event] = nil
		}
		desired[StatePath] = nil
		if owned {
			desired[architecture.FileName] = nil
		}
	}
	paths := []string{}
	for _, f := range ir.Files {
		paths = append(paths, f.Path)
		if f.Action == initcmd.ActionCreate || f.Action == initcmd.ActionUpdate || f.Action == initcmd.ActionRemove {
			res.Changed = true
		}
	}
	for _, f := range sr.Files {
		paths = append(paths, f.Path)
		if f.Action == synccmd.ActionCreate || f.Action == synccmd.ActionUpdate || f.Action == synccmd.ActionRemove {
			res.Changed = true
		}
	}
	needsWrite := func(p string, data []byte) bool {
		before := snapshots[p]
		return (before.data == nil) != (data == nil) || !bytes.Equal(before.data, data) ||
			(data != nil && runtime.GOOS != "windows" && strings.HasPrefix(p, ".git/hooks/") && before.perm&0o111 == 0)
	}
	for p, data := range desired {
		res.Changed = res.Changed || needsWrite(p, data)
	}
	if o.Mode == "dry-run" {
		res.Status = "preview"
		res.ExitCode = 1
		if !res.Changed && res.Candidate == nil {
			res.ExitCode = 0
		}
		return res
	}
	if o.Mode == "check" {
		res.Status = "ready"
		res.ExitCode = 0
		if !res.Changed {
			res.Readiness["git_hooks"] = "READY"
		}
		if res.Changed || res.Candidate != nil {
			res.Status = "incomplete"
			res.ExitCode = 1
		}
		return res
	}
	planned, err := capture(root, paths)
	if err != nil {
		return fail("setup_snapshot_failed")
	}
	for p, snapshot := range planned {
		snapshots[p] = snapshot
	}
	var writes []mutation
	success := false
	defer func() {
		if !success {
			if err := restore(root, writes); err != nil {
				res.Error = "setup_rollback_failed"
			}
		}
	}()
	mutate := func(p string, before, after []byte, beforeMode, afterMode os.FileMode, apply func(func() error) error) error {
		expected, ok := snapshots[p]
		if !ok || !expected.equal(original{before, beforeMode}) || !expected.matches(root, p) {
			return errors.New("setup_target_changed")
		}
		if err := apply(func() error { return expected.verify(root, p) }); err != nil {
			return err
		}
		writes = append(writes, mutation{p, expected, original{after, afterMode}})
		return nil
	}
	initOpts.Mutate = mutate
	initOpts.PlanOnly = false
	ir = initcmd.Run(initOpts)
	res.Init = &ir
	if ir.ExitCode != 0 {
		return fail("init_apply_failed")
	}
	sr = syncPlan.Commit(mutate)
	res.Sync = &sr
	if sr.ExitCode != 0 {
		return fail("sync_apply_failed")
	}
	for _, p := range managedPaths {
		data, ok := desired[p]
		if !ok {
			continue
		}
		before := snapshots[p]
		if !before.matches(root, p) {
			return fail("setup_target_changed")
		}
		if !needsWrite(p, data) {
			continue
		}
		perm := os.FileMode(0o600)
		if strings.HasPrefix(p, ".git/hooks/") {
			perm = 0o755
		}
		if e := mutate(p, before.data, data, before.perm, perm, func(verify func() error) error {
			if data == nil {
				if err := verify(); err != nil {
					return err
				}
				return root.Remove(p)
			}
			return initcmd.WriteControlledFile(root, p, data, perm, verify)
		}); e != nil {
			return fail("setup_write_failed")
		}
	}
	success = true
	syncPlan.CleanupEmptyDirs()
	res.Status = "ready"
	res.ExitCode = 0
	res.Readiness["git_hooks"] = "READY"
	if o.Mode == "uninstall" {
		_ = root.Remove(".xiezhi") // Remove only if completely empty; never touches manual files.
		res.Status = "removed"
		res.Readiness["git_hooks"] = "NOT_INSTALLED"
	} else if res.Candidate != nil {
		res.Status = "incomplete"
		res.ExitCode = 1
	}
	return res
}

// RunHook executes the pinned Lefthook without trusting PATH or repository tool overrides.
func RunHook(ctx context.Context, repo, event string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	allowed := false
	for _, e := range events {
		if event == e {
			allowed = true
		}
	}
	if !allowed {
		return 2
	}
	real, code := initcmd.ResolveRepoRoot(repo)
	if code != "" {
		return 2
	}
	current, code := initcmd.ResolveRepoRoot("")
	if code != "" || !safeio.IsWithinRoot(real, current) || !safeio.IsWithinRoot(current, real) {
		fmt.Fprintln(stderr, "xzhi: Git hook invoked from a different checkout")
		return 2
	}
	p, err := xzruntime.ResolveManifestPath("")
	if err != nil {
		return 2
	}
	m, err := xzruntime.LoadManifest(p)
	if err != nil {
		return 2
	}
	tool, ok := m.Tools["lefthook"]
	if !ok || xzruntime.VerifyTool(tool) != nil {
		return 2
	}
	argv := []string{"run", "--no-auto-install"}
	if event == "pre-commit" {
		argv = append(argv, "--force")
	}
	argv = append(argv, event)
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, tool.Path, argv...)
	cmd.Dir = real
	cmd.Env = append(cleanEnv(), "LEFTHOOK_BIN="+tool.Path, "LEFTHOOK_CONFIG="+filepath.Join(real, initcmd.LefthookRel))
	if index, set := os.LookupEnv("GIT_INDEX_FILE"); set {
		cmd.Env = append(cmd.Env, "GIT_INDEX_FILE="+index)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		return 2
	}
	return 0
}
