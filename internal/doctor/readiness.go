package doctor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"xiezhi/internal/acceptance"
	"xiezhi/internal/executil"
	"xiezhi/internal/initcmd"
	"xiezhi/internal/setupcmd"
)

type Readiness struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	NextStep string `json:"next_step,omitempty"`
}

// ToolNextStep returns a safe, generic remediation hint for non-OK tools without leaking env values or paths.
func ToolNextStep(t ToolCheck) string {
	if t.Status == "OK" {
		return ""
	}
	switch t.Name {
	case "manifest":
		return "重新运行安装脚本（bash scripts/install.sh 或 pwsh -File scripts/install.ps1），或显式传 --manifest PATH/TO/manifest.json"
	case "jre21", "pmd", "spotless_cli", "archunit_runner", "rulesync", "gitleaks", "lefthook":
		return "运行 bash scripts/install.sh（Windows: pwsh -File scripts/install.ps1）或检查当前运行包完整性"
	case "git":
		return "安装 Git 并确保 git 在 PATH 中可用"
	case "java", "mvn":
		return "安装并配置 " + t.Name + "（仅 Java/CI 阶段需要）"
	case "mvnd":
		return "可选加速工具；缺失时自动回退至 mvnw/mvn"
	case "go":
		return "仅开发构建需要；日常使用无需安装 Go"
	default:
		return ""
	}
}

func quoteCLIArg(s string) string {
	return quoteCLIArgForOS(s, runtime.GOOS)
}

func quoteCLIArgForOS(s, goos string) string {
	if s == "" {
		return "."
	}
	if goos == "windows" {
		if strings.ContainsAny(s, " \t\n\r'\"`$;&|()<>*?[]!#,{}@") {
			return "'" + strings.ReplaceAll(s, "'", "''") + "'"
		}
		return s
	}
	if strings.ContainsAny(s, " \t\n\r'\"`$;&|()<>*?[]!\\") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func isArchitectureError(code string) bool {
	return strings.HasPrefix(code, "architecture_")
}

func isGitHooksError(code string) bool {
	switch code {
	case "shared_or_nonstandard_git_directory",
		"worktree_lookup_failed",
		"custom_hooks_path_requires_manual_integration",
		"hooks_path_lookup_failed",
		"hooks_directory_invalid",
		"git_directory_invalid",
		"open_repo_failed",
		"setup_lock_failed",
		"setup_busy",
		"setup_snapshot_failed",
		"setup_state_invalid",
		"setup_client_change_requires_uninstall",
		"existing_hook_conflict",
		"managed_hook_drift",
		"init_preflight_failed",
		"sync_preflight_failed":
		return true
	default:
		return false
	}
}

func gitHooksNextStep(code, repoArg, clientFlag string) string {
	setupPreview := "xzhi setup --repo " + repoArg + clientFlag + " --dry-run"
	switch code {
	case "custom_hooks_path_requires_manual_integration":
		return "检查目标仓库（" + repoArg + "）的 git config core.hooksPath 并手工集成，或取消自定义 hooksPath 后重跑 " + setupPreview
	case "existing_hook_conflict":
		return "先备份或迁移目标仓库（" + repoArg + "）中冲突的 .git/hooks/* 文件，再执行 " + setupPreview
	case "shared_or_nonstandard_git_directory":
		return "请在独立标准 Git 仓库目录执行（不支持 linked worktree 或非标准 .git 目录）"
	case "setup_client_change_requires_uninstall":
		return "切换客户端前请先执行 xzhi setup --repo " + repoArg + " --uninstall，再重新 setup"
	case "setup_snapshot_failed":
		return "检查目标仓库（" + repoArg + "）内 .git/hooks/、.xiezhi/ 及托管文件是否存在软链、权限异常或超大文件，处理后再执行 xzhi doctor --repo " + repoArg + " --stage pre-commit --strict"
	case "open_repo_failed":
		return "检查目标仓库路径（" + repoArg + "）的存在性与目录访问权限后重试"
	case "setup_lock_failed", "setup_busy":
		return "确认没有并发运行中的 xzhi setup 进程，并检查目标仓库 .git/xzhi-setup.lock 权限后重试"
	default:
		return setupPreview
	}
}

func architectureNextStep(code, repoArg, clientFlag string) string {
	setupBase := "xzhi setup --repo " + repoArg + clientFlag
	switch code {
	case "architecture_binding_conflict":
		return "目标仓库（" + repoArg + "）已有手动维护的架构绑定文件，请移除 --architecture 或手工更新后重试"
	case "architecture_binding_drift":
		return "目标仓库（" + repoArg + "）的架构绑定文件已偏离 setup 记录，请运行 " + setupBase + " --dry-run 检查差异"
	default:
		return "审阅架构绑定配置并保存为 archunit-bindings.json 后，执行 " + setupBase + " --architecture archunit-bindings.json --dry-run"
	}
}

func runtimeNextStep(code string) string {
	if strings.HasPrefix(code, "rules_pack") {
		return "检查规则包是否完整，或重新运行 bash scripts/install.sh（Windows: pwsh -File scripts/install.ps1）"
	}
	return "检查当前运行包与 manifest 完整性，或重新运行 bash scripts/install.sh（Windows: pwsh -File scripts/install.ps1）"
}

func repositoryReadiness(ctx context.Context, runner executil.Runner, opts Options, rep *Report) {
	rep.Readiness = map[string]Readiness{
		"git_hooks":    {Status: "NOT_READY"},
		"architecture": {Status: "UNCONFIRMED"},
		"claude":       {Status: "UNVERIFIED"},
		"codex":        {Status: "UNVERIFIED"},
	}
	if opts.Repo == "" {
		stage := opts.Stage
		if stage == "" {
			stage = "pre-commit"
		}
		next := "xzhi doctor --repo . --stage " + stage + " --strict"
		for k, item := range rep.Readiness {
			item.Reason = "repo_not_specified"
			item.NextStep = next
			rep.Readiness[k] = item
		}
		return
	}
	repoArg := quoteCLIArg(opts.Repo)
	resolved, code := initcmd.ResolveRepoRoot(opts.Repo)
	if code != "" {
		const next = "在 Git 仓库根目录执行或检查 --repo 路径"
		for k, item := range rep.Readiness {
			item.Reason = code
			item.NextStep = next
			rep.Readiness[k] = item
		}
		return
	}
	opts.Repo = resolved
	// Read-only hooks preflight before ReadState so uninitialized repos with custom core.hooksPath or linked worktrees report the root cause directly.
	hookPreflightErr := setupcmd.CheckHookDir(ctx, opts.Repo)
	state, err := setupcmd.ReadState(opts.Repo)
	if err != nil {
		statePath := filepath.Join(opts.Repo, setupcmd.StatePath)
		_, statErr := os.Lstat(statePath)
		reason := "setup_not_applied"
		stateNext := "xzhi setup --repo " + repoArg + " --dry-run"
		if statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
			if err.Error() == "setup_state_invalid" {
				reason = "setup_state_invalid"
			} else {
				reason = "setup_state_unreadable"
			}
			stateNext = "检查目标仓库（" + repoArg + "）的 .git/xzhi-setup-state.json 权限、软链、文件大小或格式后，重新执行 xzhi setup --repo " + repoArg + " --dry-run"
		}
		if hookPreflightErr != nil {
			rep.Readiness["git_hooks"] = Readiness{
				Status:   "NOT_READY",
				Reason:   hookPreflightErr.Error(),
				NextStep: gitHooksNextStep(hookPreflightErr.Error(), repoArg, ""),
			}
		} else if reason == "setup_not_applied" {
			if unmanagedErr := setupcmd.CheckUnmanagedHooks(opts.Repo); unmanagedErr != nil {
				rep.Readiness["git_hooks"] = Readiness{
					Status:   "NOT_READY",
					Reason:   unmanagedErr.Error(),
					NextStep: gitHooksNextStep(unmanagedErr.Error(), repoArg, ""),
				}
			} else {
				rep.Readiness["git_hooks"] = Readiness{
					Status:   "NOT_READY",
					Reason:   reason,
					NextStep: stateNext,
				}
			}
		} else {
			rep.Readiness["git_hooks"] = Readiness{
				Status:   "NOT_READY",
				Reason:   reason,
				NextStep: stateNext,
			}
		}
		rep.Readiness["architecture"] = Readiness{
			Status:   "UNCONFIRMED",
			Reason:   reason,
			NextStep: stateNext,
		}
		hostNext := "先完成目标仓库 setup（先执行 xzhi setup --repo " + repoArg + " --dry-run 预览，再执行 --apply），再在宿主客户端确认项目信任并采集验收回执"
		rep.Readiness["claude"] = Readiness{Status: "UNVERIFIED", Reason: reason, NextStep: hostNext}
		rep.Readiness["codex"] = Readiness{Status: "UNVERIFIED", Reason: reason, NextStep: hostNext}
		return
	}
	clientFlag := ""
	if state.Client == "claude" || state.Client == "codex" {
		clientFlag = " --client " + state.Client
	}
	rules := opts.RulesPack
	if rules == "" {
		rules = state.RulesPack
	}
	r := setupcmd.Run(ctx, setupcmd.Options{Repo: opts.Repo, Manifest: opts.ManifestPath, RulesPack: rules, Version: opts.Version, Client: state.Client, Mode: "check"})
	if r.Error != "" {
		switch {
		case isArchitectureError(r.Error):
			rep.Readiness["architecture"] = Readiness{Status: "UNCONFIRMED", Reason: r.Error, NextStep: architectureNextStep(r.Error, repoArg, clientFlag)}
			rep.Readiness["git_hooks"] = Readiness{Status: "NOT_READY", Reason: "blocked_by_architecture_check", NextStep: "先修复架构绑定错误后再运行 xzhi doctor --repo " + repoArg + " --stage pre-commit --strict"}
		case isGitHooksError(r.Error):
			rep.Readiness["git_hooks"] = Readiness{Status: "NOT_READY", Reason: r.Error, NextStep: gitHooksNextStep(r.Error, repoArg, clientFlag)}
			rep.Readiness["architecture"] = Readiness{Status: "UNCONFIRMED", Reason: "blocked_by_setup_check", NextStep: "先解决 git_hooks 检查错误后再检查架构绑定"}
		default:
			next := runtimeNextStep(r.Error)
			rep.Readiness["git_hooks"] = Readiness{Status: "NOT_READY", Reason: r.Error, NextStep: next}
			rep.Readiness["architecture"] = Readiness{Status: "UNCONFIRMED", Reason: r.Error, NextStep: next}
		}
	} else {
		if r.Readiness["git_hooks"] == "READY" {
			rep.Readiness["git_hooks"] = Readiness{Status: "READY"}
		} else {
			setupCmd := "xzhi setup --repo " + repoArg + clientFlag
			rep.Readiness["git_hooks"] = Readiness{
				Status:   "NOT_READY",
				Reason:   "setup_drift_or_incomplete",
				NextStep: "先运行 " + setupCmd + " --dry-run 预览差异，确认无误后再单独执行 " + setupCmd + " --apply",
			}
		}
		if r.Readiness["architecture"] == "CONFIGURED" {
			rep.Readiness["architecture"] = Readiness{Status: "CONFIGURED"}
		} else {
			rep.Readiness["architecture"] = Readiness{
				Status:   "UNCONFIRMED",
				Reason:   "architecture_binding_unconfirmed",
				NextStep: "审阅架构候选绑定并保存为 archunit-bindings.json 后，执行 xzhi setup --repo " + repoArg + clientFlag + " --architecture archunit-bindings.json --dry-run",
			}
		}
	}
	if opts.EvidenceDir == "" {
		for _, client := range []string{"claude", "codex"} {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "evidence_dir_not_configured",
				NextStep: "在 " + client + " 客户端确认项目信任并采集验收回执后，传入 --evidence-dir PATH/TO/evidence-dir 运行 doctor",
			}
		}
		return
	}
	repoRoot := r.RepoRoot
	if repoRoot == "" {
		repoRoot = opts.Repo
	}
	for _, client := range []string{"claude", "codex"} {
		p := filepath.Join(opts.EvidenceDir, client+"-"+runtime.GOOS+"-"+runtime.GOARCH+".json")
		receipt, err := acceptance.Read(p)
		if err != nil {
			_, statErr := os.Lstat(p)
			reason := "host_evidence_missing"
			next := "在 " + client + " 客户端按正常流程确认项目信任并采集验收回执"
			if statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
				if err.Error() == "host_evidence_invalid" {
					reason = "host_evidence_invalid"
					next = "验收回执格式无效，请检查并在 " + client + " 客户端重新采集验收回执"
				} else {
					reason = "host_evidence_unreadable"
					next = "验收回执不可读、过大或非普通文件，请检查回执文件并在 " + client + " 客户端重新采集"
				}
			}
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   reason,
				NextStep: next,
			}
			continue
		}
		manifest := rep.Manifest.DiscoveredPath
		identity, err := acceptance.IdentityFor(repoRoot, manifest, rules, client)
		if err != nil {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "host_evidence_identity_unavailable",
				NextStep: "先完成 xzhi setup --repo " + repoArg + clientFlag + " --apply（含架构绑定），再在 " + client + " 客户端重采验收回执",
			}
			continue
		}
		binary, err := exec.LookPath(client)
		if err != nil {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "client_not_installed",
				NextStep: "安装 " + client + " CLI 并确保其在 PATH 中可用后重新验收",
			}
			continue
		}
		v, err := runner.Run(ctx, executil.Spec{Path: binary, Args: []string{"--version"}, Timeout: 5 * time.Second, MaxStdoutBytes: 8192, MaxStderrBytes: 8192})
		if err != nil || v.ExitCode != 0 {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "client_version_unavailable",
				NextStep: "确认 " + client + " --version 可正常执行后重新验收",
			}
			continue
		}
		err = acceptance.Verify(receipt, identity, strings.TrimSpace(string(v.Stdout)))
		if err != nil || receipt.Client != client || receipt.OS != runtime.GOOS || receipt.Arch != runtime.GOARCH {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "host_evidence_stale_or_incomplete",
				NextStep: "配置或客户端版本已变化，请在 " + client + " 客户端重新确认项目信任并重采验收回执",
			}
			continue
		}
		rep.Readiness[client] = Readiness{Status: "READY"}
	}
}
