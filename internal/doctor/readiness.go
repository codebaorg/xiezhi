package doctor

import (
	"context"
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
		return "重新运行安装脚本（bash scripts/install.sh 或 pwsh -File scripts/install.ps1），或显式传 --manifest <path>"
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

func gitHooksNextStep(code string) string {
	switch code {
	case "custom_hooks_path_requires_manual_integration":
		return "检查 git config core.hooksPath 并手工集成，或取消自定义 hooksPath 后重跑 xzhi setup --repo . --dry-run"
	case "existing_hook_conflict":
		return "先备份或迁移冲突的 .git/hooks/* 文件，再执行 xzhi setup --repo . --dry-run"
	case "shared_or_nonstandard_git_directory":
		return "请在独立标准 Git 仓库目录执行（不支持 linked worktree 或非标准 .git 目录）"
	case "setup_client_change_requires_uninstall":
		return "切换客户端前请先执行 xzhi setup --repo . --uninstall，再重新 setup"
	default:
		return "xzhi setup --repo . --dry-run"
	}
}

func architectureNextStep(code string) string {
	switch code {
	case "architecture_binding_conflict":
		return "仓库已有手动维护的架构绑定文件，请移除 --architecture 或手工更新后重试"
	case "architecture_binding_drift":
		return "架构绑定文件已偏离 setup 记录，请运行 xzhi setup --repo . --dry-run 检查差异"
	default:
		return "审阅架构绑定配置后执行 xzhi setup --repo . --architecture <bindings.json> --dry-run"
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
	state, err := setupcmd.ReadState(opts.Repo)
	if err != nil {
		reason := "setup_not_applied"
		if err.Error() == "setup_state_invalid" {
			reason = "setup_state_invalid"
		}
		rep.Readiness["git_hooks"] = Readiness{
			Status:   "NOT_READY",
			Reason:   reason,
			NextStep: "xzhi setup --repo . --dry-run",
		}
		rep.Readiness["architecture"] = Readiness{
			Status:   "UNCONFIRMED",
			Reason:   reason,
			NextStep: "xzhi setup --repo . --dry-run",
		}
		const hostNext = "先完成 xzhi setup --repo . --apply，再在宿主客户端确认项目信任并采集验收回执"
		rep.Readiness["claude"] = Readiness{Status: "UNVERIFIED", Reason: reason, NextStep: hostNext}
		rep.Readiness["codex"] = Readiness{Status: "UNVERIFIED", Reason: reason, NextStep: hostNext}
		return
	}
	rules := opts.RulesPack
	if rules == "" {
		rules = state.RulesPack
	}
	r := setupcmd.Run(ctx, setupcmd.Options{Repo: opts.Repo, Manifest: opts.ManifestPath, RulesPack: rules, Version: opts.Version, Client: state.Client, Mode: "check"})
	if r.Error != "" {
		switch {
		case isArchitectureError(r.Error):
			rep.Readiness["architecture"] = Readiness{Status: "UNCONFIRMED", Reason: r.Error, NextStep: architectureNextStep(r.Error)}
			rep.Readiness["git_hooks"] = Readiness{Status: "NOT_READY", Reason: "blocked_by_architecture_check", NextStep: "先修复架构绑定错误后再运行 xzhi doctor --repo . --stage pre-commit --strict"}
		case isGitHooksError(r.Error):
			rep.Readiness["git_hooks"] = Readiness{Status: "NOT_READY", Reason: r.Error, NextStep: gitHooksNextStep(r.Error)}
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
			rep.Readiness["git_hooks"] = Readiness{
				Status:   "NOT_READY",
				Reason:   "setup_drift_or_incomplete",
				NextStep: "xzhi setup --repo . --dry-run && xzhi setup --repo . --apply",
			}
		}
		if r.Readiness["architecture"] == "CONFIGURED" {
			rep.Readiness["architecture"] = Readiness{Status: "CONFIGURED"}
		} else {
			rep.Readiness["architecture"] = Readiness{
				Status:   "UNCONFIRMED",
				Reason:   "architecture_binding_unconfirmed",
				NextStep: "审阅架构候选绑定后执行 xzhi setup --repo . --architecture <bindings.json> --dry-run",
			}
		}
	}
	if opts.EvidenceDir == "" {
		for _, client := range []string{"claude", "codex"} {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "evidence_dir_not_configured",
				NextStep: "在 " + client + " 客户端确认项目信任并采集验收回执后，传入 --evidence-dir <dir> 运行 doctor",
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
			reason := "host_evidence_missing"
			if err.Error() == "host_evidence_invalid" {
				reason = "host_evidence_invalid"
			}
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   reason,
				NextStep: "在 " + client + " 客户端按正常流程确认项目信任并采集验收回执",
			}
			continue
		}
		manifest := rep.Manifest.DiscoveredPath
		identity, err := acceptance.IdentityFor(repoRoot, manifest, rules, client)
		if err != nil {
			rep.Readiness[client] = Readiness{
				Status:   "UNVERIFIED",
				Reason:   "host_evidence_identity_unavailable",
				NextStep: "先完成 xzhi setup --repo . --apply（含架构绑定），再在 " + client + " 客户端重采验收回执",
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
