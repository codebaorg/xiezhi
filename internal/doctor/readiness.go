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
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

func repositoryReadiness(ctx context.Context, runner executil.Runner, opts Options, rep *Report) {
	rep.Readiness = map[string]Readiness{"git_hooks": {Status: "NOT_READY"}, "architecture": {Status: "UNCONFIRMED"}, "claude": {Status: "UNVERIFIED"}, "codex": {Status: "UNVERIFIED"}}
	if opts.Repo == "" {
		return
	}
	resolved, code := initcmd.ResolveRepoRoot(opts.Repo)
	if code != "" {
		return
	}
	opts.Repo = resolved
	state, err := setupcmd.ReadState(opts.Repo)
	if err != nil {
		return
	}
	rules := opts.RulesPack
	if rules == "" {
		rules = state.RulesPack
	}
	r := setupcmd.Run(ctx, setupcmd.Options{Repo: opts.Repo, Manifest: opts.ManifestPath, RulesPack: rules, Version: opts.Version, Client: state.Client, Mode: "check"})
	for _, key := range []string{"git_hooks", "architecture"} {
		if status := r.Readiness[key]; status != "" {
			rep.Readiness[key] = Readiness{Status: status, Reason: r.Error}
		}
	}
	if opts.EvidenceDir == "" {
		return
	}
	for _, client := range []string{"claude", "codex"} {
		p := filepath.Join(opts.EvidenceDir, client+"-"+runtime.GOOS+"-"+runtime.GOARCH+".json")
		receipt, err := acceptance.Read(p)
		if err != nil {
			continue
		}
		manifest := rep.Manifest.DiscoveredPath
		identity, err := acceptance.IdentityFor(r.RepoRoot, manifest, rules, client)
		if err != nil {
			continue
		}
		binary, err := exec.LookPath(client)
		if err != nil {
			continue
		}
		v, err := runner.Run(ctx, executil.Spec{Path: binary, Args: []string{"--version"}, Timeout: 5 * time.Second, MaxStdoutBytes: 8192, MaxStderrBytes: 8192})
		if err != nil || v.ExitCode != 0 {
			continue
		}
		err = acceptance.Verify(receipt, identity, strings.TrimSpace(string(v.Stdout)))
		if err != nil || receipt.Client != client || receipt.OS != runtime.GOOS || receipt.Arch != runtime.GOARCH {
			rep.Readiness[client] = Readiness{Status: "UNVERIFIED", Reason: "host_evidence_stale_or_incomplete"}
			continue
		}
		rep.Readiness[client] = Readiness{Status: "READY"}
	}
}
