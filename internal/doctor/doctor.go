package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"xiezhi/internal/executil"
	xzruntime "xiezhi/internal/runtime"
)

// ToolCheck describes the discovery result for one local tool.
type ToolCheck struct {
	Name             string `json:"name"`
	Found            bool   `json:"found"`
	DiscoveredPath   string `json:"discovered_path,omitempty"`
	Version          string `json:"version,omitempty"`
	RequiredForStage string `json:"required_for_stage"`
	Status           string `json:"status"` // OK | MISSING | UNVERIFIED | UNAVAILABLE | CONFLICT
	Note             string `json:"note,omitempty"`
}

// Report is the structured output of `xzhi doctor`.
type Report struct {
	OS            string      `json:"os"`
	Arch          string      `json:"arch"`
	Tools         []ToolCheck `json:"tools"`
	Manifest      ToolCheck   `json:"manifest"`
	DetectedJDKs  []string    `json:"detected_jdks"`
	CommandChecks []ToolCheck `json:"command_checks"`
}

type probeSpec struct {
	name             string
	versionArgs      []string
	requiredForStage string
	noteIfMissing    string
	discoverOnly     bool // Do not execute arbitrary PATH binaries for trust-sensitive tools.
}

// Run discovers installed tools and command conflicts without modifying or installing anything.
func Run(ctx context.Context, runner executil.Runner) Report {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	specs := []probeSpec{
		{name: "go", versionArgs: []string{"version"}, requiredForStage: "dev"},
		{name: "git", versionArgs: []string{"--version"}, requiredForStage: "pre-commit,pre-push,ci"},
		{name: "java", versionArgs: []string{"-version"}, requiredForStage: "poc-a,ci"},
		{name: "mvn", versionArgs: []string{"-v"}, requiredForStage: "poc-a,ci"},
		{name: "mvnd", versionArgs: []string{"-v"}, requiredForStage: "poc-a(optional-accel)", noteIfMissing: "缺失时可回退至已核验 mvnw/mvn", discoverOnly: true},
		{name: "gitleaks", versionArgs: []string{"version"}, requiredForStage: "pre-commit,ci", noteIfMissing: "缺失时相关检查将明确报 UNCOVERED", discoverOnly: true},
		{name: "lefthook", versionArgs: []string{"version"}, requiredForStage: "git-hooks", noteIfMissing: "缺失时无法托管 Git hooks", discoverOnly: true},
	}
	tools := make([]ToolCheck, 0, len(specs))
	for _, s := range specs {
		tools = append(tools, probeTool(ctx, runner, s))
	}
	manifestCheck, manifest := probeManifest()
	tools = append(tools, manifestCheck, probePrivateJRE21(manifest))

	cmdChecks := []ToolCheck{
		inspectCommandOnly("xz", "已知与 XZ Utils 冲突，严禁作为 xiezhi 命令名使用"),
		inspectCommandOnly("xzhi", "如存在非预期同名程序，请使用受信任绝对路径"),
	}

	return Report{
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Tools:         tools,
		Manifest:      manifestCheck,
		DetectedJDKs:  discoverJDKs(),
		CommandChecks: cmdChecks,
	}
}

func probeTool(ctx context.Context, runner executil.Runner, s probeSpec) ToolCheck {
	tc := ToolCheck{
		Name:             s.name,
		RequiredForStage: s.requiredForStage,
		Status:           "MISSING",
		Note:             s.noteIfMissing,
	}
	path, err := exec.LookPath(s.name)
	if err != nil {
		return tc
	}
	tc.Found = true
	tc.DiscoveredPath = path
	if s.discoverOnly {
		tc.Status = "UNVERIFIED"
		tc.Note = "仅发现路径，未执行未知来源程序；执行前需通过受信任清单与摘要核验"
		return tc
	}

	env := []string{}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if h := os.Getenv("HOME"); h != "" {
		env = append(env, "HOME="+h)
	}
	res, runErr := runner.Run(ctx, executil.Spec{
		Path:           path,
		Args:           s.versionArgs,
		Env:            env,
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 8192,
		MaxStderrBytes: 8192,
	})
	if runErr == nil && res.ExitCode == 0 {
		out := strings.TrimSpace(string(res.Stdout))
		if out == "" {
			out = strings.TrimSpace(string(res.Stderr))
		}
		if idx := strings.IndexByte(out, '\n'); idx >= 0 {
			out = out[:idx]
		}
		tc.Status = "OK"
		tc.Version = out
		tc.Note = ""
		return tc
	}
	tc.Status = "UNAVAILABLE"
	tc.Note = "version_probe_failed"
	return tc
}

// probeManifest reports trusted manifest.json load and per-tool verification status.
// It never echoes manifest contents or file content in notes.
func probeManifest() (ToolCheck, *xzruntime.Manifest) {
	tc := ToolCheck{
		Name:             "manifest",
		RequiredForStage: "pre-commit,pre-push,ci",
		Status:           "MISSING",
		Note:             "未找到受信任 manifest.json（XZHI_MANIFEST 或默认用户本地目录）；缺失时工具版本与摘要无法核验",
	}
	path := xzruntime.DefaultManifestPath()
	if path == "" {
		return tc, nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return tc, nil
		}
		tc.Found = true
		tc.DiscoveredPath = path
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_stat_failed"
		return tc, nil
	}
	tc.Found = true
	tc.DiscoveredPath = path
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_not_regular_file"
		return tc, nil
	}
	m, err := xzruntime.LoadManifest(path)
	if err != nil {
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_invalid"
		return tc, nil
	}
	failed := 0
	for _, entry := range m.Tools {
		if err := xzruntime.VerifyTool(entry); err != nil {
			failed++
		}
	}
	if failed > 0 {
		tc.Status = "UNVERIFIED"
		tc.Note = fmt.Sprintf("manifest 工具版本/SHA-256 核验失败数=%d", failed)
		return tc, &m
	}
	tc.Status = "OK"
	tc.Note = fmt.Sprintf("manifest 已核验 %d 个工具的版本与 SHA-256", len(m.Tools))
	return tc, &m
}

// probePrivateJRE21 reports the xzhi-controlled private trimmed JRE 21 used as
// rule_runner_jdk for Java rule tooling. When missing it is reported honestly as
// MISSING; downstream PMD / spotless-cli / ArchUnit checks will emit UNCOVERED.
// Discovery alone is reported as UNVERIFIED until manifest version/SHA-256 passes.
// Discovery only inspects bin/java and never modifies JAVA_HOME or PATH.
func probePrivateJRE21(manifest *xzruntime.Manifest) ToolCheck {
	tc := ToolCheck{
		Name:             "jre21",
		RequiredForStage: "ci",
		Status:           "MISSING",
		Note:             "rule_runner_jdk 私有精简 JRE 21 未找到；缺失时 PMD/spotless-cli/ArchUnit 将报 UNCOVERED",
	}
	home, ok := xzruntime.DiscoverPrivateJRE21("")
	if !ok {
		return tc
	}
	tc.Found = true
	tc.DiscoveredPath = xzruntime.JRE21JavaPath(home)
	if manifest == nil {
		tc.Status = "UNVERIFIED"
		tc.Note = "仅发现 bin/java 路径，尚未通过受信任 manifest 版本与 SHA-256 核验；执行前需核验"
		return tc
	}
	entry, ok := manifest.Tools["rule_runner_jdk"]
	if !ok {
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest 缺少 rule_runner_jdk 条目，未通过版本与 SHA-256 核验"
		return tc
	}
	if filepath.Clean(entry.Path) != filepath.Clean(tc.DiscoveredPath) {
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 路径与探测到的私有 JRE 不一致"
		return tc
	}
	if err := xzruntime.VerifyTool(entry); err != nil {
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 版本/SHA-256 核验失败"
		return tc
	}
	tc.Status = "OK"
	tc.Version = entry.Version
	tc.Note = "manifest 已核验版本与 SHA-256；仅在子进程注入 JAVA_HOME，不修改当前环境"
	return tc
}

func inspectCommandOnly(name, note string) ToolCheck {
	tc := ToolCheck{
		Name:             name,
		RequiredForStage: "cli-collision-check",
		Status:           "OK",
	}
	path, err := exec.LookPath(name)
	if err != nil {
		tc.Found = false
		return tc
	}
	tc.Found = true
	tc.DiscoveredPath = path
	tc.Status = "CONFLICT"
	tc.Note = note
	return tc
}

func discoverJDKs() []string {
	var found []string
	home, err := os.UserHomeDir()
	if err == nil {
		sdkmanDir := filepath.Join(home, ".sdkman", "candidates", "java")
		if entries, rErr := os.ReadDir(sdkmanDir); rErr == nil {
			for _, e := range entries {
				if e.Name() == "current" {
					continue
				}
				found = append(found, filepath.Join(sdkmanDir, e.Name()))
			}
		}
	}
	sort.Strings(found)
	return found
}
