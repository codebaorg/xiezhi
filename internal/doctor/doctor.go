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
	"unicode/utf8"

	"xiezhi/internal/executil"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
)

// Options configures `xzhi doctor` discovery and verification.
type Options struct {
	ManifestPath                                 string
	Repo, Stage, RulesPack, Version, EvidenceDir string
}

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
	Stage         string               `json:"stage,omitempty"`
	Readiness     map[string]Readiness `json:"readiness,omitempty"`
	OS            string               `json:"os"`
	Arch          string               `json:"arch"`
	Tools         []ToolCheck          `json:"tools"`
	Manifest      ToolCheck            `json:"manifest"`
	DetectedJDKs  []string             `json:"detected_jdks"`
	CommandChecks []ToolCheck          `json:"command_checks"`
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
	return RunWithOptions(ctx, runner, Options{})
}

// RunWithOptions discovers installed tools and verifies an explicit manifest when provided.
// When opts.ManifestPath is non-empty it never falls back to DefaultManifestPath().
func RunWithOptions(ctx context.Context, runner executil.Runner, opts Options) Report {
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
	tools := make([]ToolCheck, 0, len(specs)+5)
	for _, s := range specs {
		tools = append(tools, probeTool(ctx, runner, s))
	}
	manifestCheck, manifest, toolErrs := probeManifest(opts.ManifestPath)
	if manifest != nil {
		for i := range tools {
			name := tools[i].Name
			if name == "gitleaks" || name == "lefthook" {
				if _, ok := manifest.Tools[name]; ok {
					tools[i] = probeManifestToolCached(manifest, manifestCheck.Status, toolErrs, name, name, tools[i].RequiredForStage, "manifest version and SHA-256 verified", "manifest tool missing")
				}
			}
		}
	}
	tools = append(tools,
		manifestCheck,
		probePrivateJRE21(manifest, manifest != nil, toolErrs),
		probeManifestToolCached(manifest, manifestCheck.Status, toolErrs, "pmd", "pmd", "ci", "manifest 已核验入口文件版本与 SHA-256（未覆盖 lib/conf 安装后修改）", "manifest 未包含 pmd；默认 CI 将报 UNCOVERED，可显式传 --pmd-bin"),
		probeManifestToolCached(manifest, manifestCheck.Status, toolErrs, "spotless_cli", "spotless_cli", "ci", "manifest 已核验版本与 SHA-256", "manifest 未包含 spotless_cli；默认 CI 将报 UNCOVERED"),
		probeManifestToolCached(manifest, manifestCheck.Status, toolErrs, "archunit_runner", "archunit_runner", "ci", "manifest 已核验版本与 SHA-256", "manifest 未包含 archunit_runner；默认 CI 将报 UNCOVERED"),
		probeManifestToolCached(manifest, manifestCheck.Status, toolErrs, "rulesync", "rulesync", "sync", "manifest 已核验版本与 SHA-256", "manifest 未包含 rulesync；sync 将报 UNCOVERED"),
	)

	cmdChecks := []ToolCheck{
		inspectCommandOnly("xz", "已知与 XZ Utils 冲突，严禁作为 xiezhi 命令名使用"),
		inspectCommandOnly("xzhi", "如存在非预期同名程序，请使用受信任绝对路径"),
	}

	report := Report{
		Stage:         opts.Stage,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Tools:         tools,
		Manifest:      manifestCheck,
		DetectedJDKs:  discoverJDKs(),
		CommandChecks: cmdChecks,
	}
	if opts.Repo != "" || opts.Stage != "" {
		repositoryReadiness(ctx, runner, opts, &report)
	}
	return report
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
	if s.discoverOnly || safeio.IsBatchScript(path) {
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
	if s.name == "java" || s.name == "mvn" {
		if jh := os.Getenv("JAVA_HOME"); jh != "" {
			env = append(env, "JAVA_HOME="+jh)
		}
	}
	env = safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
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

// validateRawPath rejects empty/control/backslash/dot-traversal segments BEFORE any Clean/Abs.
// On Windows, canonical drive-letter paths (C:\...) are accepted while UNC/device prefixes are rejected.
func validateRawPath(p string) bool {
	if p == "" || len(p) > xzruntime.MaxToolPathLen || !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return false
	}
	if runtime.GOOS == "windows" {
		if filepath.IsAbs(p) {
			return safeio.ValidateWindowsAbsPath(p) == nil
		}
		return safeio.ValidateStrictRelSlashPath(p) == nil
	}
	if strings.ContainsRune(p, '\\') {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "." || seg == ".." {
			return false
		}
		if seg == "" && i != 0 {
			return false
		}
	}
	return true
}

// probeManifest reports trusted manifest.json load and per-tool verification status.
// When explicitPath is non-empty, it never falls back to DefaultManifestPath().
// It never echoes manifest contents or file content in notes.
func probeManifest(explicitPath string) (ToolCheck, *xzruntime.Manifest, map[string]error) {
	tc := ToolCheck{
		Name:             "manifest",
		RequiredForStage: "pre-commit,pre-push,ci",
		Status:           "MISSING",
		Note:             "未找到当前运行包 manifest.json；缺失时工具版本与摘要无法核验",
	}
	path := explicitPath
	if path == "" {
		var err error
		path, err = xzruntime.ResolveManifestPath("")
		if err != nil {
			tc.Status = "UNAVAILABLE"
			tc.Note = err.Error()
			return tc, nil, nil
		}
		if path == "" {
			return tc, nil, nil
		}
	} else {
		tc.Note = "指定的 manifest.json 不存在"
	}
	if !validateRawPath(path) {
		tc.Found = false
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_path_invalid"
		return tc, nil, nil
	}
	absPath := path
	if !filepath.IsAbs(absPath) {
		var err error
		absPath, err = filepath.Abs(path)
		if err != nil {
			tc.Status = "UNAVAILABLE"
			tc.Note = "manifest_path_invalid"
			return tc, nil, nil
		}
	}
	fi, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return tc, nil, nil
		}
		tc.Found = true
		tc.DiscoveredPath = absPath
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_stat_failed"
		return tc, nil, nil
	}
	tc.Found = true
	tc.DiscoveredPath = absPath
	if safeio.IsReparsePoint(fi) || !fi.Mode().IsRegular() {
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_not_regular_file"
		return tc, nil, nil
	}
	f, err := safeio.OpenNoFollowReadNonBlock(absPath)
	if err != nil {
		tc.Status = "UNAVAILABLE"
		if safeio.IsSymlinkError(err) {
			tc.Note = "manifest_not_regular_file"
		} else {
			tc.Note = "manifest_open_failed"
		}
		return tc, nil, nil
	}
	ffi, fErr := f.Stat()
	_ = f.Close()
	if fErr != nil || !ffi.Mode().IsRegular() {
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_not_regular_file"
		return tc, nil, nil
	}
	m, err := xzruntime.LoadManifest(absPath)
	if err != nil {
		tc.Status = "UNAVAILABLE"
		tc.Note = "manifest_invalid"
		return tc, nil, nil
	}
	verifyErrs := make(map[string]error, len(m.Tools))
	failed := 0
	for name, entry := range m.Tools {
		vErr := xzruntime.VerifyTool(entry)
		verifyErrs[name] = vErr
		if vErr != nil {
			failed++
		}
	}
	if failed > 0 {
		tc.Status = "UNVERIFIED"
		tc.Note = fmt.Sprintf("manifest 工具版本/SHA-256 核验失败数=%d", failed)
		return tc, &m, verifyErrs
	}
	tc.Status = "OK"
	tc.Note = fmt.Sprintf("manifest 已核验 %d 个工具的版本与 SHA-256", len(m.Tools))
	return tc, &m, verifyErrs
}

func cachedVerifyTool(verifyErrs map[string]error, key string, entry xzruntime.ToolEntry) error {
	if verifyErrs != nil {
		if err, ok := verifyErrs[key]; ok {
			return err
		}
	}
	return xzruntime.VerifyTool(entry)
}

func verifyManifestJREEntry(tc ToolCheck, verifyErrs map[string]error, entry xzruntime.ToolEntry) ToolCheck {
	tc.DiscoveredPath = entry.Path
	binBase := filepath.Base(filepath.Dir(entry.Path))
	binOK := binBase == "bin"
	if runtime.GOOS == "windows" {
		binOK = strings.EqualFold(binBase, "bin")
	}
	if !validateRawPath(entry.Path) || !safeio.IsJavaExecutableBase(filepath.Base(entry.Path)) || !binOK {
		tc.Found = true
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 路径不是有效的 bin/java"
		return tc
	}
	if err := cachedVerifyTool(verifyErrs, "rule_runner_jdk", entry); err != nil {
		if errors.Is(err, xzruntime.ErrToolNotFound) {
			tc.Found = false
			tc.DiscoveredPath = ""
			tc.Status = "MISSING"
			tc.Note = "manifest rule_runner_jdk 文件不存在"
			return tc
		}
		tc.Found = true
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 版本/SHA-256 核验失败"
		return tc
	}
	tc.Found = true
	tc.Status = "OK"
	tc.Version = entry.Version
	tc.Note = "manifest 已核验版本与 SHA-256；仅在子进程注入 JAVA_HOME，不修改当前环境"
	return tc
}

// probePrivateJRE21 reports the xzhi-controlled private trimmed JRE 21 used as
// rule_runner_jdk for Java rule tooling. Raw env paths are validated before any
// filepath.Clean folding. When an explicit manifest provides rule_runner_jdk
// and XZHI_JRE21_HOME is unset, it is verified directly without being shadowed
// by another JRE in the default user-local directory.
func probePrivateJRE21(manifest *xzruntime.Manifest, explicitManifest bool, verifyErrs map[string]error) ToolCheck {
	tc := ToolCheck{
		Name:             "jre21",
		RequiredForStage: "ci",
		Status:           "MISSING",
		Note:             "rule_runner_jdk 私有精简 JRE 21 未找到；缺失时 PMD/spotless-cli/ArchUnit 将报 UNCOVERED",
	}
	envHome := os.Getenv(xzruntime.JRE21EnvVar)
	if envHome != "" {
		if !validateRawPath(envHome) || !filepath.IsAbs(envHome) {
			tc.Status = "UNAVAILABLE"
			tc.Note = "jre21_path_invalid"
			return tc
		}
	}
	if explicitManifest && envHome == "" && manifest != nil {
		if entry, ok := manifest.Tools["rule_runner_jdk"]; ok {
			return verifyManifestJREEntry(tc, verifyErrs, entry)
		}
	}
	home, discovered := xzruntime.DiscoverPrivateJRE21("")
	if !discovered {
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
	if !validateRawPath(entry.Path) || entry.Path != tc.DiscoveredPath {
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 路径与探测到的私有 JRE 不一致"
		return tc
	}
	if err := cachedVerifyTool(verifyErrs, "rule_runner_jdk", entry); err != nil {
		if errors.Is(err, xzruntime.ErrToolNotFound) {
			tc.Found = false
			tc.DiscoveredPath = ""
			tc.Status = "MISSING"
			tc.Note = "manifest rule_runner_jdk 文件不存在"
			return tc
		}
		tc.Status = "UNVERIFIED"
		tc.Note = "manifest rule_runner_jdk 版本/SHA-256 核验失败"
		return tc
	}
	tc.Status = "OK"
	tc.Version = entry.Version
	tc.Note = "manifest 已核验版本与 SHA-256；仅在子进程注入 JAVA_HOME，不修改当前环境"
	return tc
}

// probeManifestTool reports a manifest-pinned execution tool without ever
// executing the binary, script, or JAR.
func probeManifestToolCached(manifest *xzruntime.Manifest, manifestStatus string, verifyErrs map[string]error, displayName, manifestKey, requiredForStage, okNote, missingNote string) ToolCheck {
	tc := ToolCheck{
		Name:             displayName,
		RequiredForStage: requiredForStage,
		Status:           "MISSING",
		Note:             missingNote,
	}
	if manifest == nil {
		if manifestStatus == "UNAVAILABLE" {
			tc.Status = "UNAVAILABLE"
			tc.Note = "manifest_invalid_or_unavailable"
		}
		return tc
	}
	entry, ok := manifest.Tools[manifestKey]
	if !ok {
		return tc
	}
	tc.DiscoveredPath = entry.Path
	if !validateRawPath(entry.Path) {
		tc.Found = true
		tc.Status = "UNVERIFIED"
		tc.Note = fmt.Sprintf("manifest %s 路径非法", manifestKey)
		return tc
	}
	if err := cachedVerifyTool(verifyErrs, manifestKey, entry); err != nil {
		if errors.Is(err, xzruntime.ErrToolNotFound) {
			tc.Found = false
			tc.DiscoveredPath = ""
			tc.Status = "MISSING"
			tc.Note = fmt.Sprintf("manifest %s 文件不存在", manifestKey)
			return tc
		}
		tc.Found = true
		tc.Status = "UNVERIFIED"
		tc.Note = fmt.Sprintf("manifest %s 版本/SHA-256 核验失败", manifestKey)
		return tc
	}
	tc.Found = true
	tc.Status = "OK"
	tc.Version = entry.Version
	tc.Note = okNote
	return tc
}

// StrictFailures returns the names of the default required readiness checks
// (git + the five runtime bundle items) whose status is not OK.
func StrictFailures(rep Report) []string {
	required := []string{"manifest", "jre21", "pmd", "spotless_cli", "archunit_runner", "git"}
	switch rep.Stage {
	case "pre-commit":
		required = []string{"manifest", "gitleaks", "lefthook", "git"}
	case "sync":
		required = []string{"manifest", "rulesync"}
	}
	statusByName := make(map[string]string, len(rep.Tools))
	for _, t := range rep.Tools {
		statusByName[t.Name] = t.Status
	}
	var failed []string
	for _, name := range required {
		if statusByName[name] != "OK" {
			failed = append(failed, name)
		}
	}
	ready := []string{}
	switch rep.Stage {
	case "pre-commit":
		ready = []string{"git_hooks"}
	case "ci":
		ready = []string{"architecture"}
	case "agent":
		ready = []string{"git_hooks", "architecture", "claude", "codex"}
	}
	for _, name := range ready {
		status := rep.Readiness[name].Status
		if status != "READY" && status != "CONFIGURED" {
			failed = append(failed, name)
		}
	}
	return failed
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
