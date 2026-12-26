// Command xzhi-launcher is a pure-Go, zero-dependency, fail-closed launcher for
// xzhi runtime bundles (primarily replacing PowerShell/Python wrappers on
// Windows, and portable across macOS/Linux).
//
// Security guarantees:
//   - Locates itself via os.Executable(), validates there are no symlinks or
//     reparse points along its chain, and binds strictly to <bundle>/manifest.json.
//   - Strictly validates manifest.json (schema_version=1, no duplicate keys,
//     no unknown fields, no trailing tokens, bounded size, regular non-reparse).
//   - Verifies EVERY declared tool entry (xzhi mandatory; rule_runner_jdk,
//     spotless_cli, archunit_runner, etc. when present) is a regular non-reparse
//     file matching its pinned lowercase SHA-256 digest.
//   - Supports controlled runtime/rules switching via XZHI_RUNTIME_CURRENT and
//     XZHI_RULES_CURRENT (reusing rulespack.ResolvePackDir: only a controlled
//     <root>/current -> releases/<ver> symlink is accepted on Unix; all other
//     symlinks/reparse points fail closed).
//   - Forces XZHI_MANIFEST to the verified manifest.json and rejects conflicting
//     --manifest / --rules-pack CLI overrides.
//   - Inherits stdin/stdout/stderr and exit code directly (zero-copy, preserving
//     empty, CRLF, binary, non-newline-terminated, and large streams).
//   - On any launcher validation failure: zero bytes to stdout, concise error
//     code to stderr, exit 2.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
)

func main() {
	os.Exit(run(os.Args[1:], os.Environ(), os.Stdin, os.Stdout, os.Stderr))
}

func run(args, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	exePath, err := os.Executable()
	if err != nil {
		return fail(stderr, "exe_locate_failed")
	}
	return resolveAndLaunch(exePath, args, env, stdin, stdout, stderr)
}

func fail(stderr io.Writer, code string) int {
	_, _ = fmt.Fprintf(stderr, "xzhi-launcher: %s\n", code)
	return 2
}

func resolveAndLaunch(exePath string, args, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if exePath == "" || !filepath.IsAbs(exePath) {
		return fail(stderr, "exe_path_invalid")
	}
	exePath, err := resolveExecutablePath(exePath)
	if err != nil {
		return fail(stderr, "exe_symlink_or_invalid")
	}
	exeInfo, err := os.Lstat(exePath)
	if err != nil || safeio.IsReparsePoint(exeInfo) || !exeInfo.Mode().IsRegular() {
		return fail(stderr, "exe_not_regular")
	}

	exeDir := filepath.Dir(filepath.Clean(exePath))
	bundleDir := exeDir
	binBase := filepath.Base(exeDir)
	if binBase == "bin" || (runtime.GOOS == "windows" && strings.EqualFold(binBase, "bin")) {
		bundleDir = filepath.Dir(exeDir)
	}
	if rtCurrent, ok := lookupEnv(env, "XZHI_RUNTIME_CURRENT"); ok {
		resolvedRT, rErr := resolveControlledEnvDir(rtCurrent, "runtime_current")
		if rErr != nil {
			return fail(stderr, rErr.Error())
		}
		bundleDir = resolvedRT
	}
	manifestPath := filepath.Join(bundleDir, "manifest.json")

	if err := safeio.ValidateNoSymlinkChain(manifestPath, false); err != nil {
		if err.Error() == "symlink_rejected" || err.Error() == "symlink_parent_rejected" {
			return fail(stderr, "manifest_symlink_forbidden")
		}
		return fail(stderr, "manifest_missing_or_invalid")
	}
	m, err := xzruntime.LoadManifest(manifestPath)
	if err != nil {
		return fail(stderr, err.Error())
	}

	xzhiEntry, ok := m.Tools["xzhi"]
	if !ok {
		return fail(stderr, "manifest_xzhi_missing")
	}
	expectedXzhi := filepath.Join(bundleDir, "bin", safeio.ExeName("xzhi"))
	xzhiLocal, err := resolveToolLocalPath(bundleDir, xzhiEntry.Path, true)
	if err != nil {
		return fail(stderr, "xzhi_path_invalid")
	}
	if !pathsEqual(xzhiLocal, expectedXzhi) {
		return fail(stderr, "xzhi_path_mismatch")
	}
	if err := verifyLocalTool("xzhi", xzhiEntry, xzhiLocal, false); err != nil {
		return fail(stderr, err.Error())
	}

	// Verify all remaining manifest tools in parallel (preserving release tamper checks
	// while overlapping SHA-256 I/O across multi-core hosts) with deterministic error order.
	names := make([]string, 0, len(m.Tools))
	for name := range m.Tools {
		if name != "xzhi" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		entry := m.Tools[name]
		wg.Add(1)
		go func(idx int, n string, e xzruntime.ToolEntry) {
			defer wg.Done()
			localPath, rErr := resolveToolLocalPath(bundleDir, e.Path, false)
			if rErr != nil {
				errs[idx] = fmt.Errorf("%s_path_invalid", n)
				return
			}
			allowJar := strings.EqualFold(filepath.Ext(localPath), ".jar")
			errs[idx] = verifyLocalTool(n, e, localPath, allowJar)
		}(i, name, entry)
	}
	wg.Wait()
	for _, vErr := range errs {
		if vErr != nil {
			return fail(stderr, vErr.Error())
		}
	}

	isUninstall := isUninstallCommand(args)
	var envUpdates []string
	var boundRulesPack string
	if isUninstall {
		// Uninstall needs no rules pack; ignore stale/empty profile rules env vars.
		env = filterEnvKeys(env, "XZHI_RULES_CURRENT", rulespack.EnvRulesPack)
	} else {
		rulesCurrent, hasRulesCurrentEnv := lookupEnv(env, "XZHI_RULES_CURRENT")
		if hasRulesCurrentEnv && rulesCurrent == "" {
			return fail(stderr, "rules_current_empty")
		}
		var hasRulesPackEnv bool
		boundRulesPack, hasRulesPackEnv = lookupEnv(env, rulespack.EnvRulesPack)
		if hasRulesPackEnv && boundRulesPack == "" {
			return fail(stderr, "empty_rules_pack_env")
		}
		if !hasRulesPackEnv && hasRulesCurrentEnv {
			resolvedRules, rErr := resolveControlledEnvDir(rulesCurrent, "rules_current")
			if rErr != nil {
				return fail(stderr, rErr.Error())
			}
			boundRulesPack = resolvedRules
			envUpdates = append(envUpdates, rulespack.EnvRulesPack+"="+resolvedRules)
		}
	}
	if err := validateCLIOverrides(args, manifestPath, boundRulesPack); err != nil {
		return fail(stderr, err.Error())
	}

	envUpdates = append(envUpdates, xzruntime.ManifestEnvVar+"="+manifestPath)
	childEnv := safeio.AppendEnvUnique(env, envUpdates...)

	cmd := exec.Command(xzhiLocal, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = childEnv

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		return fail(stderr, "exec_failed")
	}
	return 0
}

func resolveToolLocalPath(bundleDir, manifestToolPath string, requireWithinBundle bool) (string, error) {
	if manifestToolPath == "" {
		return "", errors.New("empty_tool_path")
	}
	if safeio.IsWithinRoot(bundleDir, manifestToolPath) {
		return filepath.Clean(manifestToolPath), nil
	}
	// Support relocatable bundles where manifest.json records an install prefix
	// ending in /releases/<ver>/<rel> (or \releases\<ver>\<rel>).
	norm := strings.ReplaceAll(manifestToolPath, `\`, "/")
	search := norm
	if runtime.GOOS == "windows" {
		search = strings.ToLower(norm)
	}
	const marker = "/releases/"
	if idx := strings.LastIndex(search, marker); idx >= 0 {
		after := norm[idx+len(marker):]
		ver, rel, ok := strings.Cut(after, "/")
		if ok && ver != "" && ver != "." && ver != ".." && rel != "" {
			if err := safeio.ValidateStrictRelSlashPath(rel); err != nil {
				return "", err
			}
			cand := filepath.Join(bundleDir, filepath.FromSlash(rel))
			if !safeio.IsWithinRoot(bundleDir, cand) {
				return "", errors.New("escapes_bundle")
			}
			return filepath.Clean(cand), nil
		}
	}
	if requireWithinBundle {
		return "", errors.New("xzhi_escapes_bundle")
	}
	return filepath.Clean(manifestToolPath), nil
}

func verifyLocalTool(name string, entry xzruntime.ToolEntry, localPath string, allowJar bool) error {
	if err := safeio.ValidateNoSymlinkChain(localPath, false); err != nil {
		if err.Error() == "symlink_rejected" || err.Error() == "symlink_parent_rejected" {
			return fmt.Errorf("%s_symlink_forbidden", name)
		}
		return fmt.Errorf("%s_missing_or_invalid", name)
	}
	localEntry := xzruntime.ToolEntry{
		Version: entry.Version,
		Path:    localPath,
		SHA256:  entry.SHA256,
	}
	if err := xzruntime.VerifyTool(localEntry); err != nil {
		return fmt.Errorf("%s_%s", name, err.Error())
	}
	if allowJar {
		return nil
	}
	fi, err := os.Lstat(localPath)
	if err != nil || !safeio.IsExecutableFile(localPath, fi) {
		return fmt.Errorf("%s_not_executable", name)
	}
	return nil
}

func validateCLIOverrides(args []string, boundManifest, boundRulesPack string) error {
	var seenManifest, seenRules bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			continue
		}
		trimmed := strings.TrimPrefix(a, "--")
		if len(trimmed) == len(a) {
			trimmed = strings.TrimPrefix(a, "-")
		}
		name, val, hasEq := strings.Cut(trimmed, "=")
		switch name {
		case "manifest":
			if seenManifest {
				return errors.New("manifest_flag_duplicate")
			}
			seenManifest = true
			if !hasEq {
				if i+1 >= len(args) {
					return errors.New("manifest_flag_missing_value")
				}
				i++
				val = args[i]
			}
			if val == "" {
				return errors.New("manifest_override_conflict")
			}
			if !pathsEqual(val, boundManifest) {
				return errors.New("manifest_override_conflict")
			}
		case "rules-pack":
			if seenRules {
				return errors.New("rules_pack_flag_duplicate")
			}
			seenRules = true
			if !hasEq {
				if i+1 >= len(args) {
					return errors.New("rules_pack_flag_missing_value")
				}
				i++
				val = args[i]
			}
			if val == "" {
				return errors.New("rules_pack_override_conflict")
			}
			if boundRulesPack != "" && !pathsEqual(val, boundRulesPack) {
				return errors.New("rules_pack_override_conflict")
			}
		}
	}
	return nil
}

func isUninstallCommand(args []string) bool {
	if len(args) == 0 || (args[0] != "setup" && args[0] != "sync") {
		return false
	}
	for _, a := range args[1:] {
		if a == "--" {
			break
		}
		if a == "--uninstall" || a == "-uninstall" {
			return true
		}
	}
	return false
}

func filterEnvKeys(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			out = append(out, entry)
			continue
		}
		drop := false
		for _, bad := range keys {
			if runtime.GOOS == "windows" {
				if strings.EqualFold(k, bad) {
					drop = true
					break
				}
			} else if k == bad {
				drop = true
				break
			}
		}
		if !drop {
			out = append(out, entry)
		}
	}
	return out
}

func lookupEnv(env []string, key string) (string, bool) {
	val := ""
	found := false
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			if strings.EqualFold(k, key) {
				val = v
				found = true
			}
		} else if k == key {
			val = v
			found = true
		}
	}
	return val, found
}

// resolveExecutablePath allows a single controlled `<root>/current` symlink
// segment on Unix (so `<root>/current/bin/xzhi-launcher` remains a stable
// entry point across runtime switches), while rejecting all other symlinks or
// reparse points along both `<root>` and the resolved executable chain.
func resolveExecutablePath(exePath string) (string, error) {
	cleaned := filepath.Clean(exePath)
	if err := safeio.ValidateNoSymlinkChain(cleaned, false); err == nil {
		return cleaned, nil
	} else if runtime.GOOS == "windows" {
		return "", err
	}
	// Check exact shapes: <root>/current/bin/<exe> or <root>/current/<exe>.
	exeBase := filepath.Base(cleaned)
	parent := filepath.Dir(cleaned)
	var currentDir, tail string
	if filepath.Base(parent) == "bin" && filepath.Base(filepath.Dir(parent)) == rulespack.CurrentLinkName {
		currentDir = filepath.Dir(parent)
		tail = filepath.Join("bin", exeBase)
	} else if filepath.Base(parent) == rulespack.CurrentLinkName {
		currentDir = parent
		tail = exeBase
	} else {
		return "", errors.New("exe_symlink_forbidden")
	}
	rootDir := filepath.Dir(currentDir)
	if err := safeio.ValidateNoSymlinkChain(rootDir, false); err != nil {
		return "", err
	}
	resolvedDir, err := rulespack.ResolvePackDir(currentDir)
	if err != nil {
		return "", err
	}
	resolvedExe := filepath.Join(resolvedDir, tail)
	if err := safeio.ValidateNoSymlinkChain(resolvedExe, false); err != nil {
		return "", err
	}
	return filepath.Clean(resolvedExe), nil
}

func resolveControlledEnvDir(raw, label string) (string, error) {
	if raw == "" {
		return "", errors.New(label + "_empty")
	}
	if runtime.GOOS == "windows" {
		if err := safeio.ValidateWindowsAbsPath(raw); err != nil {
			return "", errors.New(label + "_path_invalid")
		}
	} else {
		if !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, 0) {
			return "", errors.New(label + "_path_invalid")
		}
		for _, r := range raw {
			if r < 0x20 || r == 0x7f {
				return "", errors.New(label + "_path_invalid")
			}
		}
		for _, seg := range strings.Split(raw, "/") {
			if seg == "." || seg == ".." {
				return "", errors.New(label + "_path_invalid")
			}
		}
	}
	cleaned := filepath.Clean(raw)
	if err := safeio.ValidateNoSymlinkChain(filepath.Dir(cleaned), false); err != nil {
		return "", errors.New(label + "_symlink_forbidden")
	}
	resolved, err := rulespack.ResolvePackDir(cleaned)
	if err != nil {
		switch {
		case errors.Is(err, rulespack.ErrSymlinkForbidden):
			return "", errors.New(label + "_symlink_forbidden")
		case errors.Is(err, rulespack.ErrVersionNotFound):
			return "", errors.New(label + "_not_found")
		default:
			return "", errors.New(label + "_invalid")
		}
	}
	resolved = filepath.Clean(resolved)
	if err := safeio.ValidateNoSymlinkChain(resolved, false); err != nil {
		return "", errors.New(label + "_symlink_forbidden")
	}
	return resolved, nil
}

func pathsEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		if err := safeio.ValidateWindowsAbsPath(a); err != nil {
			return false
		}
		if err := safeio.ValidateWindowsAbsPath(b); err != nil {
			return false
		}
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	if strings.ContainsRune(a, '\\') || strings.ContainsRune(b, '\\') {
		return false
	}
	for _, seg := range strings.Split(a, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	for _, seg := range strings.Split(b, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
