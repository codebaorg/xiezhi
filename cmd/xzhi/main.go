package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"xiezhi/internal/check"
	"xiezhi/internal/doctor"
	"xiezhi/internal/fixcmd"
	"xiezhi/internal/hooks"
	"xiezhi/internal/initcmd"
	"xiezhi/internal/synccmd"
	"xiezhi/internal/verdict"
)

const Version = "0.2.0-phase2"

var stageAllowedFlags = map[string]map[string]bool{
	"post-tool":  {"stage": true, "client": true, "repo": true, "config": true, "json": true},
	"stop":       {"stage": true, "client": true, "repo": true, "config": true, "ledger-dir": true, "allow-continue": true, "stop-max-retries": true, "json": true},
	"pre-commit": {"stage": true, "repo": true, "config": true, "index-file": true, "gitleaks-bin": true, "gitleaks-sha256": true, "gitleaks-config": true, "gitleaks-ignore": true, "json": true},
	"commit-msg": {"stage": true, "repo": true, "config": true, "msg-file": true, "json": true},
	"pre-push":   {"stage": true, "repo": true, "config": true, "json": true},
	"ci": {
		"stage": true, "plan": true, "results-out": true, "repo": true, "config": true, "json": true,
		"manifest": true, "jre21-home": true, "pmd-bin": true, "pmd-ruleset": true,
		"spotless-jar": true, "formatter-xml": true, "archunit-jar": true,
		"archunit-config": true, "archunit-baseline": true, "build-bin": true,
		"build-jdk": true, "maven-repo-local": true, "compile-ok": true,
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: xzhi <version|doctor|check|adjudicate|init|fix|sync> [flags]")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], ctx, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], ctx, stdin, stdout, stderr)
	case "adjudicate":
		return cmdAdjudicate(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "fix":
		return cmdFix(args[1:], ctx, stdout, stderr)
	case "sync":
		return cmdSync(args[1:], ctx, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command: %s\n", args[0])
		return 2
	}
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "version takes no positional arguments")
		return 2
	}
	if *jsonOut {
		b, _ := json.Marshal(map[string]any{"name": "xzhi", "version": Version, "schema_version": verdict.SchemaVersion})
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "xzhi %s\n", Version)
	return 0
}

func cmdDoctor(args []string, ctx context.Context, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	var manifestFlag multiOnceFlag
	fs.Var(&manifestFlag, "manifest", "explicit trusted manifest.json path to verify")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "doctor takes no positional arguments")
		return 2
	}
	if manifestFlag.set && manifestFlag.val == "" {
		fmt.Fprintln(stderr, "error: --manifest cannot be empty")
		return 2
	}
	rep := doctor.RunWithOptions(ctx, nil, doctor.Options{ManifestPath: manifestFlag.val})
	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	for _, t := range rep.Tools {
		_, _ = fmt.Fprintf(stdout, "%-10s %-11s %s %s\n", t.Name, t.Status, t.DiscoveredPath, t.Version)
	}
	for _, c := range rep.CommandChecks {
		_, _ = fmt.Fprintf(stdout, "cmd:%-6s %-11s %s %s\n", c.Name, c.Status, c.DiscoveredPath, c.Note)
	}
	return 0
}

type boolFlag interface {
	IsBoolFlag() bool
}

// detectUniqueAgentStage uses FlagSet metadata so option VALUES like `--config --stage=ci`
// or `--repo --stage=stop` are NEVER misclassified as stage flags!
func detectUniqueAgentStage(fs *flag.FlagSet, args []string) (stage string, unambiguous bool) {
	var stages []string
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
		f := fs.Lookup(name)
		if name == "stage" {
			if hasEq {
				stages = append(stages, val)
			} else if i+1 < len(args) {
				stages = append(stages, args[i+1])
				i++
			}
			continue
		}
		if f != nil {
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				continue // bool flag does not consume the next arg
			}
			if !hasEq && i+1 < len(args) {
				i++ // value flag consumes the next arg (even if it looks like "--stage=...")!
			}
		}
	}
	if len(stages) != 1 {
		return "", false
	}
	if stages[0] == "post-tool" || stages[0] == "stop" {
		return stages[0], true
	}
	return "", false
}

func writeAgentFlagErr(stage string, stdout io.Writer, code string) int {
	if stage == "post-tool" {
		_, _ = stdout.Write(hooks.EncodePostToolUse([]string{"[ERROR] " + code}, 10))
		return 0
	}
	_, _ = stdout.Write(hooks.EncodeStopDefault([]string{"[ERROR] " + code}, 10))
	return 0
}

func cmdCheck(args []string, ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var stageFlag multiOnceFlag
	fs.Var(&stageFlag, "stage", "check stage")
	client := fs.String("client", "", "agent client: claude|codex")
	repo := fs.String("repo", "", "target repository path")
	cfgPath := fs.String("config", "", "explicit config json path")
	planPath := fs.String("plan", "", "check plan json path")
	resultsOut := fs.String("results-out", "", "optional path to write ResultBundle JSON")
	msgFile := fs.String("msg-file", "", "commit message file path")
	indexFile := fs.String("index-file", "", "override GIT_INDEX_FILE")
	glBin := fs.String("gitleaks-bin", "", "trusted absolute gitleaks binary path")
	glSHA := fs.String("gitleaks-sha256", "", "expected SHA-256 of gitleaks binary")
	glCfg := fs.String("gitleaks-config", "", "trusted gitleaks config path")
	glIgnore := fs.String("gitleaks-ignore", "", "trusted gitleaks ignore path")
	ledgerDir := fs.String("ledger-dir", "", "external hook ledger directory")
	allowContinue := fs.Bool("allow-continue", false, "enable Stop continuation branch (PoC B only)")
	maxRetries := fs.Int("stop-max-retries", 0, "max Stop retries when --allow-continue is set")
	manifestPath := fs.String("manifest", "", "trusted tool manifest JSON path (ci stage)")
	jre21Home := fs.String("jre21-home", "", "private trimmed JRE 21 home (ci stage)")
	pmdBin := fs.String("pmd-bin", "", "PMD 7.7.0 CLI executable path (ci stage)")
	pmdRuleset := fs.String("pmd-ruleset", "", "PMD ruleset XML path (ci stage)")
	spotlessJar := fs.String("spotless-jar", "", "spotless-cli fat JAR path (ci stage)")
	formatterXML := fs.String("formatter-xml", "", "Eclipse formatter XML path (ci stage)")
	archunitJar := fs.String("archunit-jar", "", "archunit-runner fat JAR path (ci stage)")
	archunitConfig := fs.String("archunit-config", "", "ArchUnit config JSON path (ci stage)")
	archunitBaseline := fs.String("archunit-baseline", "", "ArchUnit read-only baseline directory (ci stage)")
	buildBin := fs.String("build-bin", "", "locked mvn/mvnd executable path (ci stage)")
	buildJDK := fs.String("build-jdk", "", "business build JDK home (ci stage)")
	mavenRepoLocal := fs.String("maven-repo-local", "", "local Maven repository path (ci stage)")
	compileOK := fs.Bool("compile-ok", false, "explicit upstream compile result; omit to auto-detect/execute compile (ci stage)")
	_ = fs.Bool("json", true, "machine JSON output (fixed for hook/ci stages)")

	agentStage, isAgent := detectUniqueAgentStage(fs, args)

	if err := fs.Parse(args); err != nil {
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, "invalid_check_flags")
		}
		return writeMachineErr(stdout, "invalid_check_flags")
	}
	// If fs.Parse succeeded with a unique valid stage, prefer it over pre-scan (handles `check --stage=stop arg --stage=ci`).
	if stageFlag.set && !stageFlag.dup && (stageFlag.val == "post-tool" || stageFlag.val == "stop") {
		agentStage = stageFlag.val
		isAgent = true
	}
	if fs.NArg() != 0 {
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, "unexpected_positional_args")
		}
		return writeMachineErr(stdout, "unexpected_positional_args")
	}
	if !stageFlag.set || stageFlag.dup {
		return writeMachineErr(stdout, "stage_flag_required_once")
	}
	allowed, ok := stageAllowedFlags[stageFlag.val]
	if !ok {
		return writeMachineErr(stdout, "invalid_stage")
	}

	badFlag := false
	jsonFalse := false
	allowContinueSet := false
	compileOKSet := false
	emptyConfigFlag := false
	emptyPathFlag := false
	fs.Visit(func(f *flag.Flag) {
		if !allowed[f.Name] {
			badFlag = true
		}
		if f.Name == "json" && f.Value.String() != "true" {
			jsonFalse = true
		}
		if f.Name == "allow-continue" {
			allowContinueSet = true
		}
		if f.Name == "compile-ok" {
			compileOKSet = true
		}
		if f.Name == "config" && f.Value.String() == "" {
			emptyConfigFlag = true
			emptyPathFlag = true
		}
		switch f.Name {
		case "repo", "manifest", "jre21-home", "pmd-bin", "pmd-ruleset", "spotless-jar",
			"formatter-xml", "archunit-jar", "archunit-config", "archunit-baseline",
			"build-bin", "build-jdk", "maven-repo-local":
			if f.Value.String() == "" {
				emptyPathFlag = true
			}
		}
	})
	if badFlag || jsonFalse || emptyPathFlag {
		code := "disallowed_flag_for_stage"
		if emptyConfigFlag {
			code = "empty_config_path"
		} else if emptyPathFlag {
			code = "empty_path_flag"
		}
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, code)
		}
		return writeMachineErr(stdout, code)
	}

	if allowContinueSet && *allowContinue && *maxRetries != 0 && (*maxRetries < 1 || *maxRetries > 2) {
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, "invalid_stop_max_retries")
		}
		return writeMachineErr(stdout, "invalid_stop_max_retries")
	}
	if allowContinueSet && !*allowContinue && *maxRetries != 0 {
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, "stop_max_retries_requires_allow_continue")
		}
		return writeMachineErr(stdout, "stop_max_retries_requires_allow_continue")
	}
	if !allowContinueSet && *maxRetries != 0 {
		if isAgent {
			return writeAgentFlagErr(agentStage, stdout, "stop_max_retries_requires_allow_continue")
		}
		return writeMachineErr(stdout, "stop_max_retries_requires_allow_continue")
	}

	out := check.Run(ctx, check.Options{
		Stage:              stageFlag.val,
		Client:             *client,
		RepoPath:           *repo,
		ConfigPath:         *cfgPath,
		PlanPath:           *planPath,
		ResultsOutPath:     *resultsOut,
		MsgFile:            *msgFile,
		IndexFile:          *indexFile,
		GitleaksBin:        *glBin,
		GitleaksSHA256:     *glSHA,
		GitleaksConfig:     *glCfg,
		GitleaksIgnore:     *glIgnore,
		LedgerDir:          *ledgerDir,
		AllowContinue:      *allowContinue,
		AllowContinueSet:   allowContinueSet,
		MaxContinueRetries: *maxRetries,
		ManifestPath:       *manifestPath,
		JRE21Home:          *jre21Home,
		PMDBin:             *pmdBin,
		PMDRuleset:         *pmdRuleset,
		SpotlessJar:        *spotlessJar,
		FormatterXML:       *formatterXML,
		ArchUnitJar:        *archunitJar,
		ArchUnitConfig:     *archunitConfig,
		ArchUnitBaseline:   *archunitBaseline,
		BuildBin:           *buildBin,
		BuildJDK:           *buildJDK,
		MavenRepoLocal:     *mavenRepoLocal,
		CompileOK:          *compileOK,
		CompileOKSet:       compileOKSet,
		Stdin:              stdin,
	})
	_, _ = stdout.Write(out.JSON)
	return out.ExitCode
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", "", "target repository path (default current directory; resolved to real git root)")
	dryRun := fs.Bool("dry-run", false, "preview planned changes without writing (default mode)")
	apply := fs.Bool("apply", false, "atomically apply controlled changes with backups; refuse on conflict")
	check := fs.Bool("check", false, "drift detection: exit 0 consistent, 1 drift or missing")
	uninstall := fs.Bool("uninstall", false, "remove only xzhi-controlled blocks/JSON nodes")
	xzhiBin := fs.String("xzhi-bin", "", "trusted absolute xzhi binary path (default placeholder <trusted-xzhi>)")
	glBin := fs.String("gitleaks-bin", "", "trusted absolute gitleaks binary path (default placeholder <trusted-gitleaks>)")
	glSHA := fs.String("gitleaks-sha256", "", "trusted gitleaks SHA-256 (default placeholder <trusted-gitleaks-sha256>)")
	glCfg := fs.String("gitleaks-config", "", "trusted absolute gitleaks config path (default placeholder)")
	glIgnore := fs.String("gitleaks-ignore", "", "trusted absolute gitleaks ignore path (default placeholder)")
	cfgPath := fs.String("config-path", "", "trusted absolute config path (default placeholder <trusted-config>)")
	jsonOut := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "init takes no positional arguments")
		return 2
	}
	modeFlagCount := 0
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "dry-run", "apply", "check", "uninstall":
			modeFlagCount++
		}
	})
	if modeFlagCount > 1 {
		fmt.Fprintln(stderr, "init modes are mutually exclusive: --dry-run --apply --check --uninstall")
		return 2
	}
	mode := initcmd.ModeDryRun
	switch {
	case *apply:
		mode = initcmd.ModeApply
	case *check:
		mode = initcmd.ModeCheck
	case *uninstall:
		mode = initcmd.ModeUninstall
	case *dryRun:
		mode = initcmd.ModeDryRun
	}

	res := initcmd.Run(initcmd.Options{
		Repo:           *repo,
		Mode:           mode,
		XzhiBin:        *xzhiBin,
		GitleaksBin:    *glBin,
		GitleaksSHA256: *glSHA,
		GitleaksConfig: *glCfg,
		GitleaksIgnore: *glIgnore,
		ConfigPath:     *cfgPath,
	})
	if *jsonOut {
		_, _ = stdout.Write(res.JSON())
	} else {
		_, _ = io.WriteString(stdout, res.Human())
	}
	return res.ExitCode
}

func cmdFix(args []string, ctx context.Context, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var repoFlag, filesFlag, filesFromFlag, manifestFlag multiOnceFlag
	var jre21Flag, spotlessJarFlag, formatterXMLFlag, importOrderFlag multiOnceFlag
	fs.Var(&repoFlag, "repo", "target repository path (default current directory)")
	fs.Var(&filesFlag, "files", "comma-separated exact .java paths (relative to repo or absolute inside repo)")
	fs.Var(&filesFromFlag, "files-from", "path to file containing one exact .java path per line")
	staged := fs.Bool("staged", false, "format added/modified .java files from git index (never runs git add)")
	fs.Var(&manifestFlag, "manifest", "trusted manifest.json path (verifies rule_runner_jdk and spotless_cli SHA-256)")
	fs.Var(&jre21Flag, "jre21-home", "private trimmed JRE 21 home")
	fs.Var(&spotlessJarFlag, "spotless-jar", "spotless-cli fat JAR path")
	fs.Var(&formatterXMLFlag, "formatter-xml", "Eclipse formatter XML path")
	fs.Var(&importOrderFlag, "import-order", "optional import order groups (e.g. java,javax,org,com,)")
	removeUnused := fs.Bool("remove-unused-imports", false, "remove unused imports via spotless-cli")
	dryRun := fs.Bool("dry-run", false, "preview pending formatting changes without writing (default mode)")
	apply := fs.Bool("apply", false, "apply formatting only to pending files after hash re-verification")
	jsonOut := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	writeFixErr := func(code string) int {
		if *jsonOut {
			r := fixcmd.Result{
				SchemaVersion: verdict.SchemaVersion,
				Mode:          fixcmd.ModeDryRun,
				Status:        verdict.StatusError,
				ExitCode:      2,
				Reason:        code,
			}
			if *apply && !*dryRun {
				r.Mode = fixcmd.ModeApply
			}
			_, _ = stdout.Write(r.JSON())
			return 2
		}
		fmt.Fprintf(stderr, "error: %s\n", code)
		return 2
	}
	if fs.NArg() != 0 {
		return writeFixErr("unexpected_positional_args")
	}

	emptyPathFlag := false
	emptyValueFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "repo", "files", "files-from", "manifest", "jre21-home", "spotless-jar", "formatter-xml":
			if f.Value.String() == "" {
				emptyPathFlag = true
			}
		case "import-order":
			if f.Value.String() == "" {
				emptyValueFlag = true
			}
		}
	})
	if emptyPathFlag {
		return writeFixErr("empty_path_flag")
	}
	if emptyValueFlag {
		return writeFixErr("empty_flag_value")
	}
	if *dryRun && *apply {
		return writeFixErr("conflicting_modes")
	}

	var files []string
	if filesFlag.set {
		parts := strings.Split(filesFlag.val, ",")
		files = make([]string, 0, len(parts))
		for _, p := range parts {
			if p == "" {
				return writeFixErr("empty_file_entry")
			}
			files = append(files, p)
		}
	}

	res := fixcmd.Run(ctx, fixcmd.Options{
		RepoPath:            repoFlag.val,
		Files:               files,
		FilesFrom:           filesFromFlag.val,
		Staged:              *staged,
		Apply:               *apply,
		DryRun:              *dryRun,
		ManifestPath:        manifestFlag.val,
		JRE21Home:           jre21Flag.val,
		SpotlessJar:         spotlessJarFlag.val,
		FormatterXML:        formatterXMLFlag.val,
		ImportOrder:         importOrderFlag.val,
		RemoveUnusedImports: *removeUnused,
	})
	if *jsonOut {
		_, _ = stdout.Write(res.JSON())
	} else {
		_, _ = io.WriteString(stdout, res.Human())
	}
	return res.ExitCode
}

func cmdSync(args []string, ctx context.Context, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var repoFlag, sourceFlag, clientFlag multiOnceFlag
	fs.Var(&repoFlag, "repo", "target repository path (default current directory; resolved to real git root)")
	fs.Var(&sourceFlag, "source", "controlled xzhi-rules checkout or unpacked rules pack directory")
	fs.Var(&clientFlag, "client", "target client: claude|codex|all (default all)")
	dryRun := fs.Bool("dry-run", false, "preview planned changes without writing (default mode)")
	apply := fs.Bool("apply", false, "atomically apply controlled sync with backups; refuse on conflict")
	chk := fs.Bool("check", false, "drift detection: exit 0 consistent, 1 drift, 2 error")
	uninstall := fs.Bool("uninstall", false, "remove only xzhi-managed blocks, skills, and MCP entries")
	jsonOut := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	writeSyncErr := func(code string) int {
		if *jsonOut {
			r := synccmd.Result{
				SchemaVersion: synccmd.SchemaVersion,
				Mode:          synccmd.ModeDryRun,
				Client:        synccmd.ClientAll,
				Status:        "error",
				ExitCode:      2,
				Files:         []synccmd.FileAction{},
				Conflicts:     []string{},
				Notes:         []string{},
				Backups:       []string{},
				Errors:        []string{code},
			}
			_, _ = stdout.Write(r.JSON())
			return 2
		}
		fmt.Fprintf(stderr, "error: %s\n", code)
		return 2
	}
	if fs.NArg() != 0 {
		return writeSyncErr("unexpected_positional_args")
	}

	if modeErr := checkSyncModeFlags(args); modeErr != "" {
		return writeSyncErr(modeErr)
	}

	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "repo", "source", "client":
			if f.Value.String() == "" {
				emptyFlag = true
			}
		}
	})
	if emptyFlag {
		return writeSyncErr("empty_flag_value")
	}

	mode := synccmd.ModeDryRun
	switch {
	case *apply:
		mode = synccmd.ModeApply
	case *chk:
		mode = synccmd.ModeCheck
	case *uninstall:
		mode = synccmd.ModeUninstall
	case *dryRun:
		mode = synccmd.ModeDryRun
	}

	client := synccmd.ClientAll
	if clientFlag.set {
		switch synccmd.Client(clientFlag.val) {
		case synccmd.ClientAll, synccmd.ClientClaude, synccmd.ClientCodex:
			client = synccmd.Client(clientFlag.val)
		default:
			return writeSyncErr("invalid_sync_client")
		}
	}

	res := synccmd.Run(ctx, synccmd.Options{
		Repo:        repoFlag.val,
		Source:      sourceFlag.val,
		Client:      client,
		Mode:        mode,
		XzhiVersion: Version,
	})
	if *jsonOut {
		_, _ = stdout.Write(res.JSON())
	} else {
		_, _ = io.WriteString(stdout, res.Human())
	}
	return res.ExitCode
}

// checkSyncModeFlags rejects repeated boolean mode flags (e.g. --apply --apply)
// and mutually exclusive mode combinations before relying on flag.FlagSet.Visit.
func checkSyncModeFlags(args []string) string {
	seen := map[string]int{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			break
		}
		trimmed := strings.TrimPrefix(a, "--")
		if len(trimmed) == len(a) {
			trimmed = strings.TrimPrefix(a, "-")
		}
		name, _, hasEq := strings.Cut(trimmed, "=")
		switch name {
		case "repo", "source", "client":
			if !hasEq && i+1 < len(args) {
				i++
			}
		case "dry-run", "apply", "check", "uninstall":
			seen[name]++
			if seen[name] > 1 {
				return "duplicate_mode_flag"
			}
		}
	}
	if len(seen) > 1 {
		return "mutually_exclusive_modes"
	}
	return ""
}

func cmdAdjudicate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("adjudicate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	planPath := fs.String("plan", "", "path to CheckPlan JSON (required)")
	resultsPath := fs.String("results", "", "path to ResultBundle JSON (required)")
	_ = fs.Bool("json", true, "machine JSON output (always enabled)")
	if err := fs.Parse(args); err != nil {
		return writeAdjErr(stdout, "invalid_adjudicate_flags")
	}
	if fs.NArg() != 0 {
		return writeAdjErr(stdout, "unexpected_positional_args")
	}
	jsonFalse := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "json" && f.Value.String() != "true" {
			jsonFalse = true
		}
	})
	if jsonFalse {
		return writeAdjErr(stdout, "json_output_cannot_be_disabled")
	}
	if *planPath == "" || *resultsPath == "" {
		return writeAdjErr(stdout, "plan_and_results_required")
	}

	pf, err := os.Open(*planPath)
	if err != nil {
		return writeAdjErr(stdout, "open_plan_failed")
	}
	defer pf.Close()
	plan, err := verdict.ParsePlan(pf)
	if err != nil {
		return writeAdjErr(stdout, err.Error())
	}

	var bundle *verdict.ResultBundle
	rf, err := os.Open(*resultsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bundle = nil
		} else {
			return writeAdjErr(stdout, "open_results_failed")
		}
	} else {
		defer rf.Close()
		b, pErr := verdict.ParseResultBundle(rf)
		if pErr != nil {
			return writeAdjErr(stdout, pErr.Error())
		}
		bundle = &b
	}

	report := verdict.Adjudicate("adjudicate", plan, bundle)
	b, _ := json.MarshalIndent(report, "", "  ")
	_, _ = stdout.Write(append(b, '\n'))
	return report.ExitCode()
}

func writeMachineErr(stdout io.Writer, code string) int {
	b, _ := json.MarshalIndent(map[string]any{
		"schema_version": verdict.SchemaVersion,
		"gate_status":    verdict.StatusError,
		"allow_action":   false,
		"reason":         code,
	}, "", "  ")
	_, _ = stdout.Write(append(b, '\n'))
	return 2
}

func writeAdjErr(stdout io.Writer, msg string) int {
	b, _ := json.MarshalIndent(map[string]any{
		"schema_version": verdict.SchemaVersion,
		"mode":           "adjudicate",
		"overall_status": verdict.StatusError,
		"gate_status":    verdict.StatusError,
		"allow_action":   false,
		"errors":         []string{msg},
	}, "", "  ")
	_, _ = stdout.Write(append(b, '\n'))
	return 2
}

type multiOnceFlag struct {
	set bool
	dup bool
	val string
}

func (f *multiOnceFlag) String() string { return f.val }
func (f *multiOnceFlag) Set(s string) error {
	if f.set {
		f.dup = true
		return errors.New("flag cannot be specified more than once")
	}
	f.set = true
	f.val = s
	return nil
}
