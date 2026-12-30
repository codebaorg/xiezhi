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
	"path/filepath"
	"strings"
	"syscall"

	"xiezhi/internal/check"
	"xiezhi/internal/doctor"
	"xiezhi/internal/fixcmd"
	"xiezhi/internal/hooks"
	"xiezhi/internal/initcmd"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/setupcmd"
	"xiezhi/internal/synccmd"
	"xiezhi/internal/verdict"
)

// Version is overridden at release build time via -ldflags "-X main.Version=<ver>".
var Version = "0.4.0-dev"

var stageAllowedFlags = map[string]map[string]bool{
	"post-tool":  {"stage": true, "client": true, "repo": true, "config": true, "json": true},
	"stop":       {"stage": true, "client": true, "repo": true, "config": true, "json": true},
	"pre-commit": {"stage": true, "repo": true, "config": true, "index-file": true, "gitleaks-bin": true, "gitleaks-sha256": true, "gitleaks-config": true, "gitleaks-ignore": true, "json": true},
	"commit-msg": {"stage": true, "repo": true, "config": true, "msg-file": true, "json": true},
	"pre-push":   {"stage": true, "repo": true, "config": true, "json": true},
	"ci": {
		"stage": true, "plan": true, "results-out": true, "repo": true, "config": true, "policy-config": true, "checks": true, "json": true,
		"verify-head": true, "expected-target-sha": true,
		"gitleaks-bin": true, "gitleaks-sha256": true, "gitleaks-config": true, "gitleaks-ignore": true,
		"manifest": true, "rules-pack": true, "rules-version": true, "rules-sha256": true,
		"jre21-home": true, "pmd-bin": true, "pmd-ruleset": true,
		"spotless-jar": true, "formatter-xml": true, "archunit-jar": true,
		"archunit-config": true, "archunit-baseline": true, "build-bin": true,
		"archunit-bindings": true, "archunit-bindings-sha256": true,
		"build-jdk": true, "maven-repo-local": true, "compile-ok": true,
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: xzhi <version|doctor|setup|acceptance|plan|check|adjudicate|init|fix|sync|rules> [flags]")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "doctor":
		return cmdDoctor(args[1:], ctx, stdout, stderr)
	case "plan":
		return cmdPlan(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], ctx, stdin, stdout, stderr)
	case "adjudicate":
		return cmdAdjudicate(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "setup":
		return cmdSetup(args[1:], ctx, stdout, stderr)
	case "acceptance":
		return cmdAcceptance(args[1:], stdout, stderr)
	case "hook-run":
		return cmdHookRun(args[1:], ctx, stdin, stdout, stderr)
	case "fix":
		return cmdFix(args[1:], ctx, stdout, stderr)
	case "sync":
		return cmdSync(args[1:], ctx, stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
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
	strict := fs.Bool("strict", false, "exit 1 unless git, manifest, jre21, pmd, spotless_cli, and archunit_runner are all OK")
	repo := fs.String("repo", "", "repository readiness")
	stage := fs.String("stage", "", "pre-commit, ci, agent or sync readiness")
	rules := fs.String("rules-pack", "", "verified rules pack for readiness")
	evidence := fs.String("evidence-dir", "", "real CLI host evidence directory")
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
	if *stage != "" && *stage != "pre-commit" && *stage != "ci" && *stage != "agent" && *stage != "sync" {
		return 2
	}
	rep := doctor.RunWithOptions(ctx, nil, doctor.Options{ManifestPath: manifestFlag.val, Repo: *repo, Stage: *stage, RulesPack: *rules, Version: Version, EvidenceDir: *evidence})
	code := 0
	var strictFailed []string
	if *strict {
		strictFailed = doctor.StrictFailures(rep)
		if len(strictFailed) > 0 {
			code = 1
		}
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return code
	}
	for _, t := range rep.Tools {
		_, _ = fmt.Fprintf(stdout, "%-16s %-11s %s %s\n", t.Name, t.Status, t.DiscoveredPath, t.Version)
		if t.Status != "OK" {
			if next := doctor.ToolNextStep(t); next != "" {
				_, _ = fmt.Fprintf(stdout, "  -> 下一步: %s\n", next)
			}
		}
	}
	for _, c := range rep.CommandChecks {
		_, _ = fmt.Fprintf(stdout, "cmd:%-12s %-11s %s %s\n", c.Name, c.Status, c.DiscoveredPath, c.Note)
	}
	for _, name := range []string{"git_hooks", "architecture", "claude", "codex"} {
		if item, ok := rep.Readiness[name]; ok {
			_, _ = fmt.Fprintf(stdout, "%-16s %-11s %s\n", name, item.Status, item.Reason)
			if item.NextStep != "" {
				_, _ = fmt.Fprintf(stdout, "  -> 下一步: %s\n", item.NextStep)
			}
		}
	}
	if len(strictFailed) > 0 {
		_, _ = fmt.Fprintf(stderr, "doctor --strict failed: %s\n", strings.Join(strictFailed, ", "))
	}
	return code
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
	policyCfgPath := fs.String("policy-config", "", "trusted central policy config path (ci stage)")
	var checksFlag multiOnceFlag
	fs.Var(&checksFlag, "checks", "comma-separated protected check scope (ci stage)")
	planPath := fs.String("plan", "", "check plan json path")
	resultsOut := fs.String("results-out", "", "optional path to write ResultBundle JSON")
	verifyHead := fs.Bool("verify-head", false, "verify git HEAD matches plan subject SHA (ci stage)")
	expectedTargetSHA := fs.String("expected-target-sha", "", "expected target/merge SHA bound to plan subject (ci stage)")
	msgFile := fs.String("msg-file", "", "commit message file path")
	indexFile := fs.String("index-file", "", "override GIT_INDEX_FILE")
	glBin := fs.String("gitleaks-bin", "", "trusted absolute gitleaks binary path")
	glSHA := fs.String("gitleaks-sha256", "", "expected SHA-256 of gitleaks binary")
	glCfg := fs.String("gitleaks-config", "", "trusted gitleaks config path")
	glIgnore := fs.String("gitleaks-ignore", "", "trusted gitleaks ignore path")
	var manifestFlag, archunitBindings, archunitBindingsSHA multiOnceFlag
	fs.Var(&manifestFlag, "manifest", "trusted tool manifest JSON path (ci stage)")
	var rulesPackFlag, rulesVersionFlag, rulesSHA256Flag multiOnceFlag
	fs.Var(&rulesPackFlag, "rules-pack", "verified enterprise rules pack directory (ci stage)")
	fs.Var(&rulesVersionFlag, "rules-version", "expected locked rules_version (ci stage, requires --rules-pack)")
	fs.Var(&rulesSHA256Flag, "rules-sha256", "expected locked rules-manifest.json SHA-256 (ci stage, requires --rules-pack)")
	jre21Home := fs.String("jre21-home", "", "private trimmed JRE 21 home (ci stage)")
	pmdBin := fs.String("pmd-bin", "", "PMD 7.7.0 CLI executable path (ci stage)")
	pmdRuleset := fs.String("pmd-ruleset", "", "PMD ruleset XML path (ci stage)")
	spotlessJar := fs.String("spotless-jar", "", "spotless-cli fat JAR path (ci stage)")
	formatterXML := fs.String("formatter-xml", "", "Eclipse formatter XML path (ci stage)")
	archunitJar := fs.String("archunit-jar", "", "archunit-runner fat JAR path (ci stage)")
	archunitConfig := fs.String("archunit-config", "", "ArchUnit config JSON path (ci stage)")
	archunitBaseline := fs.String("archunit-baseline", "", "ArchUnit read-only baseline directory (ci stage)")
	fs.Var(&archunitBindings, "archunit-bindings", "confirmed architecture package bindings (ci stage)")
	fs.Var(&archunitBindingsSHA, "archunit-bindings-sha256", "binding SHA-256 from protected CI configuration")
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
		if f.Name == "compile-ok" {
			compileOKSet = true
		}
		if f.Name == "config" && f.Value.String() == "" {
			emptyConfigFlag = true
			emptyPathFlag = true
		}
		switch f.Name {
		case "repo", "policy-config", "checks", "expected-target-sha", "gitleaks-bin", "gitleaks-sha256", "gitleaks-config", "gitleaks-ignore",
			"manifest", "rules-pack", "rules-version", "rules-sha256", "jre21-home", "pmd-bin", "pmd-ruleset", "spotless-jar",
			"formatter-xml", "archunit-jar", "archunit-config", "archunit-baseline", "archunit-bindings", "archunit-bindings-sha256",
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

	effectiveManifestPath := manifestFlag.val
	if stageFlag.val == "ci" && !manifestFlag.set {
		var err error
		effectiveManifestPath, err = xzruntime.ResolveManifestPath("")
		if err != nil {
			return writeMachineErr(stdout, err.Error())
		}
	}

	effectiveRulesPack := rulesPackFlag.val
	if stageFlag.val == "ci" && !rulesPackFlag.set {
		if envPack, ok := os.LookupEnv(rulespack.EnvRulesPack); ok {
			if envPack == "" {
				return writeMachineErr(stdout, "empty_rules_pack_env")
			}
			effectiveRulesPack = envPack
		}
	}

	var expectedChecks []string
	if checksFlag.set {
		expectedChecks = []string{checksFlag.val}
	}

	out := check.Run(ctx, check.Options{
		Stage:                  stageFlag.val,
		Client:                 *client,
		RepoPath:               *repo,
		ConfigPath:             *cfgPath,
		PolicyConfigPath:       *policyCfgPath,
		ExpectedChecks:         expectedChecks,
		PlanPath:               *planPath,
		ResultsOutPath:         *resultsOut,
		VerifyHead:             *verifyHead,
		ExpectedTargetSHA:      *expectedTargetSHA,
		MsgFile:                *msgFile,
		IndexFile:              *indexFile,
		GitleaksBin:            *glBin,
		GitleaksSHA256:         *glSHA,
		GitleaksConfig:         *glCfg,
		GitleaksIgnore:         *glIgnore,
		ManifestPath:           effectiveManifestPath,
		RulesPackDir:           effectiveRulesPack,
		RulesVersion:           rulesVersionFlag.val,
		RulesSHA256:            rulesSHA256Flag.val,
		XzhiVersion:            Version,
		JRE21Home:              *jre21Home,
		PMDBin:                 *pmdBin,
		PMDRuleset:             *pmdRuleset,
		SpotlessJar:            *spotlessJar,
		FormatterXML:           *formatterXML,
		ArchUnitJar:            *archunitJar,
		ArchUnitConfig:         *archunitConfig,
		ArchUnitBaseline:       *archunitBaseline,
		ArchUnitBindings:       archunitBindings.val,
		ArchUnitBindingsSHA256: archunitBindingsSHA.val,
		BuildBin:               *buildBin,
		BuildJDK:               *buildJDK,
		MavenRepoLocal:         *mavenRepoLocal,
		CompileOK:              *compileOK,
		CompileOKSet:           compileOKSet,
		Stdin:                  stdin,
	})
	_, _ = stdout.Write(out.JSON)
	return out.ExitCode
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", "", "target repository path (default current directory; resolved to real git root)")
	client := fs.String("client", "all", "agent clients: all, claude, codex")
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

	if *apply && (*xzhiBin == "" || *glBin == "" || *glSHA == "" || *glCfg == "" || *glIgnore == "" || *cfgPath == "") {
		r := initcmd.Result{SchemaVersion: 1, Mode: initcmd.ModeApply, Status: "error", ExitCode: 2, Errors: []string{"trusted_init_parameters_required_use_setup"}}
		if *jsonOut {
			_, _ = stdout.Write(r.JSON())
		} else {
			_, _ = io.WriteString(stdout, r.Human())
		}
		return 2
	}
	res := initcmd.Run(initcmd.Options{
		Client:         *client,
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

func cmdSetup(args []string, ctx context.Context, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := setupcmd.Options{Version: Version}
	var manifestSource, rulesSource, architectureSource multiOnceFlag
	fs.StringVar(&o.Repo, "repo", "", "target Git repository")
	fs.Var(&manifestSource, "manifest", "trusted runtime manifest")
	fs.Var(&rulesSource, "rules-pack", "verified rules pack")
	fs.StringVar(&o.Launcher, "xzhi-bin", "", "trusted launcher path")
	fs.StringVar(&o.Client, "client", "all", "all, claude or codex")
	fs.Var(&architectureSource, "architecture", "explicitly confirmed architecture bindings")
	fs.StringVar(&o.GitleaksBin, "gitleaks-bin", "", "override trusted Gitleaks path")
	fs.StringVar(&o.GitleaksSHA256, "gitleaks-sha256", "", "override Gitleaks digest")
	fs.StringVar(&o.GitleaksConfig, "gitleaks-config", "", "override trusted Gitleaks config")
	fs.StringVar(&o.GitleaksIgnore, "gitleaks-ignore", "", "override approved ignore set")
	jsonOut := fs.Bool("json", false, "structured readiness output")
	for _, mode := range []string{"dry-run", "apply", "check", "uninstall"} {
		fs.Bool(mode, false, "setup mode")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return 2
	}
	for _, source := range []multiOnceFlag{manifestSource, rulesSource, architectureSource} {
		if source.dup || (source.set && source.val == "") {
			return writeMachineErr(stdout, "invalid_setup_trusted_source")
		}
	}
	o.Manifest = manifestSource.val
	o.RulesPack = rulesSource.val
	o.Architecture = architectureSource.val
	count := 0
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "dry-run", "apply", "check", "uninstall":
			if f.Value.String() == "true" {
				count++
				o.Mode = f.Name
			}
		}
	})
	if count > 1 {
		return 2
	}
	r := setupcmd.Run(ctx, o)
	if *jsonOut {
		_, _ = stdout.Write(r.JSON())
	} else {
		_, _ = io.WriteString(stdout, r.Human())
	}
	return r.ExitCode
}

func cmdHookRun(args []string, ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hook-run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repo := fs.String("repo", "", "repository")
	event := fs.String("event", "", "Git event")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return setupcmd.RunHook(ctx, *repo, *event, fs.Args(), stdin, stdout, stderr)
}

func cmdFix(args []string, ctx context.Context, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var repoFlag, filesFlag, filesFromFlag, manifestFlag multiOnceFlag
	var rulesPackFlag, rulesVersionFlag, rulesSHA256Flag multiOnceFlag
	var jre21Flag, spotlessJarFlag, formatterXMLFlag, importOrderFlag multiOnceFlag
	fs.Var(&repoFlag, "repo", "target repository path (default current directory)")
	fs.Var(&filesFlag, "files", "comma-separated exact .java paths (relative to repo or absolute inside repo)")
	fs.Var(&filesFromFlag, "files-from", "path to file containing one exact .java path per line")
	staged := fs.Bool("staged", false, "format added/modified .java files from git index (never runs git add)")
	fs.Var(&manifestFlag, "manifest", "trusted manifest.json path (verifies rule_runner_jdk and spotless_cli SHA-256)")
	fs.Var(&rulesPackFlag, "rules-pack", "verified enterprise rules pack directory (resolves spotless/eclipse-formatter.xml)")
	fs.Var(&rulesVersionFlag, "rules-version", "expected locked rules_version (requires --rules-pack)")
	fs.Var(&rulesSHA256Flag, "rules-sha256", "expected locked rules-manifest.json SHA-256 (requires --rules-pack)")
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
		case "repo", "files", "files-from", "manifest", "rules-pack", "rules-version", "rules-sha256", "jre21-home", "spotless-jar", "formatter-xml":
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

	effectiveFixManifest := manifestFlag.val
	if !manifestFlag.set {
		if envManifest, ok := os.LookupEnv(xzruntime.ManifestEnvVar); ok {
			if envManifest == "" {
				return writeFixErr("empty_manifest_env")
			}
			effectiveFixManifest = envManifest
		}
	}

	effectiveFixRulesPack := rulesPackFlag.val
	if !rulesPackFlag.set {
		if envPack, ok := os.LookupEnv(rulespack.EnvRulesPack); ok {
			if envPack == "" {
				return writeFixErr("empty_rules_pack_env")
			}
			effectiveFixRulesPack = envPack
		}
	}

	res := fixcmd.Run(ctx, fixcmd.Options{
		RepoPath:            repoFlag.val,
		Files:               files,
		FilesFrom:           filesFromFlag.val,
		Staged:              *staged,
		Apply:               *apply,
		DryRun:              *dryRun,
		ManifestPath:        effectiveFixManifest,
		RulesPackDir:        effectiveFixRulesPack,
		RulesVersion:        rulesVersionFlag.val,
		RulesSHA256:         rulesSHA256Flag.val,
		XzhiVersion:         Version,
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

	var repoFlag, sourceFlag, clientFlag, targetsFlag, manifestFlag, rsBinFlag, rsSHAFlag multiOnceFlag
	fs.Var(&repoFlag, "repo", "target repository path (default current directory; resolved to real git root when inside Git)")
	fs.Var(&sourceFlag, "source", "controlled xzhi-rules checkout or unpacked rules pack directory containing rulesync.jsonc")
	fs.Var(&clientFlag, "client", "target client alias: claude|codex|all (default all)")
	fs.Var(&targetsFlag, "targets", "comma-separated rulesync target names (preserves source feature disables)")
	fs.Var(&manifestFlag, "manifest", "explicit trusted manifest.json path providing rulesync")
	fs.Var(&rsBinFlag, "rulesync-bin", "explicit absolute rulesync binary path override (requires --rulesync-sha256)")
	fs.Var(&rsSHAFlag, "rulesync-sha256", "expected lowercase SHA-256 for --rulesync-bin (required with --rulesync-bin)")
	dryRun := fs.Bool("dry-run", false, "preview planned changes without writing (default mode)")
	apply := fs.Bool("apply", false, "apply sync via rulesync with isolated staging and out-of-tree backups")
	chk := fs.Bool("check", false, "drift detection: exit 0 consistent, 1 drift, 2 error")
	uninstall := fs.Bool("uninstall", false, "remove only sync-owned outputs recorded in ownership state")
	jsonOut := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	writeSyncErr := func(code string) int {
		if *jsonOut {
			r := synccmd.Result{
				SchemaVersion: synccmd.SchemaVersion,
				Engine:        "rulesync",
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
		case "repo", "source", "client", "targets", "manifest", "rulesync-bin", "rulesync-sha256":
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

	var explicitTargets []string
	if targetsFlag.set {
		explicitTargets = []string{targetsFlag.val}
	}

	res := synccmd.Run(ctx, synccmd.Options{
		Repo:           repoFlag.val,
		Source:         sourceFlag.val,
		Client:         client,
		Targets:        explicitTargets,
		Mode:           mode,
		ManifestPath:   manifestFlag.val,
		RulesyncBin:    rsBinFlag.val,
		RulesyncSHA256: rsSHAFlag.val,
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

func cmdPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var repoFlag, baseSHAFlag, targetSHAFlag, mergeSHAFlag, objFmtFlag multiOnceFlag
	var manifestFlag, rulesPackFlag, rulesVersionFlag, rulesSHA256Flag multiOnceFlag
	var archBindingsFlag, archBindingsSHAFlag, policyCfgFlag, checksFlag, runIDFlag, outFlag multiOnceFlag
	fs.Var(&repoFlag, "repo", "target repository path (default current directory)")
	fs.Var(&baseSHAFlag, "base-sha", "base commit lowercase hex SHA (required for gitleaks)")
	fs.Var(&targetSHAFlag, "target-sha", "target commit lowercase hex SHA (required)")
	fs.Var(&mergeSHAFlag, "merge-result-sha", "optional merge result lowercase hex SHA")
	fs.Var(&objFmtFlag, "object-format", "optional git object format: sha1|sha256")
	fs.Var(&manifestFlag, "manifest", "trusted runtime manifest.json path")
	fs.Var(&rulesPackFlag, "rules-pack", "verified rules pack directory")
	fs.Var(&rulesVersionFlag, "rules-version", "optional expected locked rules_version")
	fs.Var(&rulesSHA256Flag, "rules-sha256", "optional expected rules-manifest.json SHA-256")
	fs.Var(&archBindingsFlag, "archunit-bindings", "optional explicit architecture bindings path")
	fs.Var(&archBindingsSHAFlag, "archunit-bindings-sha256", "expected SHA-256 of archunit-bindings.json from protected CI inputs")
	fs.Var(&policyCfgFlag, "policy-config", "optional trusted central policy config path")
	fs.Var(&checksFlag, "checks", "comma-separated checks: gitleaks,java,pmd,spotless,archunit,enforcer (default gitleaks,java)")
	fs.Var(&runIDFlag, "run-id", "optional explicit run_id")
	fs.Var(&outFlag, "out", "optional path to write CheckPlan JSON")
	_ = fs.Bool("json", true, "machine JSON output")

	if detectDuplicateFlags(fs, args) {
		return writeMachineErr(stdout, "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(stderr)
			fs.Usage()
			return 0
		}
		return writeMachineErr(stdout, "invalid_plan_flags")
	}
	if fs.NArg() != 0 {
		return writeMachineErr(stdout, "unexpected_positional_args")
	}
	jsonFalse := false
	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "json" && f.Value.String() != "true" {
			jsonFalse = true
		}
		if f.Name != "json" && f.Value.String() == "" {
			emptyFlag = true
		}
	})
	if jsonFalse {
		return writeMachineErr(stdout, "json_output_cannot_be_disabled")
	}
	if emptyFlag {
		return writeMachineErr(stdout, "empty_flag_value")
	}

	effectiveManifest := manifestFlag.val
	if !manifestFlag.set {
		var err error
		effectiveManifest, err = xzruntime.ResolveManifestPath("")
		if err != nil {
			return writeMachineErr(stdout, err.Error())
		}
	}
	effectiveRulesPack := rulesPackFlag.val
	if !rulesPackFlag.set {
		if envPack, ok := os.LookupEnv(rulespack.EnvRulesPack); ok {
			if envPack == "" {
				return writeMachineErr(stdout, "empty_rules_pack_env")
			}
			effectiveRulesPack = envPack
		}
	}

	var checks []string
	if checksFlag.set {
		checks = []string{checksFlag.val}
	}
	plan, err := check.GeneratePlan(check.PlanOptions{
		RepoPath:               repoFlag.val,
		BaseSHA:                baseSHAFlag.val,
		TargetSHA:              targetSHAFlag.val,
		MergeResultSHA:         mergeSHAFlag.val,
		ObjectFormat:           objFmtFlag.val,
		ManifestPath:           effectiveManifest,
		RulesPackDir:           effectiveRulesPack,
		RulesVersion:           rulesVersionFlag.val,
		RulesSHA256:            rulesSHA256Flag.val,
		XzhiVersion:            Version,
		ArchUnitBindings:       archBindingsFlag.val,
		ArchUnitBindingsSHA256: archBindingsSHAFlag.val,
		PolicyConfigPath:       policyCfgFlag.val,
		Checks:                 checks,
		RunID:                  runIDFlag.val,
	})
	if err != nil {
		return writeMachineErr(stdout, err.Error())
	}
	data, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return writeMachineErr(stdout, "plan_marshal_failed")
	}
	data = append(data, '\n')
	if outFlag.set {
		if err := writePlanFileAtomic(outFlag.val, data); err != nil {
			return writeMachineErr(stdout, err.Error())
		}
	}
	_, _ = stdout.Write(data)
	return 0
}

func writePlanFileAtomic(outPath string, data []byte) error {
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return errors.New("plan_out_path_invalid")
	}
	realDir, err := filepath.EvalSymlinks(filepath.Dir(absOut))
	if err != nil {
		return errors.New("plan_out_dir_invalid")
	}
	realOut := filepath.Join(realDir, filepath.Base(absOut))
	if lfi, lErr := os.Lstat(realOut); lErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return errors.New("plan_out_symlink_forbidden")
		}
		if !lfi.Mode().IsRegular() {
			return errors.New("plan_out_not_regular_file")
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return errors.New("plan_out_stat_failed")
	}
	tmp, err := os.CreateTemp(realDir, ".xzhi-plan-*")
	if err != nil {
		return errors.New("plan_out_create_temp_failed")
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return errors.New("plan_out_chmod_failed")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return errors.New("plan_out_write_failed")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New("plan_out_sync_failed")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("plan_out_close_failed")
	}
	if err := os.Rename(tmpName, realOut); err != nil {
		return errors.New("plan_out_rename_failed")
	}
	cleanup = false
	return nil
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

func detectDuplicateFlags(fs *flag.FlagSet, args []string) bool {
	seen := make(map[string]bool)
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
		if seen[name] {
			return true
		}
		seen[name] = true
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				continue
			}
			if !hasEq && i+1 < len(args) {
				i++
			}
		}
	}
	return false
}

func detectJSONFlag(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" || a == "--json=true" || a == "-json=true" {
			return true
		}
	}
	return false
}

func writeRulesErr(stdout, stderr io.Writer, jsonOut bool, sub, code string) int {
	if jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(map[string]any{
			"status":     "error",
			"subcommand": sub,
			"reason":     code,
		}))
		return 2
	}
	fmt.Fprintf(stderr, "error: %s\n", code)
	return 2
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: xzhi rules <verify|install|list|switch|rollback> [flags]")
		return 2
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "verify":
		return cmdRulesVerify(subArgs, stdout, stderr)
	case "install":
		return cmdRulesInstall(subArgs, stdout, stderr)
	case "list":
		return cmdRulesList(subArgs, stdout, stderr)
	case "switch":
		return cmdRulesSwitch(subArgs, stdout, stderr)
	case "rollback":
		return cmdRulesRollback(subArgs, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown rules subcommand: %s\n", sub)
		return 2
	}
}

func cmdRulesVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules verify", flag.ContinueOnError)
	jsonHint := detectJSONFlag(args)
	if jsonHint {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(stderr)
	}
	var packFlag, baseDirFlag, xzhiVerFlag, expectedVerFlag, expectedSHAFlag multiOnceFlag
	fs.Var(&packFlag, "pack", "rules pack directory (required)")
	fs.Var(&baseDirFlag, "base-dir", "optional containment root directory")
	fs.Var(&xzhiVerFlag, "xzhi-version", "override current xzhi version for compatibility check")
	fs.Var(&expectedVerFlag, "expected-version", "optional expected rules_version")
	fs.Var(&expectedSHAFlag, "expected-sha256", "optional expected rules-manifest.json SHA-256")
	jsonOut := fs.Bool("json", false, "output JSON")

	if detectDuplicateFlags(fs, args) {
		return writeRulesErr(stdout, stderr, jsonHint, "verify", "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonHint {
				fs.SetOutput(stderr)
				fs.Usage()
			}
			return 0
		}
		return writeRulesErr(stdout, stderr, jsonHint, "verify", "invalid_flags")
	}
	if fs.NArg() != 0 {
		return writeRulesErr(stdout, stderr, *jsonOut, "verify", "unexpected_positional_args")
	}
	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pack", "base-dir", "xzhi-version", "expected-version", "expected-sha256":
			if f.Value.String() == "" {
				emptyFlag = true
			}
		}
	})
	if emptyFlag {
		return writeRulesErr(stdout, stderr, *jsonOut, "verify", "empty_flag_value")
	}
	if !packFlag.set {
		return writeRulesErr(stdout, stderr, *jsonOut, "verify", "pack_required")
	}
	xzhiVer := Version
	if xzhiVerFlag.set {
		xzhiVer = xzhiVerFlag.val
	}
	pack, err := rulespack.Verify(rulespack.VerifyOptions{
		PackDir:            packFlag.val,
		BaseDir:            baseDirFlag.val,
		CurrentXzhiVersion: xzhiVer,
		ExpectedVersion:    expectedVerFlag.val,
		ExpectedSHA256:     expectedSHAFlag.val,
	})
	if err != nil {
		return writeRulesErr(stdout, stderr, *jsonOut, "verify", err.Error())
	}
	if *jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(map[string]any{
			"status":           "ok",
			"rules_version":    pack.Manifest.RulesVersion,
			"min_xzhi_version": pack.Manifest.MinXzhiVersion,
			"manifest_sha256":  pack.ManifestSHA256,
			"file_count":       len(pack.Manifest.Files),
			"dir":              pack.Dir,
			"resolved_dir":     pack.ResolvedDir,
		}))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "ok: rules_version=%s min_xzhi_version=%s files=%d manifest_sha256=%s\n",
		pack.Manifest.RulesVersion, pack.Manifest.MinXzhiVersion, len(pack.Manifest.Files), pack.ManifestSHA256)
	return 0
}

func cmdRulesInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules install", flag.ContinueOnError)
	jsonHint := detectJSONFlag(args)
	if jsonHint {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(stderr)
	}
	var archiveFlag, shaFlag, shaFileFlag, rootFlag, xzhiVerFlag multiOnceFlag
	fs.Var(&archiveFlag, "archive", "rules pack .tar.gz archive path (required)")
	fs.Var(&shaFlag, "sha256", "expected lowercase hex SHA-256 of archive")
	fs.Var(&shaFileFlag, "sha256-file", "path to .sha256 checksum file for archive")
	fs.Var(&rootFlag, "root", "rules root directory holding releases/ and current symlink (required)")
	fs.Var(&xzhiVerFlag, "xzhi-version", "override current xzhi version for compatibility check")
	activate := fs.Bool("activate", false, "atomically switch <root>/current to installed version")
	apply := fs.Bool("apply", false, "install archive into <root>/releases/<version> without activating")
	dryRun := fs.Bool("dry-run", false, "preview install without writing under <root> (default when neither --apply nor --activate is set)")
	jsonOut := fs.Bool("json", false, "output JSON")

	if detectDuplicateFlags(fs, args) {
		return writeRulesErr(stdout, stderr, jsonHint, "install", "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonHint {
				fs.SetOutput(stderr)
				fs.Usage()
			}
			return 0
		}
		return writeRulesErr(stdout, stderr, jsonHint, "install", "invalid_flags")
	}
	if fs.NArg() != 0 {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", "unexpected_positional_args")
	}
	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "archive", "sha256", "sha256-file", "root", "xzhi-version":
			if f.Value.String() == "" {
				emptyFlag = true
			}
		}
	})
	if emptyFlag {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", "empty_flag_value")
	}
	if !archiveFlag.set || !rootFlag.set {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", "archive_and_root_required")
	}
	if shaFlag.set && shaFileFlag.set {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", "conflicting_sha256_flags")
	}
	if *dryRun && *apply {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", "conflicting_modes")
	}
	xzhiVer := Version
	if xzhiVerFlag.set {
		xzhiVer = xzhiVerFlag.val
	}
	res, err := rulespack.Install(rulespack.InstallOptions{
		ArchivePath:        archiveFlag.val,
		SHA256:             shaFlag.val,
		SHA256File:         shaFileFlag.val,
		Root:               rootFlag.val,
		CurrentXzhiVersion: xzhiVer,
		Activate:           *activate,
		Apply:              *apply,
		DryRun:             *dryRun,
	})
	if err != nil {
		return writeRulesErr(stdout, stderr, *jsonOut, "install", err.Error())
	}
	if *jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(res))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%s: action=%s rules_version=%s dry_run=%t activated=%t release_dir=%s\n",
		res.Status, res.Action, res.RulesVersion, res.DryRun, res.Activated, res.ReleaseDir)
	return 0
}

func cmdRulesList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
	jsonHint := detectJSONFlag(args)
	if jsonHint {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(stderr)
	}
	var rootFlag multiOnceFlag
	fs.Var(&rootFlag, "root", "rules root directory (required)")
	jsonOut := fs.Bool("json", false, "output JSON")

	if detectDuplicateFlags(fs, args) {
		return writeRulesErr(stdout, stderr, jsonHint, "list", "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonHint {
				fs.SetOutput(stderr)
				fs.Usage()
			}
			return 0
		}
		return writeRulesErr(stdout, stderr, jsonHint, "list", "invalid_flags")
	}
	if fs.NArg() != 0 {
		return writeRulesErr(stdout, stderr, *jsonOut, "list", "unexpected_positional_args")
	}
	if !rootFlag.set || rootFlag.val == "" {
		return writeRulesErr(stdout, stderr, *jsonOut, "list", "root_required")
	}
	res, err := rulespack.List(rulespack.ListOptions{Root: rootFlag.val})
	if err != nil {
		return writeRulesErr(stdout, stderr, *jsonOut, "list", err.Error())
	}
	if *jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(res))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "current=%s previous=%s\n", res.CurrentVersion, res.PreviousVersion)
	for _, v := range res.Versions {
		mark := " "
		if v == res.CurrentVersion {
			mark = "*"
		}
		_, _ = fmt.Fprintf(stdout, "%s %s\n", mark, v)
	}
	return 0
}

func cmdRulesSwitch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules switch", flag.ContinueOnError)
	jsonHint := detectJSONFlag(args)
	if jsonHint {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(stderr)
	}
	var rootFlag, verFlag, xzhiVerFlag multiOnceFlag
	fs.Var(&rootFlag, "root", "rules root directory (required)")
	fs.Var(&verFlag, "version", "target installed rules_version (required)")
	fs.Var(&xzhiVerFlag, "xzhi-version", "override current xzhi version for compatibility check")
	dryRun := fs.Bool("dry-run", false, "preview switch without modifying current symlink")
	jsonOut := fs.Bool("json", false, "output JSON")

	if detectDuplicateFlags(fs, args) {
		return writeRulesErr(stdout, stderr, jsonHint, "switch", "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonHint {
				fs.SetOutput(stderr)
				fs.Usage()
			}
			return 0
		}
		return writeRulesErr(stdout, stderr, jsonHint, "switch", "invalid_flags")
	}
	if fs.NArg() != 0 {
		return writeRulesErr(stdout, stderr, *jsonOut, "switch", "unexpected_positional_args")
	}
	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "root", "version", "xzhi-version":
			if f.Value.String() == "" {
				emptyFlag = true
			}
		}
	})
	if emptyFlag {
		return writeRulesErr(stdout, stderr, *jsonOut, "switch", "empty_flag_value")
	}
	if !rootFlag.set || !verFlag.set {
		return writeRulesErr(stdout, stderr, *jsonOut, "switch", "root_and_version_required")
	}
	xzhiVer := Version
	if xzhiVerFlag.set {
		xzhiVer = xzhiVerFlag.val
	}
	res, err := rulespack.Switch(rulespack.SwitchOptions{
		Root:               rootFlag.val,
		Version:            verFlag.val,
		CurrentXzhiVersion: xzhiVer,
		DryRun:             *dryRun,
	})
	if err != nil {
		return writeRulesErr(stdout, stderr, *jsonOut, "switch", err.Error())
	}
	if *jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(res))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%s: action=%s version=%s previous=%s dry_run=%t\n",
		res.Status, res.Action, res.Version, res.PreviousVersion, res.DryRun)
	return 0
}

func cmdRulesRollback(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules rollback", flag.ContinueOnError)
	jsonHint := detectJSONFlag(args)
	if jsonHint {
		fs.SetOutput(io.Discard)
	} else {
		fs.SetOutput(stderr)
	}
	var rootFlag, verFlag, xzhiVerFlag multiOnceFlag
	fs.Var(&rootFlag, "root", "rules root directory (required)")
	fs.Var(&verFlag, "version", "optional explicit version to roll back to (default previous)")
	fs.Var(&xzhiVerFlag, "xzhi-version", "override current xzhi version for compatibility check")
	dryRun := fs.Bool("dry-run", false, "preview rollback without modifying current symlink")
	jsonOut := fs.Bool("json", false, "output JSON")

	if detectDuplicateFlags(fs, args) {
		return writeRulesErr(stdout, stderr, jsonHint, "rollback", "duplicate_flag")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if jsonHint {
				fs.SetOutput(stderr)
				fs.Usage()
			}
			return 0
		}
		return writeRulesErr(stdout, stderr, jsonHint, "rollback", "invalid_flags")
	}
	if fs.NArg() != 0 {
		return writeRulesErr(stdout, stderr, *jsonOut, "rollback", "unexpected_positional_args")
	}
	emptyFlag := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "root", "version", "xzhi-version":
			if f.Value.String() == "" {
				emptyFlag = true
			}
		}
	})
	if emptyFlag {
		return writeRulesErr(stdout, stderr, *jsonOut, "rollback", "empty_flag_value")
	}
	if !rootFlag.set {
		return writeRulesErr(stdout, stderr, *jsonOut, "rollback", "root_required")
	}
	xzhiVer := Version
	if xzhiVerFlag.set {
		xzhiVer = xzhiVerFlag.val
	}
	res, err := rulespack.Rollback(rulespack.RollbackOptions{
		Root:               rootFlag.val,
		Version:            verFlag.val,
		CurrentXzhiVersion: xzhiVer,
		DryRun:             *dryRun,
	})
	if err != nil {
		return writeRulesErr(stdout, stderr, *jsonOut, "rollback", err.Error())
	}
	if *jsonOut {
		_, _ = stdout.Write(rulespack.MarshalJSONBytes(res))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%s: action=%s version=%s previous=%s dry_run=%t\n",
		res.Status, res.Action, res.Version, res.PreviousVersion, res.DryRun)
	return 0
}
