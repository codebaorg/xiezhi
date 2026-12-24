// Package synccmd implements `xzhi sync`: controlled distribution of
// AGENTS.md (single source of truth), thin CLAUDE.md bridge (@AGENTS.md),
// enterprise Skills, and read-only MCP declarations from a controlled
// xzhi-rules source directory.
//
// It never touches .codex/hooks.json, .claude/settings.json, pom.xml, src/,
// docs/, git config, ~/.codex, or ~/.claude.
package synccmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/rulespack"
	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
)

const (
	SchemaVersion = 1

	AgentsMDRel        = "AGENTS.md"
	AgentsOverrideRel  = "AGENTS.override.md"
	ClaudeMDRel        = "CLAUDE.md"
	ClaudeSkillsDirRel = ".claude/skills"
	CodexSkillsDirRel  = ".codex/skills"
	ClaudeMCPRel       = ".mcp.json"
	CodexConfigTOMLRel = ".codex/config.toml"
	SyncStateRel       = ".xiezhi/sync-state.json"
	ManagedSkillFile   = ".xzhi-managed.json"

	DefaultFilePerm  = 0o644
	DefaultStatePerm = 0o600

	MaxManifestBytes  = 4 << 20   // 4 MiB
	MaxBlockBytes     = 256 << 10 // 256 KiB
	MaxTextFileBytes  = 4 << 20   // 4 MiB
	MaxSkillFileBytes = 512 << 10 // 512 KiB
	MaxMCPJSONBytes   = 1 << 20   // 1 MiB
	MaxStateBytes     = 1 << 20   // 1 MiB
	MaxSkillCount     = 200
	MaxSkillFiles     = 100
	MaxMCPServers     = 100
)

// Mode selects one of the mutually exclusive sync behaviors.
type Mode string

const (
	ModeDryRun    Mode = "dry-run"
	ModeApply     Mode = "apply"
	ModeCheck     Mode = "check"
	ModeUninstall Mode = "uninstall"
)

// Client selects which client artifacts to sync.
type Client string

const (
	ClientAll    Client = "all"
	ClientClaude Client = "claude"
	ClientCodex  Client = "codex"
)

func (c Client) includesClaude() bool { return c == ClientAll || c == ClientClaude }
func (c Client) includesCodex() bool  { return c == ClientAll || c == ClientCodex }

// Action is the per-file outcome/plan reported by sync.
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

// Options controls one `xzhi sync` invocation.
type Options struct {
	Mutate      safeio.FileMutation
	PlanOnly    bool
	Repo        string
	Source      string
	Client      Client
	Mode        Mode
	XzhiVersion string
}

// FileAction describes the outcome/plan for one controlled target file.
type FileAction struct {
	Path        string `json:"path"`
	Kind        string `json:"kind"` // agents_md | claude_md | skill | mcp | state
	Client      string `json:"client,omitempty"`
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
	SchemaVersion    int          `json:"schema_version"`
	Mode             Mode         `json:"mode"`
	Client           Client       `json:"client"`
	RepoRoot         string       `json:"repo_root,omitempty"`
	SourceDir        string       `json:"source_dir,omitempty"`
	SourceVersion    string       `json:"source_version,omitempty"`
	ManifestVerified bool         `json:"manifest_verified"`
	SkillsCount      int          `json:"skills_count"`
	MCPServersCount  int          `json:"mcp_servers_count"`
	Status           string       `json:"status"` // ok | drift | error
	ExitCode         int          `json:"exit_code"`
	Consistent       bool         `json:"consistent"`
	Changed          bool         `json:"changed"`
	Files            []FileAction `json:"files"`
	Conflicts        []string     `json:"conflicts"`
	Notes            []string     `json:"notes"`
	Backups          []string     `json:"backups"`
	Errors           []string     `json:"errors,omitempty"`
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
	fmt.Fprintf(&b, "xzhi sync mode=%s client=%s status=%s repo=%s source_version=%s manifest_verified=%t skills=%d mcp_servers=%d\n",
		r.Mode, r.Client, r.Status, r.RepoRoot, r.SourceVersion, r.ManifestVerified, r.SkillsCount, r.MCPServersCount)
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

type filePlan struct {
	rel         string
	kind        string
	client      string
	action      Action
	reason      string
	newContent  []byte
	preview     string
	write       bool
	del         bool
	hadExisting bool
	existing    []byte
	mode        os.FileMode
	applied     bool
	backupPath  string
	bytesBefore int
	bytesAfter  int
}

func (p filePlan) toAction() FileAction {
	return FileAction{
		Path:        p.rel,
		Kind:        p.kind,
		Client:      p.client,
		Action:      p.action,
		Reason:      p.reason,
		Preview:     p.preview,
		Applied:     p.applied,
		BackupPath:  p.backupPath,
		BytesBefore: p.bytesBefore,
		BytesAfter:  p.bytesAfter,
	}
}

type syncState struct {
	SchemaVersion int                          `json:"schema_version"`
	ManagedSkills map[string]map[string]string `json:"managed_skills,omitempty"` // client -> skillID -> digest
	ManagedMCP    map[string]map[string]string `json:"managed_mcp,omitempty"`    // client -> serverID -> entrySHA256
}

func emptySyncState() syncState {
	return syncState{
		SchemaVersion: SchemaVersion,
		ManagedSkills: map[string]map[string]string{},
		ManagedMCP:    map[string]map[string]string{},
	}
}

func (s syncState) isEmpty() bool {
	for _, m := range s.ManagedSkills {
		if len(m) > 0 {
			return false
		}
	}
	for _, m := range s.ManagedMCP {
		if len(m) > 0 {
			return false
		}
	}
	return true
}

func (s syncState) clone() syncState {
	out := emptySyncState()
	for c, m := range s.ManagedSkills {
		cp := make(map[string]string, len(m))
		for k, v := range m {
			cp[k] = v
		}
		if len(cp) > 0 {
			out.ManagedSkills[c] = cp
		}
	}
	for c, m := range s.ManagedMCP {
		cp := make(map[string]string, len(m))
		for k, v := range m {
			cp[k] = v
		}
		if len(cp) > 0 {
			out.ManagedMCP[c] = cp
		}
	}
	return out
}

func (s syncState) marshal() ([]byte, error) {
	// Drop empty nested maps for deterministic output.
	for c, m := range s.ManagedSkills {
		if len(m) == 0 {
			delete(s.ManagedSkills, c)
		}
	}
	for c, m := range s.ManagedMCP {
		if len(m) == 0 {
			delete(s.ManagedMCP, c)
		}
	}
	if len(s.ManagedSkills) == 0 {
		s.ManagedSkills = nil
	}
	if len(s.ManagedMCP) == 0 {
		s.ManagedMCP = nil
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Run plans and optionally applies a controlled, idempotent sync or uninstall.
func Run(ctx context.Context, opts Options) Result {
	mode := opts.Mode
	if mode == "" {
		mode = ModeDryRun
	}
	client := opts.Client
	if client == "" {
		client = ClientAll
	}
	res := Result{
		SchemaVersion: SchemaVersion,
		Mode:          mode,
		Client:        client,
		Status:        "error",
		ExitCode:      2,
		Files:         []FileAction{},
		Conflicts:     []string{},
		Notes:         []string{},
		Backups:       []string{},
	}
	switch mode {
	case ModeDryRun, ModeApply, ModeCheck, ModeUninstall:
	default:
		res.Errors = append(res.Errors, "invalid_sync_mode")
		return res
	}
	switch client {
	case ClientAll, ClientClaude, ClientCodex:
	default:
		res.Errors = append(res.Errors, "invalid_sync_client")
		return res
	}

	repoRoot, code := resolveRepoRoot(ctx, opts.Repo)
	if code != "" {
		res.Errors = append(res.Errors, code)
		return res
	}
	res.RepoRoot = repoRoot

	var (
		sourceDir  string
		sourceRoot *os.Root
		mf         loadedManifest
		blockBody  string
		skills     []loadedSkill
		mcpList    []loadedMCPServer
	)

	// Uninstall can run with or without --source; when --source is provided,
	// we still verify it strictly (manifest, symlinks, schema).
	if opts.Source != "" || mode != ModeUninstall {
		var requireManifest bool
		sourceDir, requireManifest, code = resolveSourceDir(opts.Source)
		if code != "" {
			res.Errors = append(res.Errors, code)
			return res
		}
		res.SourceDir = sourceDir

		var err error
		sourceRoot, err = os.OpenRoot(sourceDir)
		if err != nil {
			res.Errors = append(res.Errors, "open_source_dir_failed")
			return res
		}
		defer sourceRoot.Close()

		mf, code = loadAndVerifyManifest(sourceRoot, opts.XzhiVersion)
		if code != "" {
			res.Errors = append(res.Errors, code)
			return res
		}
		if requireManifest && !mf.verified {
			res.Errors = append(res.Errors, "source_manifest_required")
			return res
		}
		res.ManifestVerified = mf.verified
		res.SourceVersion = mf.version

		blockBody, code = loadAgentsBlock(sourceRoot, mf)
		if code != "" {
			res.Errors = append(res.Errors, code)
			return res
		}

		skills, code = loadSkills(sourceRoot, mf)
		if code != "" {
			res.Errors = append(res.Errors, code)
			return res
		}

		mcpList, code = loadMCPCatalog(sourceRoot, mf)
		if code != "" {
			res.Errors = append(res.Errors, code)
			return res
		}
	}

	for _, sk := range skills {
		if (client.includesClaude() && sk.hasClient("claude")) || (client.includesCodex() && sk.hasClient("codex")) {
			res.SkillsCount++
		}
	}
	for _, sv := range mcpList {
		if (client.includesClaude() && sv.hasClient("claude")) || (client.includesCodex() && sv.hasClient("codex")) {
			res.MCPServersCount++
		}
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		res.Errors = append(res.Errors, "open_repo_root_failed")
		return res
	}
	defer root.Close()

	// Preflight .xiezhi and .xiezhi/backups in all modes so symlinked backup
	// or state directories always fail closed with ERROR/2.
	if bErr := preflightBackupDir(root); bErr != "" {
		res.Errors = append(res.Errors, bErr)
		return res
	}

	// Read AGENTS.override.md existence only (never read content, never modify).
	if fi, lErr := root.Lstat(AgentsOverrideRel); lErr == nil {
		note := "检测到仓内存在 AGENTS.override.md：Codex 会优先加载 AGENTS.override.md（优先级高于 AGENTS.md）；xzhi sync 绝不会修改它。"
		if fi.Mode()&os.ModeSymlink != 0 {
			note = "检测到仓内存在 AGENTS.override.md（符号链接）：Codex 会优先加载该文件；xzhi sync 绝不会修改它。"
		}
		res.Notes = append(res.Notes, note)
	}

	if !res.ManifestVerified && opts.Source != "" {
		res.Notes = append(res.Notes, "source 目录未包含 rules-manifest.json（manifest_verified=false）；建议在生产与受保护 CI 中使用经清单校验的规则包。")
	}

	// Load existing sync-state.json (optional).
	state, statePlanBase, stateErr := loadSyncState(root)
	if stateErr != "" {
		res.Errors = append(res.Errors, stateErr)
		return res
	}

	pl := &planner{
		root:          root,
		mode:          mode,
		client:        client,
		sourceVersion: mf.version,
		blockBody:     blockBody,
		skills:        skills,
		mcpServers:    mcpList,
		state:         state,
		newState:      state.clone(),
		stateBase:     statePlanBase,
	}

	// Snapshot which shared directories already existed before execution so
	// cleanupEmptyDirs never deletes pre-existing empty directories.
	sharedDirs := []string{".xiezhi/backups", ".xiezhi", ".claude/skills", ".codex/skills", ".claude", ".codex"}
	preExistingShared := snapshotExistingDirs(root, sharedDirs)

	plans, fatalCode, cleanupDirs := pl.planAll()
	if fatalCode != "" {
		res.Errors = append(res.Errors, fatalCode)
		return res
	}

	conflicts := collectConflicts(plans)
	res.Conflicts = conflicts
	if opts.PlanOnly {
		for _, plan := range plans {
			res.Files = append(res.Files, plan.toAction())
		}
		res.Status = "ok"
		res.ExitCode = 0
		if len(conflicts) > 0 {
			res.Status = "error"
			res.ExitCode = 2
		}
		return res
	}

	switch mode {
	case ModeDryRun:
		hasChanges := len(conflicts) > 0
		for _, p := range plans {
			switch p.action {
			case ActionCreate, ActionUpdate, ActionRemove, ActionConflict:
				hasChanges = true
			}
			res.Files = append(res.Files, p.toAction())
		}
		res.Consistent = !hasChanges
		if len(conflicts) > 0 {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, "sync_conflict_refused")
			return res
		}
		res.Status = "ok"
		res.ExitCode = 0
		return res

	case ModeCheck:
		drift := len(conflicts) > 0
		for _, p := range plans {
			if p.action != ActionUnchanged && p.action != ActionPreserve && p.action != ActionAbsent {
				drift = true
			}
			res.Files = append(res.Files, p.toAction())
		}
		res.Consistent = !drift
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
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, "sync_conflict_refused")
			for _, p := range plans {
				res.Files = append(res.Files, p.toAction())
			}
			return res
		}
		if execErr := executePlans(root, plans, true, opts.Mutate); execErr != nil {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, execErr.Error())
			for _, p := range plans {
				res.Files = append(res.Files, p.toAction())
			}
			return res
		}
		cleanupEmptyDirs(root, cleanupDirs, preExistingShared)
		changed := false
		for _, p := range plans {
			if p.applied {
				changed = true
			}
			if p.backupPath != "" {
				res.Backups = append(res.Backups, p.backupPath)
			}
			res.Files = append(res.Files, p.toAction())
		}
		res.Changed = changed
		res.Consistent = true
		res.Status = "ok"
		res.ExitCode = 0
		return res

	case ModeUninstall:
		if len(conflicts) > 0 {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, "sync_conflict_refused")
			for _, p := range plans {
				res.Files = append(res.Files, p.toAction())
			}
			return res
		}
		if execErr := executePlans(root, plans, true, opts.Mutate); execErr != nil {
			res.Status = "error"
			res.ExitCode = 2
			res.Errors = append(res.Errors, execErr.Error())
			for _, p := range plans {
				res.Files = append(res.Files, p.toAction())
			}
			return res
		}
		cleanupEmptyDirs(root, cleanupDirs, preExistingShared)
		changed := false
		for _, p := range plans {
			if p.applied {
				changed = true
			}
			if p.backupPath != "" {
				res.Backups = append(res.Backups, p.backupPath)
			}
			res.Files = append(res.Files, p.toAction())
		}
		res.Changed = changed
		res.Consistent = true
		res.Status = "ok"
		res.ExitCode = 0
		return res
	}
	return res
}

type planner struct {
	root          *os.Root
	mode          Mode
	client        Client
	sourceVersion string
	blockBody     string
	skills        []loadedSkill
	mcpServers    []loadedMCPServer
	state         syncState
	newState      syncState
	stateBase     targetInspect
}

func (p *planner) planAll() ([]filePlan, string, []string) {
	var plans []filePlan
	var cleanupDirs []string

	// 1. AGENTS.md (single source of truth)
	agentsPlan, fatal := p.planMarkdownDoc(AgentsMDRel, "agents_md", "", p.blockBody)
	if fatal != "" {
		return nil, fatal, nil
	}
	plans = append(plans, agentsPlan)

	// 2. CLAUDE.md (thin bridge to @AGENTS.md)
	if p.client.includesClaude() {
		claudePlan, fatal := p.planMarkdownDoc(ClaudeMDRel, "claude_md", "claude", "@AGENTS.md\n")
		if fatal != "" {
			return nil, fatal, nil
		}
		plans = append(plans, claudePlan)
	}

	// 3. Skills (per-client)
	skillPlans, skillCleanups, fatal := p.planSkills()
	if fatal != "" {
		return nil, fatal, nil
	}
	plans = append(plans, skillPlans...)
	cleanupDirs = append(cleanupDirs, skillCleanups...)

	// 4. Read-only MCP catalog (per-client)
	mcpPlans, mcpCleanups, fatal := p.planMCP()
	if fatal != "" {
		return nil, fatal, nil
	}
	plans = append(plans, mcpPlans...)
	cleanupDirs = append(cleanupDirs, mcpCleanups...)

	// 5. .xiezhi/sync-state.json (only when tracking skills or MCP entries, or removing stale state)
	statePlan, fatal := p.planSyncState()
	if fatal != "" {
		return nil, fatal, nil
	}
	if statePlan != nil {
		plans = append(plans, *statePlan)
	}

	cleanupDirs = append(cleanupDirs, ".xiezhi/backups", ".xiezhi", ".claude/skills", ".codex/skills", ".claude", ".codex")
	return plans, "", dedupKeepOrder(cleanupDirs)
}

func loadSyncState(root *os.Root) (syncState, targetInspect, string) {
	ins, err := inspectTarget(root, SyncStateRel, MaxStateBytes)
	if err != nil {
		return emptySyncState(), ins, "read_sync_state_failed"
	}
	if ins.conflict != "" {
		return emptySyncState(), ins, "sync_state_" + ins.conflict
	}
	if !ins.exists {
		return emptySyncState(), ins, ""
	}
	var st syncState
	if err := strictjson.UnmarshalStrict(ins.content, strictjson.Options{
		MaxBytes: MaxStateBytes, MaxDepth: 16, MaxElements: 50000,
	}, &st); err != nil {
		return emptySyncState(), ins, "sync_state_invalid"
	}
	if st.SchemaVersion != SchemaVersion {
		return emptySyncState(), ins, "sync_state_schema_unsupported"
	}
	if st.ManagedSkills == nil {
		st.ManagedSkills = map[string]map[string]string{}
	}
	if st.ManagedMCP == nil {
		st.ManagedMCP = map[string]map[string]string{}
	}
	return st, ins, ""
}

func (p *planner) planSyncState() (*filePlan, string) {
	if p.newState.isEmpty() {
		if !p.stateBase.exists {
			return nil, ""
		}
		return &filePlan{
			rel:         SyncStateRel,
			kind:        "state",
			action:      ActionRemove,
			reason:      "sync_state_removed_empty",
			del:         true,
			hadExisting: true,
			existing:    p.stateBase.content,
			mode:        p.stateBase.info.Mode().Perm(),
		}, ""
	}
	desired, err := p.newState.marshal()
	if err != nil {
		return nil, "sync_state_marshal_failed"
	}
	if !p.stateBase.exists {
		return &filePlan{
			rel:        SyncStateRel,
			kind:       "state",
			action:     ActionCreate,
			reason:     "sync_state_created",
			write:      true,
			newContent: desired,
			preview:    string(desired),
			mode:       DefaultStatePerm,
		}, ""
	}
	if bytes.Equal(p.stateBase.content, desired) {
		return &filePlan{
			rel:         SyncStateRel,
			kind:        "state",
			action:      ActionUnchanged,
			reason:      "sync_state_up_to_date",
			hadExisting: true,
			existing:    p.stateBase.content,
			mode:        p.stateBase.info.Mode().Perm(),
		}, ""
	}
	return &filePlan{
		rel:         SyncStateRel,
		kind:        "state",
		action:      ActionUpdate,
		reason:      "sync_state_updated",
		write:       true,
		newContent:  desired,
		preview:     string(desired),
		hadExisting: true,
		existing:    p.stateBase.content,
		mode:        p.stateBase.info.Mode().Perm(),
	}, ""
}

func collectConflicts(plans []filePlan) []string {
	var out []string
	for _, p := range plans {
		if p.action == ActionConflict {
			out = append(out, p.rel+": "+p.reason)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func resolveRepoRoot(ctx context.Context, repo string) (string, string) {
	if repo == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", "repo_cwd_failed"
		}
		repo = wd
	}
	if !validInputPathRaw(repo) {
		return "", "repo_path_invalid"
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", "repo_path_invalid"
	}
	lfi, err := os.Lstat(abs)
	if err != nil {
		return "", "repo_not_found"
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return "", "repo_symlink_rejected"
	}
	if !lfi.IsDir() {
		return "", "repo_not_directory"
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", "repo_not_found"
	}

	gctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gctx, "git", "-C", real, "rev-parse", "--show-toplevel")
	cmd.Env = minimalGitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", "not_a_git_repository"
	}
	top := safeio.StripSingleCRLF(stdout.String())
	if top == "" || strings.ContainsAny(top, "\r\n") || !filepath.IsAbs(top) {
		return "", "not_a_git_repository"
	}
	tfi, err := os.Lstat(top)
	if err != nil {
		return "", "repo_root_unresolved"
	}
	if tfi.Mode()&os.ModeSymlink != 0 {
		return "", "repo_symlink_rejected"
	}
	if !tfi.IsDir() {
		return "", "repo_root_not_directory"
	}
	realTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return "", "repo_root_unresolved"
	}
	if !pathWithinRoot(real, realTop) {
		return "", "repo_root_mismatch"
	}
	return realTop, ""
}

func resolveSourceDir(source string) (string, bool, string) {
	if source == "" {
		return "", false, "source_required"
	}
	if !validInputPathRaw(source) {
		return "", false, "source_path_invalid"
	}
	abs, err := filepath.Abs(source)
	if err != nil {
		return "", false, "source_path_invalid"
	}
	lfi, err := os.Lstat(abs)
	if err != nil {
		return "", false, "source_not_found"
	}
	requireManifest := false
	if safeio.IsReparsePoint(lfi) {
		resolved, rErr := rulespack.ResolvePackDir(abs)
		if rErr != nil {
			return "", false, "source_symlink_rejected"
		}
		abs = resolved
		requireManifest = true
		lfi, err = os.Lstat(abs)
		if err != nil {
			return "", false, "source_not_found"
		}
		if safeio.IsReparsePoint(lfi) {
			return "", false, "source_symlink_rejected"
		}
	}
	if !lfi.IsDir() {
		return "", false, "source_not_directory"
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", false, "source_not_found"
	}
	return real, requireManifest, ""
}

// validInputPathRaw rejects empty paths, invalid UTF-8, control characters,
// and literal `..` segments BEFORE any filepath.Clean/Abs folding.
func validInputPathRaw(raw string) bool {
	if raw == "" || len(raw) > 4096 || !utf8.ValidString(raw) {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	slash := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// minimalGitEnv builds a clean whitelist environment for read-only git invocations.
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

func validRelTarget(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\x00\\") {
		return false
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func preflightBackupDir(root *os.Root) string {
	fi, err := root.Lstat(".xiezhi")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		return "backup_preflight_failed"
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "xiezhi_symlink_parent_rejected"
	}
	if !fi.IsDir() {
		return "xiezhi_parent_not_directory"
	}
	bfi, err := root.Lstat(".xiezhi/backups")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		return "backup_preflight_failed"
	}
	if bfi.Mode()&os.ModeSymlink != 0 {
		return "backups_symlink_target_rejected"
	}
	if !bfi.IsDir() {
		return "backups_not_directory"
	}
	return ""
}

type targetInspect struct {
	exists   bool
	info     os.FileInfo
	content  []byte
	conflict string
}

// inspectTarget verifies every parent component is a non-symlink directory and
// the target itself is a regular file (when present), bounded by maxBytes.
func inspectTarget(root *os.Root, rel string, maxBytes int64) (targetInspect, error) {
	var out targetInspect
	if !validRelTarget(rel) {
		out.conflict = "target_path_invalid"
		return out, nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for i := 0; i < len(parts)-1; i++ {
		if cur == "" {
			cur = parts[i]
		} else {
			cur += "/" + parts[i]
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return out, nil
			}
			return out, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			out.conflict = "symlink_parent_rejected"
			return out, nil
		}
		if !fi.IsDir() {
			out.conflict = "parent_not_directory"
			return out, nil
		}
	}

	fi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		out.conflict = "symlink_target_rejected"
		return out, nil
	}
	if !fi.Mode().IsRegular() {
		out.conflict = "target_not_regular"
		return out, nil
	}
	out.exists = true
	out.info = fi
	if maxBytes > 0 && fi.Size() > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}

	f, err := safeio.RootOpenNoFollowRead(root, rel)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			out.conflict = "symlink_target_rejected"
			return out, nil
		}
		return out, err
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return out, err
	}
	if !ffi.Mode().IsRegular() {
		out.conflict = "target_not_regular"
		return out, nil
	}
	if maxBytes > 0 && ffi.Size() > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return out, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		out.conflict = "target_too_large"
		return out, nil
	}
	out.content = data
	return out, nil
}

// inspectDirPath checks that every segment of rel is a non-symlink directory (when present).
func inspectDirPath(root *os.Root, rel string) (exists bool, conflict string, err error) {
	if !validRelTarget(rel) {
		return false, "target_path_invalid", nil
	}
	parts := strings.Split(rel, "/")
	cur := ""
	for _, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, lErr := root.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return false, "", nil
			}
			return false, "", lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if cur == rel {
				return false, "symlink_target_rejected", nil
			}
			return false, "symlink_parent_rejected", nil
		}
		if !fi.IsDir() {
			if cur == rel {
				return false, "target_not_directory", nil
			}
			return false, "parent_not_directory", nil
		}
	}
	return true, "", nil
}

func executePlans(root *os.Root, plans []filePlan, backupExisting bool, mutate safeio.FileMutation) error {
	type undo struct {
		idx      int
		wasWrite bool
		created  bool
		removed  bool
	}
	var undos []undo
	externalRollback := mutate != nil
	if mutate == nil {
		mutate = func(_ string, _, _ []byte, _, _ os.FileMode, apply func(func() error) error) error { return apply(nil) }
	}
	rollback := func() {
		if externalRollback {
			return
		}
		for i := len(undos) - 1; i >= 0; i-- {
			u := undos[i]
			pl := plans[u.idx]
			switch {
			case u.created:
				_ = root.Remove(pl.rel)
			case u.wasWrite && pl.hadExisting:
				_ = atomicWrite(root, pl.rel, pl.existing, pl.mode)
			case u.removed:
				_ = atomicWrite(root, pl.rel, pl.existing, pl.mode)
			}
		}
	}

	for i := range plans {
		pl := &plans[i]
		if !pl.write && !pl.del {
			continue
		}
		if pl.write {
			if backupExisting && pl.hadExisting {
				bp, err := writeBackup(root, pl.rel, pl.existing, pl.mode)
				if err != nil {
					rollback()
					return errors.New("backup_failed")
				}
				pl.backupPath = bp
			}
			perm := pl.mode
			if perm == 0 {
				perm = DefaultFilePerm
			}
			apply := func(verify func() error) error {
				return atomicWriteChecked(root, pl.rel, pl.newContent, perm, verify)
			}
			if err := mutate(pl.rel, pl.existing, pl.newContent, pl.mode, perm, apply); err != nil {
				rollback()
				return errors.New("atomic_write_failed")
			}
			pl.applied = true
			pl.bytesBefore = len(pl.existing)
			pl.bytesAfter = len(pl.newContent)
			undos = append(undos, undo{idx: i, wasWrite: true, created: !pl.hadExisting})
			continue
		}
		if pl.del {
			if backupExisting && pl.hadExisting {
				bp, err := writeBackup(root, pl.rel, pl.existing, pl.mode)
				if err != nil {
					rollback()
					return errors.New("backup_failed")
				}
				pl.backupPath = bp
			}
			fi, err := root.Lstat(pl.rel)
			if err != nil {
				rollback()
				return errors.New("delete_stat_failed")
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				rollback()
				return errors.New("delete_target_not_regular")
			}
			apply := func(verify func() error) error {
				if verify != nil {
					if err := verify(); err != nil {
						return err
					}
				}
				return root.Remove(pl.rel)
			}
			if err := mutate(pl.rel, pl.existing, nil, pl.mode, 0, apply); err != nil {
				rollback()
				return errors.New("delete_failed")
			}
			pl.applied = true
			pl.bytesBefore = len(pl.existing)
			undos = append(undos, undo{idx: i, removed: true})
		}
	}
	return nil
}

func writeBackup(root *os.Root, rel string, content []byte, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = DefaultFilePerm
	}
	flat := strings.ReplaceAll(rel, "/", "__")
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	base := ".xiezhi/backups/" + ts + "-" + flat + ".bak"
	candidate := base
	for n := 1; n < 1000; n++ {
		if _, err := root.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			break
		}
		candidate = fmt.Sprintf("%s.%d", base, n)
	}
	if err := ensureParentDirs(root, candidate); err != nil {
		return "", err
	}
	if err := atomicWrite(root, candidate, content, perm); err != nil {
		return "", err
	}
	return candidate, nil
}

func ensureParentDirs(root *os.Root, rel string) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, err := root.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return errors.New("symlink_parent_rejected")
			}
			if !fi.IsDir() {
				return errors.New("parent_not_directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if mkErr := root.Mkdir(cur, 0o755); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				fi2, lErr := root.Lstat(cur)
				if lErr != nil || fi2.Mode()&os.ModeSymlink != 0 || !fi2.IsDir() {
					return errors.New("parent_not_directory")
				}
				continue
			}
			return mkErr
		}
	}
	return nil
}

func atomicWrite(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	return atomicWriteChecked(root, rel, data, perm, nil)
}

func atomicWriteChecked(root *os.Root, rel string, data []byte, perm os.FileMode, verify func() error) error {
	if !validRelTarget(rel) {
		return errors.New("target_path_invalid")
	}
	if err := ensureParentDirs(root, rel); err != nil {
		return err
	}
	dir := path.Dir(rel)
	base := path.Base(rel)
	var tmpRel string
	var f *os.File
	for attempt := 0; attempt < 32; attempt++ {
		suffix, err := randomHex(8)
		if err != nil {
			return err
		}
		name := "." + base + ".xzhi-tmp-" + suffix
		if dir == "." {
			tmpRel = name
		} else {
			tmpRel = dir + "/" + name
		}
		var openErr error
		f, openErr = safeio.RootOpenExclusiveCreate(root, tmpRel, perm)
		if openErr == nil {
			break
		}
		if errors.Is(openErr, os.ErrExist) {
			continue
		}
		return openErr
	}
	if f == nil {
		return errors.New("temp_file_create_failed")
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if fi, err := root.Lstat(rel); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = root.Remove(tmpRel)
			return errors.New("target_not_regular")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = root.Remove(tmpRel)
		return err
	}
	if verify != nil {
		if err := verify(); err != nil {
			_ = root.Remove(tmpRel)
			return err
		}
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func snapshotExistingDirs(root *os.Root, dirs []string) map[string]bool {
	out := make(map[string]bool, len(dirs))
	for _, rel := range dirs {
		if fi, err := root.Lstat(rel); err == nil && fi.IsDir() {
			out[rel] = true
		}
	}
	return out
}

func cleanupEmptyDirs(root *os.Root, dirs []string, preExisting map[string]bool) {
	// Remove deepest directories first. Never remove pre-existing shared dirs.
	sorted := make([]string, len(dirs))
	copy(sorted, dirs)
	sort.SliceStable(sorted, func(i, j int) bool {
		di := strings.Count(sorted[i], "/")
		dj := strings.Count(sorted[j], "/")
		if di != dj {
			return di > dj
		}
		return sorted[i] < sorted[j]
	})
	for _, rel := range sorted {
		if !validRelTarget(rel) || preExisting[rel] {
			continue
		}
		fi, err := root.Lstat(rel)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			continue
		}
		_ = root.Remove(rel)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validSHA256(s string) bool { return rulespack.ValidSHA256(s) }

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func dedupKeepOrder(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
