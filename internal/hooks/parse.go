package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"xiezhi/internal/strictjson"
)

const (
	MaxHookStdinBytes = 2 << 20 // 2 MiB
	MaxPatchTargets   = 64
	MaxPatchLineBytes = 65536
)

// FileTarget describes a single normalized file operation parsed from a hook event.
type FileTarget struct {
	Action  string `json:"action"` // A, M, D, R
	OldPath string `json:"old_path,omitempty"`
	NewPath string `json:"new_path,omitempty"`
	Escapes bool   `json:"escapes,omitempty"` // true if path or symlink escapes repoRoot
}

// HookEvent is the normalized internal representation of Claude/Codex hook stdin.
type HookEvent struct {
	Client             string       `json:"client"`
	EventName          string       `json:"event_name"`
	SessionID          string       `json:"session_id"`
	AgentID            string       `json:"agent_id"`
	TurnID             string       `json:"turn_id"`
	ParentTurnID       string       `json:"parent_turn_id"`
	ToolUseID          string       `json:"tool_use_id"`
	ToolName           string       `json:"tool_name"`
	CWD                string       `json:"cwd"`
	StopHookActive     bool         `json:"stop_hook_active"`
	FileTargets        []FileTarget `json:"file_targets"`
	AttributionCertain bool         `json:"attribution_certain"`
	UncertainReason    string       `json:"uncertain_reason,omitempty"`
}

// ParseEvent strictly checks client/stage matching, key uniqueness (including nested tool_input keys),
// field types, and safely parses Claude or Codex payloads.
func ParseEvent(r io.Reader, client, stage, repoRoot string) (HookEvent, error) {
	if client != "claude" && client != "codex" {
		return HookEvent{}, errors.New("invalid_client")
	}
	expectedEvent := ""
	switch stage {
	case "post-tool":
		expectedEvent = "PostToolUse"
	case "stop":
		expectedEvent = "Stop"
	default:
		return HookEvent{}, errors.New("invalid_hook_stage")
	}

	rawMap, err := strictjson.DecodeLenientObject(r, MaxHookStdinBytes, 16, []string{
		"hook_event_name", "session_id", "agent_id", "turn_id", "prompt_id", "parent_turn_id",
		"tool_use_id", "tool_name", "cwd", "stop_hook_active", "tool_input",
		"tool_input.file_path", "tool_input.command",
	})
	if err != nil {
		return HookEvent{}, err
	}

	eventName, err := reqJSONStr(rawMap, "hook_event_name")
	if err != nil {
		return HookEvent{}, err
	}
	if eventName != expectedEvent {
		return HookEvent{}, errors.New("hook_event_stage_mismatch")
	}
	sessionID, err := optJSONStr(rawMap, "session_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_session_id_type")
	}
	agentID, err := optJSONStr(rawMap, "agent_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_agent_id_type")
	}
	turnID, err := optJSONStr(rawMap, "turn_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_turn_id_type")
	}
	promptID, err := optJSONStr(rawMap, "prompt_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_prompt_id_type")
	}
	// Claude Code 2.1.x emits prompt_id instead of turn_id on PostToolUse/Stop.
	if client == "claude" && strings.TrimSpace(turnID) == "" && strings.TrimSpace(promptID) != "" {
		turnID = promptID
	}
	parentTurnID, err := optJSONStr(rawMap, "parent_turn_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_parent_turn_id_type")
	}
	toolUseID, err := optJSONStr(rawMap, "tool_use_id")
	if err != nil {
		return HookEvent{}, errors.New("invalid_tool_use_id_type")
	}
	toolName, err := optJSONStr(rawMap, "tool_name")
	if err != nil {
		return HookEvent{}, errors.New("invalid_tool_name_type")
	}
	rawCWD, err := optJSONStr(rawMap, "cwd")
	if err != nil {
		return HookEvent{}, errors.New("invalid_cwd_type")
	}
	explicitCWD := strings.TrimSpace(rawCWD) != ""
	cwdHasDotDot := hasDotDotSegment(rawCWD)
	cwd := rawCWD
	stopActive, err := optJSONBool(rawMap, "stop_hook_active")
	if err != nil {
		return HookEvent{}, errors.New("invalid_stop_hook_active_type")
	}

	absRepoRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return HookEvent{}, errors.New("invalid_repo_root")
	}
	if cwd == "" {
		cwd = absRepoRoot
	} else if !filepath.IsAbs(cwd) {
		cwd = filepath.Join(absRepoRoot, cwd)
	}

	ev := HookEvent{
		Client:             client,
		EventName:          eventName,
		SessionID:          sessionID,
		AgentID:            agentID,
		TurnID:             turnID,
		ParentTurnID:       parentTurnID,
		ToolUseID:          toolUseID,
		ToolName:           toolName,
		CWD:                cwd,
		StopHookActive:     stopActive,
		AttributionCertain: false,
	}

	if stage == "stop" {
		// Require non-blank session/turn IDs, reject whitespace-only parent_turn_id, reject raw '..'
		// segments in cwd BEFORE any Join/Abs/Clean, and verify cwd is an existing dir inside repoRoot.
		if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(turnID) == "" {
			ev.UncertainReason = "missing_session_or_turn_id"
		} else if parentTurnID != "" && strings.TrimSpace(parentTurnID) == "" {
			ev.UncertainReason = "missing_parent_turn_id"
		} else if !explicitCWD {
			ev.UncertainReason = "missing_cwd"
		} else if cwdHasDotDot {
			ev.UncertainReason = "cwd_contains_parent_ref"
		} else if rel, esc := normalizeRepoPath(absRepoRoot, ev.CWD, "."); esc {
			ev.UncertainReason = "cwd_outside_repo"
		} else if fi, sErr := os.Stat(filepath.Join(absRepoRoot, rel)); sErr != nil || !fi.IsDir() {
			ev.UncertainReason = "cwd_not_existing_dir"
		} else {
			ev.AttributionCertain = true
		}
		return ev, nil
	}

	// R8 P1: PostToolUse must apply the same cwd validation as Stop before any target path
	// resolution: reject raw ".." segments (before Join/Abs/Clean) and verify an explicit cwd
	// is a real existing directory inside the repo. Return early without parsing relative targets.
	if cwdHasDotDot {
		ev.UncertainReason = "cwd_contains_parent_ref"
		return ev, nil
	}
	if explicitCWD {
		if rel, esc := normalizeRepoPath(absRepoRoot, ev.CWD, "."); esc {
			ev.UncertainReason = "cwd_outside_repo"
			return ev, nil
		} else if fi, sErr := os.Stat(filepath.Join(absRepoRoot, rel)); sErr != nil || !fi.IsDir() {
			ev.UncertainReason = "cwd_not_existing_dir"
			return ev, nil
		}
	}

	toolInputRaw := rawMap["tool_input"]
	if len(toolInputRaw) == 0 {
		ev.UncertainReason = "missing_tool_input"
		return ev, nil
	}
	toolInput, err := strictjson.DecodeLenientObject(bytes.NewReader(toolInputRaw), MaxHookStdinBytes, 12, []string{"file_path", "command"})
	if err != nil {
		return HookEvent{}, errors.New("invalid_tool_input")
	}

	switch client {
	case "claude":
		switch ev.ToolName {
		case "Edit", "Write", "MultiEdit":
			fp, fErr := reqJSONStr(toolInput, "file_path")
			if fErr != nil || fp == "" {
				ev.UncertainReason = "missing_or_invalid_file_path"
				return ev, nil
			}
			rel, escapes := normalizeRepoPath(absRepoRoot, ev.CWD, fp)
			ev.FileTargets = append(ev.FileTargets, FileTarget{
				Action:  "M", // Write may overwrite an existing file.
				OldPath: rel,
				NewPath: rel,
				Escapes: escapes,
			})
			ev.AttributionCertain = !escapes
			if escapes {
				ev.UncertainReason = "path_escapes_repo"
			}
		default:
			ev.UncertainReason = "unattributed_claude_tool"
		}
	case "codex":
		switch ev.ToolName {
		case "apply_patch":
			patch, pErr := reqJSONStr(toolInput, "command")
			if pErr != nil || patch == "" {
				ev.UncertainReason = "missing_or_invalid_patch_command"
				return ev, nil
			}
			targets, complete, reason := ParseApplyPatch(patch)
			hasEscape := false
			for i := range targets {
				if targets[i].OldPath != "" {
					rel, esc := normalizeRepoPath(absRepoRoot, ev.CWD, targets[i].OldPath)
					targets[i].OldPath = rel
					if esc {
						targets[i].Escapes = true
						hasEscape = true
					}
				}
				if targets[i].NewPath != "" {
					rel, esc := normalizeRepoPath(absRepoRoot, ev.CWD, targets[i].NewPath)
					targets[i].NewPath = rel
					if esc {
						targets[i].Escapes = true
						hasEscape = true
					}
				}
			}
			ev.FileTargets = targets
			ev.AttributionCertain = complete && !hasEscape && len(targets) > 0
			if hasEscape {
				ev.UncertainReason = "path_escapes_repo"
			} else if !complete {
				ev.UncertainReason = reason
			} else if len(targets) == 0 {
				ev.UncertainReason = "empty_patch"
			}
		default:
			ev.UncertainReason = "unattributed_codex_tool"
		}
	}
	return ev, nil
}

// ParseApplyPatch parses Codex apply_patch blocks strictly:
// - Requires single paired *** Begin Patch / *** End Patch envelope (rejects extra envelopes/trailing junk)
// - Ignores diff body lines starting with +, -, or space
// - *** Move to: is valid ONLY on the immediately following line after *** Update File:
// - Caps total parsed targets at MaxPatchTargets.
func ParseApplyPatch(patch string) (targets []FileTarget, complete bool, reason string) {
	lines := strings.Split(patch, "\n")
	inPatch := false
	envelopeCount := 0
	sawEnd := false
	var currentUpdate *FileTarget
	expectMoveLine := false

	flushUpdate := func() {
		if currentUpdate != nil {
			targets = append(targets, *currentUpdate)
			currentUpdate = nil
		}
		expectMoveLine = false
	}
	addTarget := func(t FileTarget) bool {
		if len(targets) >= MaxPatchTargets {
			return false
		}
		targets = append(targets, t)
		return true
	}

	for _, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if len(line) > MaxPatchLineBytes {
			flushUpdate()
			return targets, false, "patch_line_too_long"
		}
		if !inPatch {
			if line == "" {
				continue
			}
			if line == "*** Begin Patch" {
				envelopeCount++
				if envelopeCount > 1 {
					return targets, false, "multiple_patch_envelopes"
				}
				inPatch = true
				continue
			}
			if sawEnd {
				return targets, false, "trailing_content_after_end_patch"
			}
			return targets, false, "content_before_begin_patch"
		}

		// Inside patch envelope.
		if line == "*** End Patch" {
			flushUpdate()
			sawEnd = true
			inPatch = false
			continue
		}
		if strings.HasPrefix(line, "*** Move to: ") {
			if !expectMoveLine || currentUpdate == nil {
				flushUpdate()
				return targets, false, "misplaced_or_duplicate_move_to"
			}
			dest := strings.TrimPrefix(line, "*** Move to: ")
			if dest == "" {
				flushUpdate()
				return targets, false, "empty_move_to_path"
			}
			currentUpdate.Action = "R"
			currentUpdate.NewPath = dest
			expectMoveLine = false
			continue
		}
		// Any other line cancels immediate Move-to eligibility.
		expectMoveLine = false

		// Ignore diff body lines (must never interpret pseudo-headers inside content).
		if strings.HasPrefix(line, "+") || strings.HasPrefix(line, "-") || strings.HasPrefix(line, " ") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			flushUpdate()
			p := strings.TrimPrefix(line, "*** Add File: ")
			if p == "" {
				return targets, false, "empty_add_file_path"
			}
			if !addTarget(FileTarget{Action: "A", NewPath: p}) {
				return targets, false, "patch_target_limit_exceeded"
			}
		case strings.HasPrefix(line, "*** Delete File: "):
			flushUpdate()
			p := strings.TrimPrefix(line, "*** Delete File: ")
			if p == "" {
				return targets, false, "empty_delete_file_path"
			}
			if !addTarget(FileTarget{Action: "D", OldPath: p}) {
				return targets, false, "patch_target_limit_exceeded"
			}
		case strings.HasPrefix(line, "*** Update File: "):
			flushUpdate()
			if len(targets) >= MaxPatchTargets {
				return targets, false, "patch_target_limit_exceeded"
			}
			p := strings.TrimPrefix(line, "*** Update File: ")
			if p == "" {
				return targets, false, "empty_update_file_path"
			}
			currentUpdate = &FileTarget{Action: "M", OldPath: p, NewPath: p}
			expectMoveLine = true
		case line == "*** End of File" || strings.HasPrefix(line, "@@"):
			continue
		default:
			if strings.HasPrefix(line, "*** ") {
				flushUpdate()
				return targets, false, "unknown_patch_directive"
			}
		}
	}
	flushUpdate()
	if envelopeCount != 1 || !sawEnd {
		return targets, false, "unpaired_begin_end_patch"
	}
	if len(targets) == 0 {
		return targets, false, "empty_patch"
	}
	return targets, true, ""
}

func normalizeRepoPath(repoRoot, cwd, rawPath string) (string, bool) {
	if repoRoot == "" || rawPath == "" || strings.ContainsRune(rawPath, 0) {
		return "<invalid>", true
	}
	// Explicitly reject raw ".." segments before filepath.Join/Abs collapses them!
	for _, seg := range strings.Split(filepath.ToSlash(rawPath), "/") {
		if seg == ".." {
			return "<escaped>", true
		}
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "<invalid>", true
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		realRoot = absRoot
	}
	absCWD, err := filepath.Abs(cwd)
	if err != nil {
		return "<invalid>", true
	}
	cleanAbs := rawPath
	if !filepath.IsAbs(cleanAbs) {
		cleanAbs = filepath.Join(absCWD, rawPath)
	}
	cleanAbs, err = filepath.Abs(cleanAbs)
	if err != nil {
		return "<invalid>", true
	}

	// Resolve symlinks to deepest existing ancestor so missing nested subdirs under an escaping link are caught.
	realTarget, ok := evalSymlinksDeepest(cleanAbs)
	if !ok {
		return "<unresolved>", true
	}
	rel, err := filepath.Rel(realRoot, realTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "<escaped>", true
	}
	return filepath.ToSlash(rel), false
}

func evalSymlinksDeepest(absPath string) (string, bool) {
	cur := absPath
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func hasDotDotSegment(raw string) bool {
	if raw == "" {
		return false
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func reqJSONStr(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", errors.New("missing_required_field")
	}
	if bytes.Equal(strictjson.TrimJSONSpace(raw), []byte("null")) {
		return "", errors.New("null_not_allowed")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("invalid_string_field")
	}
	return s, nil
}

func optJSONStr(m map[string]json.RawMessage, key string) (string, error) {
	raw, ok := m[key]
	if !ok {
		return "", nil
	}
	if bytes.Equal(strictjson.TrimJSONSpace(raw), []byte("null")) {
		return "", errors.New("null_not_allowed")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

func optJSONBool(m map[string]json.RawMessage, key string) (bool, error) {
	raw, ok := m[key]
	if !ok {
		return false, nil
	}
	if bytes.Equal(strictjson.TrimJSONSpace(raw), []byte("null")) {
		return false, errors.New("null_not_allowed")
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, err
	}
	return b, nil
}
