package initcmd

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

var lefthookEvents = []string{"pre-commit", "commit-msg", "pre-push"}

func (hp hookPaths) dq(v string) string { return `"` + v + `"` }

func (hp hookPaths) preCommitCommand() string {
	return fmt.Sprintf(`%s check --stage=pre-commit --config %s --gitleaks-bin %s --gitleaks-sha256 %s --gitleaks-config %s --gitleaks-ignore %s`,
		hp.dq(hp.xzhi), hp.dq(hp.config), hp.dq(hp.gitleaks), hp.dq(hp.gitleaksSHA), hp.dq(hp.gitleaksConfig), hp.dq(hp.gitleaksIgnore))
}

func (hp hookPaths) commitMsgCommand() string {
	return fmt.Sprintf(`%s check --stage=commit-msg --config %s --msg-file {1}`, hp.dq(hp.xzhi), hp.dq(hp.config))
}

func (hp hookPaths) prePushCommand() string {
	return fmt.Sprintf(`%s check --stage=pre-push --config %s`, hp.dq(hp.xzhi), hp.dq(hp.config))
}

func (hp hookPaths) postToolCommand(client string) string {
	return fmt.Sprintf(`%s check --stage=post-tool --client=%s --config %s`, hp.dq(hp.xzhi), client, hp.dq(hp.config))
}

func (hp hookPaths) stopCommand(client string) string {
	return fmt.Sprintf(`%s check --stage=stop --client=%s --config %s`, hp.dq(hp.xzhi), client, hp.dq(hp.config))
}

func (hp hookPaths) commandForEvent(event string) string {
	switch event {
	case "pre-commit":
		return hp.preCommitCommand()
	case "commit-msg":
		return hp.commitMsgCommand()
	case "pre-push":
		return hp.prePushCommand()
	default:
		return ""
	}
}

func yamlSingleQuoted(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func xzhiCommandName(event string) string {
	switch event {
	case "pre-commit":
		return "xzhi-pre-commit"
	case "commit-msg":
		return "xzhi-commit-msg"
	case "pre-push":
		return "xzhi-pre-push"
	default:
		return "xzhi-" + event
	}
}

func lefthookBlockHeaderComments() string {
	var b strings.Builder
	b.WriteString("# xzhi 受控 Lefthook 块：仅管理本块内容，块外人工 Hooks 保留。\n")
	b.WriteString("# 转义约定：外层 YAML 单引号；路径占位符双引号（支持含空格路径）；{1} 保持裸写。\n")
	b.WriteString("# 已知缺口（lefthook 2.3.3）：pre-commit 默认 --diff-filter=ACMRD 不含纯类型变更 T，\n")
	b.WriteString("# 纯 T 提交会跳过 pre-commit；请使用 `lefthook run --force pre-commit` 或稳定启动器强制触发，\n")
	b.WriteString("# pre-push 与受保护 CI 作为纵深兜底。\n")
	b.WriteString("# pre-push 必须保留 use_stdin: true，否则 lefthook 2.3.3 会转发 0 字节 stdin 而假放行。\n")
	return b.String()
}

func lefthookCommandYAML(event string, indent int, hp hookPaths) string {
	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	b.WriteString(pad + xzhiCommandName(event) + ":\n")
	if event == "pre-push" {
		b.WriteString(pad + "  # 关键：显式 use_stdin: true，转发 pre-push 的 (local_ref, local_oid, remote_ref, remote_oid)\n")
		b.WriteString(pad + "  use_stdin: true\n")
		b.WriteString(pad + "  run: " + yamlSingleQuoted(hp.commandForEvent(event)) + "\n")
	} else {
		b.WriteString(pad + "  run: " + yamlSingleQuoted(hp.commandForEvent(event)) + "\n")
	}
	return b.String()
}

func lefthookFullSection(event string, hp hookPaths) string {
	return event + ":\n  commands:\n" + lefthookCommandYAML(event, 4, hp)
}

func buildFullLefthookBlock(hp hookPaths) string {
	var b strings.Builder
	b.WriteString(LefthookBlockBegin + "\n")
	b.WriteString(lefthookBlockHeaderComments())
	for _, ev := range lefthookEvents {
		b.WriteString(lefthookFullSection(ev, hp))
	}
	b.WriteString(LefthookBlockEnd + "\n")
	return b.String()
}

func buildSpliceBlock(overlapEvent string, commandIndent int, includeCommandsHeader bool, hp hookPaths) string {
	var b strings.Builder
	b.WriteString(LefthookBlockBegin + "\n")
	b.WriteString(lefthookBlockHeaderComments())
	if includeCommandsHeader {
		pad := strings.Repeat(" ", maxInt(commandIndent-2, 0))
		b.WriteString(pad + "commands:\n")
	}
	b.WriteString(lefthookCommandYAML(overlapEvent, commandIndent, hp))
	for _, ev := range lefthookEvents {
		if ev == overlapEvent {
			continue
		}
		b.WriteString(lefthookFullSection(ev, hp))
	}
	b.WriteString(LefthookBlockEnd + "\n")
	return b.String()
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type yamlLine struct {
	start  int
	end    int
	text   string
	indent int
}

func splitYAMLLines(content string) []yamlLine {
	var lines []yamlLine
	start := 0
	for i := 0; i < len(content); i++ {
		if content[i] != '\n' {
			continue
		}
		raw := content[start:i]
		text := strings.TrimSuffix(raw, "\r")
		lines = append(lines, yamlLine{start: start, end: i + 1, text: text, indent: countIndent(text)})
		start = i + 1
	}
	if start < len(content) {
		text := strings.TrimSuffix(content[start:], "\r")
		lines = append(lines, yamlLine{start: start, end: len(content), text: text, indent: countIndent(text)})
	}
	return lines
}

func countIndent(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func isBlankOrComment(trimmed string) bool {
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

type lefthookBlockInfo struct {
	present bool
	start   int
	end     int
}

// scanLefthookBlock validates that there is at most one begin/end pair and that
// it is properly ordered. Any malformed, unclosed or duplicated marker is a conflict.
func scanLefthookBlock(content string) (lefthookBlockInfo, string) {
	var info lefthookBlockInfo
	lines := splitYAMLLines(content)
	beginCount, endCount := 0, 0
	beginLine, endLine := -1, -1
	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln.text)
		if !strings.HasPrefix(trimmed, "# xzhi:") {
			continue
		}
		switch trimmed {
		case LefthookBlockBegin:
			beginCount++
			if beginCount == 1 {
				beginLine = i
			}
		case LefthookBlockEnd:
			endCount++
			if endCount == 1 {
				endLine = i
			}
		default:
			return info, "lefthook_markers_corrupt"
		}
	}
	if beginCount == 0 && endCount == 0 {
		return info, ""
	}
	if beginCount != 1 || endCount != 1 || beginLine < 0 || endLine < 0 || beginLine >= endLine {
		return info, "lefthook_markers_corrupt"
	}
	info.present = true
	info.start = lines[beginLine].start
	info.end = lines[endLine].end
	return info, ""
}

type lefthookSection struct {
	event      string
	startLine  int
	endLine    int // exclusive
	startByte  int
	endByte    int
	keyLine    int
	keyContent string
}

func getTopLevelKey(line string, indent int) (string, string, bool) {
	if indent != 0 {
		return "", "", false
	}
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "---") || strings.HasPrefix(trimmed, "...") || strings.HasPrefix(trimmed, "%") {
		return "", "", false
	}
	idx := strings.IndexByte(trimmed, ':')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(trimmed[:idx])
	rest := strings.TrimSpace(trimmed[idx+1:])
	return key, rest, true
}

func scanTopLevelSections(content string) []lefthookSection {
	lines := splitYAMLLines(content)
	var sections []lefthookSection
	for i, ln := range lines {
		key, rest, ok := getTopLevelKey(ln.text, ln.indent)
		if !ok {
			continue
		}
		if len(sections) > 0 && sections[len(sections)-1].endLine == -1 {
			sections[len(sections)-1].endLine = i
			sections[len(sections)-1].endByte = ln.start
		}
		sec := lefthookSection{event: key, startLine: i, endLine: -1, startByte: ln.start, endByte: len(content), keyLine: i, keyContent: rest}
		sections = append(sections, sec)
	}
	if len(sections) > 0 && sections[len(sections)-1].endLine == -1 {
		sections[len(sections)-1].endLine = len(lines)
		sections[len(sections)-1].endByte = len(content)
	}
	return sections
}

type lefthookInsertion struct {
	block           string
	newContent      string
	offset          int
	conflictReason  string
	overlapEvent    string
	commandIndent   int
	includeCommands bool
}

func planLefthookInsertion(outside string, hp hookPaths) lefthookInsertion {
	if outside == "" {
		block := buildFullLefthookBlock(hp)
		return lefthookInsertion{
			block:      block,
			newContent: block,
			offset:     0,
		}
	}

	sections := scanTopLevelSections(outside)
	var overlaps []lefthookSection
	for _, sec := range sections {
		for _, ev := range lefthookEvents {
			if sec.event == ev {
				overlaps = append(overlaps, sec)
			}
		}
	}
	if len(overlaps) == 0 {
		block := buildFullLefthookBlock(hp)
		return appendInsertion(outside, len(outside), block)
	}
	if len(overlaps) > 1 {
		return lefthookInsertion{conflictReason: "lefthook_multiple_manual_hook_sections_conflict"}
	}

	sec := overlaps[0]
	if sec.keyContent != "" && !strings.HasPrefix(sec.keyContent, "#") {
		return lefthookInsertion{conflictReason: "lefthook_manual_section_layout_unsupported"}
	}
	lines := splitYAMLLines(outside)
	commandsLine := -1
	commandsIndent := -1
	hasCommandsKey := false
	for i := sec.startLine + 1; i < sec.endLine; i++ {
		ln := lines[i]
		trimmed := strings.TrimSpace(ln.text)
		if isBlankOrComment(trimmed) {
			continue
		}
		idx := strings.IndexByte(trimmed, ':')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:idx])
		if key != "commands" {
			continue
		}
		hasCommandsKey = true
		commandsLine = i
		commandsIndent = ln.indent
		rest := strings.TrimSpace(trimmed[idx+1:])
		if rest != "" && !strings.HasPrefix(rest, "#") {
			return lefthookInsertion{conflictReason: "lefthook_manual_section_layout_unsupported"}
		}
		break
	}

	insertOffset := sec.endByte
	commandIndent := 4
	includeCommandsHeader := false
	if hasCommandsKey {
		cmdEndLine := sec.endLine
		for i := commandsLine + 1; i < sec.endLine; i++ {
			ln := lines[i]
			trimmed := strings.TrimSpace(ln.text)
			if isBlankOrComment(trimmed) {
				continue
			}
			if ln.indent <= commandsIndent {
				cmdEndLine = i
				break
			}
		}
		if cmdEndLine < sec.endLine {
			return lefthookInsertion{conflictReason: "lefthook_manual_section_layout_unsupported"}
		}
		insertOffset = sec.endByte
		commandIndent = 0
		for i := commandsLine + 1; i < cmdEndLine; i++ {
			ln := lines[i]
			trimmed := strings.TrimSpace(ln.text)
			if isBlankOrComment(trimmed) {
				continue
			}
			if ln.indent <= commandsIndent {
				continue
			}
			commandIndent = ln.indent
			break
		}
		if commandIndent == 0 {
			commandIndent = commandsIndent + 2
		}
		// Refuse duplicate controlled command names before splicing so we never
		// emit a duplicate YAML mapping key (which would break lefthook validate).
		managedNames := map[string]bool{}
		for _, ev := range lefthookEvents {
			managedNames[xzhiCommandName(ev)] = true
		}
		for i := commandsLine + 1; i < cmdEndLine; i++ {
			ln := lines[i]
			trimmed := strings.TrimSpace(ln.text)
			if isBlankOrComment(trimmed) || ln.indent != commandIndent {
				continue
			}
			idx := strings.IndexByte(trimmed, ':')
			if idx <= 0 {
				continue
			}
			key := strings.Trim(strings.TrimSpace(trimmed[:idx]), "\"'")
			if managedNames[key] {
				return lefthookInsertion{conflictReason: "lefthook_managed_command_name_conflict"}
			}
		}
	} else {
		// Insert a new `commands:` mapping inside the existing hook section.
		childIndent := -1
		for i := sec.startLine + 1; i < sec.endLine; i++ {
			ln := lines[i]
			trimmed := strings.TrimSpace(ln.text)
			if isBlankOrComment(trimmed) {
				continue
			}
			if childIndent < 0 || ln.indent < childIndent {
				childIndent = ln.indent
			}
		}
		if childIndent <= 0 {
			childIndent = 2
		}
		commandIndent = childIndent + 2
		includeCommandsHeader = true
	}

	block := buildSpliceBlock(sec.event, commandIndent, includeCommandsHeader, hp)
	return appendInsertion(outside, insertOffset, block)
}

func appendInsertion(outside string, offset int, block string) lefthookInsertion {
	prefix := ""
	if offset > 0 && outside[offset-1] != '\n' {
		prefix = "\n"
	}
	newContent := outside[:offset] + prefix + block + outside[offset:]
	return lefthookInsertion{
		block:        block,
		newContent:   newContent,
		offset:       offset,
		overlapEvent: "",
	}
}

func normalizeBlock(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimRight(s, "\n")
}

func (p *planner) planLefthook() (filePlan, error) {
	rel := LefthookRel
	plan := filePlan{rel: rel, mode: DefaultConfigPerm}
	ins, err := p.inspectTarget(rel, MaxLefthookBytes)
	if err != nil {
		return plan, fmt.Errorf("read_lefthook_failed")
	}
	if ins.conflict != "" {
		plan.action = ActionConflict
		plan.reason = ins.conflict
		return plan, nil
	}
	if ins.exists {
		plan.hadExisting = true
		plan.existing = ins.content
		plan.mode = ins.info.Mode().Perm()
	}

	content := string(ins.content)
	hasFile := ins.exists

	if p.mode == ModeUninstall {
		if !hasFile {
			plan.action = ActionAbsent
			plan.reason = "lefthook_absent"
			return plan, nil
		}
		if !utf8.ValidString(content) {
			plan.action = ActionConflict
			plan.reason = "lefthook_invalid_utf8"
			return plan, nil
		}
		info, reason := scanLefthookBlock(content)
		if reason != "" {
			plan.action = ActionConflict
			plan.reason = reason
			return plan, nil
		}
		if !info.present {
			plan.action = ActionPreserve
			plan.reason = "lefthook_no_controlled_block_preserved"
			return plan, nil
		}
		outside := content[:info.start] + content[info.end:]
		if strings.TrimSpace(outside) == "" {
			plan.action = ActionRemove
			plan.reason = "lefthook_removed_empty"
			plan.delete = true
			return plan, nil
		}
		plan.action = ActionUpdate
		plan.reason = "lefthook_controlled_block_removed"
		plan.write = true
		plan.newContent = []byte(outside)
		plan.preview = outside
		return plan, nil
	}

	if !hasFile {
		block := buildFullLefthookBlock(p.paths)
		plan.action = ActionCreate
		plan.reason = "lefthook_managed_block_created"
		plan.write = true
		plan.newContent = []byte(block)
		plan.preview = block
		return plan, nil
	}
	if !utf8.ValidString(content) {
		plan.action = ActionConflict
		plan.reason = "lefthook_invalid_utf8"
		return plan, nil
	}
	info, reason := scanLefthookBlock(content)
	if reason != "" {
		plan.action = ActionConflict
		plan.reason = reason
		return plan, nil
	}
	if info.present {
		outside := content[:info.start] + content[info.end:]
		extracted := content[info.start:info.end]
		expected := planLefthookInsertion(outside, p.paths)
		if expected.conflictReason != "" {
			plan.action = ActionConflict
			plan.reason = expected.conflictReason
			return plan, nil
		}
		if normalizeBlock(extracted) != normalizeBlock(expected.block) {
			plan.action = ActionConflict
			plan.reason = "lefthook_controlled_block_modified"
			return plan, nil
		}
		plan.action = ActionUnchanged
		plan.reason = "lefthook_controlled_block_up_to_date"
		return plan, nil
	}
	planning := planLefthookInsertion(content, p.paths)
	if planning.conflictReason != "" {
		plan.action = ActionConflict
		plan.reason = planning.conflictReason
		return plan, nil
	}
	plan.action = ActionUpdate
	plan.reason = "lefthook_controlled_block_missing"
	plan.write = true
	plan.newContent = []byte(planning.newContent)
	plan.preview = planning.newContent
	return plan, nil
}
