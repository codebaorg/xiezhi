package synccmd

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	AgentsBlockRel = "sync/AGENTS.block.md"

	mdMarkerBegin      = "<!-- xzhi:begin -->"
	mdMarkerEnd        = "<!-- xzhi:end -->"
	mdMarkerMetaPrefix = "<!-- xzhi:meta "
	mdMarkerAnyPrefix  = "<!-- xzhi:"
)

func loadAgentsBlock(sourceRoot *os.Root, mf loadedManifest) (string, string) {
	if !mf.hasFile(AgentsBlockRel) {
		return "", "agents_block_not_in_manifest"
	}
	ins, err := inspectTarget(sourceRoot, AgentsBlockRel, MaxBlockBytes)
	if err != nil {
		return "", "read_agents_block_failed"
	}
	if ins.conflict != "" {
		return "", "agents_block_" + ins.conflict
	}
	if !ins.exists {
		return "", "agents_block_missing"
	}
	body := string(ins.content)
	if !utf8.ValidString(body) {
		return "", "agents_block_invalid_utf8"
	}
	if hasForbiddenControlChars(body) {
		return "", "agents_block_control_chars"
	}
	norm := normalizeBlockBody(body)
	if strings.TrimSpace(norm) == "" {
		return "", "agents_block_empty"
	}
	// Refuse embedded controlled marker directives so source cannot forge boundaries.
	for _, line := range strings.Split(norm, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, mdMarkerAnyPrefix) {
			return "", "agents_block_contains_marker"
		}
	}
	return norm, ""
}

func hasForbiddenControlChars(s string) bool {
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func normalizeBlockBody(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimRight(s, "\n")
	return s + "\n"
}

// NOTE (design boundary): Markdown block meta sha256 guards against accidental
// edits inside the controlled block while allowing clean rules-pack upgrades.
// It is self-referential (not backed by sync-state.json) so that empty-catalog
// repositories keep zero pollution without creating .xiezhi/sync-state.json.
func renderMarkdownBlock(sourceVersion, body string, leadingNL bool) string {
	norm := normalizeBlockBody(body)
	digest := sha256Hex([]byte(norm))
	ver := sourceVersion
	if ver == "" {
		ver = "unversioned"
	}
	extra := ""
	if leadingNL {
		extra = " leading_nl=1"
	}
	return fmt.Sprintf("%s\n%ssource_version=%s sha256=%s%s -->\n%s%s\n",
		mdMarkerBegin, mdMarkerMetaPrefix, ver, digest, extra, norm, mdMarkerEnd)
}

type textLine struct {
	start int
	end   int
	text  string
}

func splitTextLines(content string) []textLine {
	var lines []textLine
	start := 0
	for i := 0; i < len(content); i++ {
		if content[i] != '\n' {
			continue
		}
		raw := content[start:i]
		text := strings.TrimSuffix(raw, "\r")
		lines = append(lines, textLine{start: start, end: i + 1, text: text})
		start = i + 1
	}
	if start < len(content) {
		text := strings.TrimSuffix(content[start:], "\r")
		lines = append(lines, textLine{start: start, end: len(content), text: text})
	}
	return lines
}

type blockInfo struct {
	present    bool
	start      int
	end        int
	metaVer    string
	metaSHA    string
	leadingNL  bool
	hasMeta    bool
	body       string
	fullBlock  string
	bodyDigest string
}

func parseMetaComment(trimmed, metaPrefix string) (ver, sha string, leadingNL bool, ok bool) {
	if !strings.HasPrefix(trimmed, metaPrefix) || !strings.HasSuffix(trimmed, " -->") {
		return "", "", false, false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(trimmed, metaPrefix), " -->")
	parts := strings.Fields(inner)
	seenLeadingNL := false
	for _, p := range parts {
		k, v, found := strings.Cut(p, "=")
		if !found {
			return "", "", false, false
		}
		switch k {
		case "source_version":
			if ver != "" || !validVersionToken(v) {
				return "", "", false, false
			}
			ver = v
		case "sha256":
			if sha != "" || !validSHA256(v) {
				return "", "", false, false
			}
			sha = v
		case "leading_nl":
			if seenLeadingNL || v != "1" {
				return "", "", false, false
			}
			seenLeadingNL = true
			leadingNL = true
		default:
			return "", "", false, false
		}
	}
	if sha == "" {
		return "", "", false, false
	}
	return ver, sha, leadingNL, true
}

func scanControlledBlock(content, beginMarker, endMarker, metaPrefix, anyPrefix string) (blockInfo, string) {
	var info blockInfo
	lines := splitTextLines(content)
	beginCount, endCount, metaCount := 0, 0, 0
	beginIdx, endIdx, metaIdx := -1, -1, -1
	metaVer, metaSHA := "", ""
	metaLeadingNL := false

	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln.text)
		if !strings.HasPrefix(trimmed, anyPrefix) {
			continue
		}
		switch {
		case trimmed == beginMarker:
			beginCount++
			if beginCount == 1 {
				beginIdx = i
			}
		case trimmed == endMarker:
			endCount++
			if endCount == 1 {
				endIdx = i
			}
		case strings.HasPrefix(trimmed, metaPrefix):
			metaCount++
			if metaCount == 1 {
				metaIdx = i
				v, s, lnl, ok := parseMetaComment(trimmed, metaPrefix)
				if !ok {
					return info, "markers_meta_corrupt"
				}
				metaVer, metaSHA, metaLeadingNL = v, s, lnl
			}
		default:
			return info, "markers_corrupt"
		}
	}

	if beginCount == 0 && endCount == 0 && metaCount == 0 {
		return info, ""
	}
	if beginCount != 1 || endCount != 1 || beginIdx < 0 || endIdx < 0 || beginIdx >= endIdx {
		return info, "markers_corrupt"
	}
	if metaCount > 1 || (metaCount == 1 && metaIdx != beginIdx+1) {
		return info, "markers_corrupt"
	}

	bodyStartLine := beginIdx + 1
	if metaCount == 1 {
		bodyStartLine = metaIdx + 1
	}
	var body string
	if bodyStartLine < endIdx {
		body = content[lines[bodyStartLine].start:lines[endIdx].start]
		body = normalizeBlockBody(body)
	}
	info.present = true
	info.start = lines[beginIdx].start
	info.end = lines[endIdx].end
	info.metaVer = metaVer
	info.metaSHA = metaSHA
	info.leadingNL = metaLeadingNL
	info.hasMeta = metaCount == 1
	info.body = body
	info.bodyDigest = sha256Hex([]byte(body))
	info.fullBlock = content[info.start:info.end]
	return info, ""
}

func (p *planner) planMarkdownDoc(rel, kind, client, body string) (filePlan, string) {
	plan := filePlan{
		rel:    rel,
		kind:   kind,
		client: client,
		mode:   DefaultFilePerm,
	}
	ins, err := inspectTarget(p.root, rel, MaxTextFileBytes)
	if err != nil {
		return plan, "read_" + kind + "_failed"
	}
	if ins.conflict != "" {
		if ins.conflict == "symlink_target_rejected" || ins.conflict == "symlink_parent_rejected" ||
			ins.conflict == "target_not_regular" || ins.conflict == "parent_not_directory" ||
			ins.conflict == "target_too_large" {
			return plan, kind + "_" + ins.conflict
		}
		plan.action = ActionConflict
		plan.reason = kind + "_" + ins.conflict
		return plan, ""
	}
	if ins.exists {
		plan.hadExisting = true
		plan.existing = ins.content
		plan.mode = ins.info.Mode().Perm()
	}

	content := string(ins.content)
	if p.mode == ModeUninstall {
		if !ins.exists {
			plan.action = ActionAbsent
			plan.reason = kind + "_absent"
			return plan, ""
		}
		if !utf8.ValidString(content) {
			return plan, kind + "_invalid_utf8"
		}
		info, reason := scanControlledBlock(content, mdMarkerBegin, mdMarkerEnd, mdMarkerMetaPrefix, mdMarkerAnyPrefix)
		if reason != "" {
			return plan, kind + "_" + reason
		}
		if !info.present {
			plan.action = ActionPreserve
			plan.reason = kind + "_no_controlled_block_preserved"
			return plan, ""
		}
		start := info.start
		if info.leadingNL && info.end == len(content) && start > 0 && content[start-1] == '\n' {
			start--
		}
		outside := content[:start] + content[info.end:]
		if strings.TrimSpace(outside) == "" {
			plan.action = ActionRemove
			plan.reason = kind + "_removed_empty"
			plan.del = true
			return plan, ""
		}
		plan.action = ActionUpdate
		plan.reason = kind + "_controlled_block_removed"
		plan.write = true
		plan.newContent = []byte(outside)
		plan.preview = outside
		return plan, ""
	}

	if !ins.exists {
		rendered := renderMarkdownBlock(p.sourceVersion, body, false)
		plan.action = ActionCreate
		plan.reason = kind + "_controlled_block_created"
		plan.write = true
		plan.newContent = []byte(rendered)
		plan.preview = rendered
		return plan, ""
	}
	if !utf8.ValidString(content) {
		return plan, kind + "_invalid_utf8"
	}
	info, reason := scanControlledBlock(content, mdMarkerBegin, mdMarkerEnd, mdMarkerMetaPrefix, mdMarkerAnyPrefix)
	if reason != "" {
		return plan, kind + "_" + reason
	}
	if info.present {
		rendered := renderMarkdownBlock(p.sourceVersion, body, info.leadingNL)
		if info.hasMeta && info.bodyDigest != info.metaSHA {
			plan.action = ActionConflict
			plan.reason = kind + "_controlled_block_modified"
			return plan, ""
		}
		if !info.hasMeta && strings.ReplaceAll(info.fullBlock, "\r\n", "\n") != rendered {
			plan.action = ActionConflict
			plan.reason = kind + "_controlled_block_modified"
			return plan, ""
		}
		if strings.ReplaceAll(info.fullBlock, "\r\n", "\n") == rendered {
			plan.action = ActionUnchanged
			plan.reason = kind + "_up_to_date"
			return plan, ""
		}
		updated := content[:info.start] + rendered + content[info.end:]
		plan.action = ActionUpdate
		plan.reason = kind + "_controlled_block_updated"
		plan.write = true
		plan.newContent = []byte(updated)
		plan.preview = updated
		return plan, ""
	}

	needSep := content != "" && !strings.HasSuffix(content, "\n")
	sep := ""
	if needSep {
		sep = "\n"
	}
	rendered := renderMarkdownBlock(p.sourceVersion, body, needSep)
	updated := content + sep + rendered
	plan.action = ActionUpdate
	plan.reason = kind + "_controlled_block_inserted"
	plan.write = true
	plan.newContent = []byte(updated)
	plan.preview = updated
	return plan, ""
}
