package synccmd

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
)

const skillsSourceDir = "skills"

type skillMetaWire struct {
	SchemaVersion *int      `json:"schema_version"`
	ID            *string   `json:"id"`
	Owner         *string   `json:"owner"`
	Version       *string   `json:"version"`
	Clients       *[]string `json:"clients"`
	RiskLevel     *string   `json:"risk_level"`
	AllowScripts  *bool     `json:"allow_scripts"`
	Description   *string   `json:"description,omitempty"`
}

type managedSkillMarker struct {
	SchemaVersion int               `json:"schema_version"`
	ManagedBy     string            `json:"managed_by"`
	SkillID       string            `json:"skill_id"`
	SourceVersion string            `json:"source_version"`
	SkillVersion  string            `json:"skill_version"`
	Files         map[string]string `json:"files"` // rel path within skill dir -> sha256
}

type loadedSkill struct {
	id           string
	version      string
	owner        string
	clients      map[string]bool
	riskLevel    string
	allowScripts bool
	files        map[string][]byte // rel path within skill dir -> bytes
	hashes       map[string]string // rel path within skill dir -> sha256
	digest       string
}

func (s loadedSkill) hasClient(c string) bool { return s.clients[c] }

func validSafeID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	if strings.Contains(id, "..") || strings.HasSuffix(id, ".") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isScriptLikePath(rel string) bool {
	if safeio.ValidateStrictRelSlashPath(rel) != nil {
		return true
	}
	lower := strings.ToLower(rel)
	parts := strings.Split(lower, "/")
	for _, seg := range parts[:len(parts)-1] {
		if seg == "scripts" || seg == "bin" {
			return true
		}
	}
	// Normalize trailing dots/spaces and ADS suffix before extension check so aliases cannot bypass.
	base := parts[len(parts)-1]
	base, _, _ = strings.Cut(base, ":")
	base = strings.TrimRight(base, ". ")
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".sh", ".bash", ".zsh", ".fish", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts",
		".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".exe", ".dll", ".so", ".dylib",
		".vbs", ".hta", ".msc", ".com", ".scr", ".lnk",
		".jar", ".class", ".bin", ".go", ".rs", ".c", ".cpp", ".java":
		return true
	}
	return false
}

func loadSkills(sourceRoot *os.Root, mf loadedManifest) ([]loadedSkill, string) {
	exists, conflict, err := inspectDirPath(sourceRoot, skillsSourceDir)
	if err != nil {
		return nil, "skills_dir_read_failed"
	}
	if conflict != "" {
		return nil, "skills_" + conflict
	}
	if !exists {
		return nil, ""
	}

	d, err := sourceRoot.Open(skillsSourceDir)
	if err != nil {
		return nil, "skills_dir_open_failed"
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return nil, "skills_dir_read_failed"
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var skills []loadedSkill
	for _, ent := range entries {
		name := ent.Name()
		rel := skillsSourceDir + "/" + name
		fi, lErr := sourceRoot.Lstat(rel)
		if lErr != nil {
			return nil, "skills_entry_stat_failed"
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, "skills_symlink_rejected"
		}
		if !fi.IsDir() {
			if name == "README.md" && fi.Mode().IsRegular() {
				continue
			}
			return nil, "skills_unexpected_entry"
		}
		if !validSafeID(name) {
			return nil, "skill_id_invalid"
		}
		if len(skills) >= MaxSkillCount {
			return nil, "skills_count_exceeded"
		}

		sk, code := loadOneSkill(sourceRoot, mf, name, rel)
		if code != "" {
			return nil, code
		}
		skills = append(skills, sk)
	}
	return skills, ""
}

func loadOneSkill(sourceRoot *os.Root, mf loadedManifest, id, skillRel string) (loadedSkill, string) {
	metaRel := skillRel + "/meta.json"
	if !mf.hasFile(metaRel) {
		return loadedSkill{}, "skill_meta_not_in_manifest"
	}
	metaIns, err := inspectTarget(sourceRoot, metaRel, MaxSkillFileBytes)
	if err != nil {
		return loadedSkill{}, "skill_meta_read_failed"
	}
	if metaIns.conflict != "" {
		return loadedSkill{}, "skill_meta_" + metaIns.conflict
	}
	if !metaIns.exists {
		return loadedSkill{}, "skill_meta_missing"
	}

	var meta skillMetaWire
	if err := strictjson.UnmarshalStrict(metaIns.content, strictjson.Options{
		MaxBytes: MaxSkillFileBytes, MaxDepth: 8, MaxElements: 1000,
	}, &meta); err != nil {
		return loadedSkill{}, "skill_meta_invalid"
	}
	if meta.SchemaVersion == nil || *meta.SchemaVersion != SchemaVersion ||
		meta.ID == nil || *meta.ID != id ||
		meta.Owner == nil || strings.TrimSpace(*meta.Owner) == "" || hasForbiddenControlChars(*meta.Owner) ||
		meta.Version == nil || !validVersionToken(*meta.Version) ||
		meta.Clients == nil || len(*meta.Clients) == 0 ||
		meta.RiskLevel == nil {
		return loadedSkill{}, "skill_meta_invalid"
	}
	switch *meta.RiskLevel {
	case "low", "medium", "high":
	default:
		return loadedSkill{}, "skill_risk_level_invalid"
	}
	clients := make(map[string]bool, len(*meta.Clients))
	for _, c := range *meta.Clients {
		if c != "claude" && c != "codex" {
			return loadedSkill{}, "skill_client_invalid"
		}
		if clients[c] {
			return loadedSkill{}, "skill_client_duplicate"
		}
		clients[c] = true
	}
	allowScripts := false
	if meta.AllowScripts != nil {
		allowScripts = *meta.AllowScripts
	}

	// Verify SKILL.md exists and is a regular UTF-8 file.
	skillMDRel := skillRel + "/SKILL.md"
	if !mf.hasFile(skillMDRel) {
		return loadedSkill{}, "skill_md_not_in_manifest"
	}
	mdIns, err := inspectTarget(sourceRoot, skillMDRel, MaxSkillFileBytes)
	if err != nil {
		return loadedSkill{}, "skill_md_read_failed"
	}
	if mdIns.conflict != "" {
		return loadedSkill{}, "skill_md_" + mdIns.conflict
	}
	if !mdIns.exists {
		return loadedSkill{}, "skill_md_missing"
	}
	if !utf8.Valid(mdIns.content) || bytes.ContainsRune(mdIns.content, 0) {
		return loadedSkill{}, "skill_md_invalid_utf8"
	}

	files := map[string][]byte{}
	hashes := map[string]string{}
	if code := walkSourceSkill(sourceRoot, mf, skillRel, "", allowScripts, files, hashes, 0); code != "" {
		return loadedSkill{}, code
	}

	return loadedSkill{
		id:           id,
		version:      *meta.Version,
		owner:        *meta.Owner,
		clients:      clients,
		riskLevel:    *meta.RiskLevel,
		allowScripts: allowScripts,
		files:        files,
		hashes:       hashes,
		digest:       computeFilesDigest(hashes),
	}, ""
}

// computeFilesDigest returns the deterministic SHA-256 over sorted relPath=sha256 lines.
func computeFilesDigest(hashes map[string]string) string {
	keys := make([]string, 0, len(hashes))
	for k := range hashes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var digestBuf strings.Builder
	for _, k := range keys {
		digestBuf.WriteString(k)
		digestBuf.WriteByte('=')
		digestBuf.WriteString(hashes[k])
		digestBuf.WriteByte('\n')
	}
	return sha256Hex([]byte(digestBuf.String()))
}

func walkSourceSkill(sourceRoot *os.Root, mf loadedManifest, baseRel, subRel string, allowScripts bool, files map[string][]byte, hashes map[string]string, depth int) string {
	if depth > 8 {
		return "skill_depth_exceeded"
	}
	curRel := baseRel
	if subRel != "" {
		curRel = baseRel + "/" + subRel
	}
	d, err := sourceRoot.Open(curRel)
	if err != nil {
		return "skill_dir_open_failed"
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return "skill_dir_read_failed"
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	seenNames := make(map[string]struct{}, len(entries))
	for _, ent := range entries {
		name := ent.Name()
		if name == ".DS_Store" {
			continue
		}
		if name == ManagedSkillFile {
			return "skill_reserved_filename"
		}
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") ||
			safeio.ValidateStrictRelSlashPath(name) != nil {
			return "skill_filename_invalid"
		}
		folded := safeio.FoldPathKey(name)
		if _, dup := seenNames[folded]; dup {
			return "skill_filename_collision"
		}
		seenNames[folded] = struct{}{}
		childSub := name
		if subRel != "" {
			childSub = subRel + "/" + name
		}
		childRel := baseRel + "/" + childSub
		fi, lErr := sourceRoot.Lstat(childRel)
		if lErr != nil {
			return "skill_entry_stat_failed"
		}
		if safeio.IsReparsePoint(fi) {
			return "skill_symlink_rejected"
		}
		if fi.IsDir() {
			if !allowScripts && (name == "scripts" || name == "bin") {
				return "skill_scripts_not_allowed"
			}
			if code := walkSourceSkill(sourceRoot, mf, baseRel, childSub, allowScripts, files, hashes, depth+1); code != "" {
				return code
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			return "skill_non_regular_file"
		}
		if len(files) >= MaxSkillFiles {
			return "skill_files_limit_exceeded"
		}
		if !allowScripts && (fi.Mode().Perm()&0o111 != 0 || isScriptLikePath(childSub)) {
			return "skill_scripts_not_allowed"
		}
		if !mf.hasFile(childRel) {
			return "skill_file_not_in_manifest"
		}
		ins, rErr := inspectTarget(sourceRoot, childRel, MaxSkillFileBytes)
		if rErr != nil {
			return "skill_file_read_failed"
		}
		if ins.conflict != "" {
			return "skill_file_" + ins.conflict
		}
		files[childSub] = ins.content
		hashes[childSub] = sha256Hex(ins.content)
	}
	return ""
}

func skillsDirForClient(client string) string {
	if client == "claude" {
		return ClaudeSkillsDirRel
	}
	return CodexSkillsDirRel
}

func renderManagedSkillMarker(sk loadedSkill, sourceVersion string) ([]byte, error) {
	sv := sourceVersion
	if sv == "" {
		sv = sk.version
	}
	m := managedSkillMarker{
		SchemaVersion: SchemaVersion,
		ManagedBy:     "xzhi-sync",
		SkillID:       sk.id,
		SourceVersion: sv,
		SkillVersion:  sk.version,
		Files:         sk.hashes,
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func (p *planner) planSkills() ([]filePlan, []string, string) {
	var plans []filePlan
	var cleanupDirs []string

	clients := []string{}
	if p.client.includesClaude() {
		clients = append(clients, "claude")
	}
	if p.client.includesCodex() {
		clients = append(clients, "codex")
	}

	for _, c := range clients {
		baseDir := skillsDirForClient(c)
		// Preflight .claude/.codex and skills parent directories for symlinks.
		_, dirConflict, err := inspectDirPath(p.root, baseDir)
		if err != nil {
			return nil, nil, "skills_dir_inspect_failed"
		}
		if dirConflict != "" {
			return nil, nil, c + "_skills_" + dirConflict
		}

		desiredByID := map[string]loadedSkill{}
		if p.mode != ModeUninstall {
			for _, sk := range p.skills {
				if sk.hasClient(c) {
					desiredByID[sk.id] = sk
				}
			}
		}

		allIDsSet := map[string]bool{}
		for id := range desiredByID {
			allIDsSet[id] = true
		}
		for id := range p.state.ManagedSkills[c] {
			allIDsSet[id] = true
		}
		allIDs := make([]string, 0, len(allIDsSet))
		for id := range allIDsSet {
			allIDs = append(allIDs, id)
		}
		sort.Strings(allIDs)

		for _, id := range allIDs {
			if !validSafeID(id) {
				return nil, nil, "skill_state_id_invalid"
			}
			skillDirRel := baseDir + "/" + id
			sk, wantPresent := desiredByID[id]
			subPlans, subCleanups, fatal := p.planOneClientSkill(c, id, skillDirRel, sk, wantPresent)
			if fatal != "" {
				return nil, nil, fatal
			}
			plans = append(plans, subPlans...)
			cleanupDirs = append(cleanupDirs, subCleanups...)
		}
	}
	return plans, cleanupDirs, ""
}

func (p *planner) planOneClientSkill(client, id, skillDirRel string, sk loadedSkill, wantPresent bool) ([]filePlan, []string, string) {
	exists, dirConflict, err := inspectDirPath(p.root, skillDirRel)
	if err != nil {
		return nil, nil, "skill_dir_inspect_failed"
	}
	if dirConflict != "" {
		return nil, nil, "skill_" + dirConflict
	}

	stateDigest, inState := p.state.ManagedSkills[client][id]

	if !wantPresent {
		// Removing a previously tracked skill (either uninstall or removed from source).
		if !exists {
			delete(p.newState.ManagedSkills[client], id)
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionAbsent,
				reason: "skill_absent",
			}}, nil, ""
		}
		// Never trust a self-reported .xzhi-managed.json unless sync-state.json
		// also tracks this (client, id) and its digest matches marker.Files.
		if !inState {
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionPreserve,
				reason: "unmanaged_skill_preserved",
			}}, nil, ""
		}
		if !validSHA256(stateDigest) {
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionConflict,
				reason: "managed_skill_state_digest_invalid",
			}}, nil, ""
		}
		marker, stateReason, fatal := readTargetSkillMarker(p.root, id, skillDirRel)
		if fatal != "" {
			return nil, nil, fatal
		}
		if stateReason != "" {
			// Unmanaged user directory: never delete it!
			delete(p.newState.ManagedSkills[client], id)
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionPreserve,
				reason: "unmanaged_skill_preserved",
			}}, nil, ""
		}
		markerDigest := computeFilesDigest(marker.Files)
		if subtle.ConstantTimeCompare([]byte(markerDigest), []byte(stateDigest)) != 1 {
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionConflict,
				reason: "managed_skill_modified",
			}}, nil, ""
		}
		actualHashes, actualContent, walkFatal := walkTargetSkillDir(p.root, skillDirRel)
		if walkFatal != "" {
			return nil, nil, walkFatal
		}
		if !equalStringMaps(actualHashes, marker.Files) {
			return []filePlan{{
				rel:    skillDirRel,
				kind:   "skill",
				client: client,
				action: ActionConflict,
				reason: "managed_skill_modified",
			}}, nil, ""
		}

		var plans []filePlan
		var cleanups []string
		keys := sortedMapKeys(actualHashes)
		for _, sub := range keys {
			fullRel := skillDirRel + "/" + sub
			plans = append(plans, filePlan{
				rel:         fullRel,
				kind:        "skill",
				client:      client,
				action:      ActionRemove,
				reason:      "managed_skill_file_removed",
				del:         true,
				hadExisting: true,
				existing:    actualContent[sub],
				mode:        DefaultFilePerm,
			})
			if d := path.Dir(fullRel); d != "." && d != skillDirRel {
				cleanups = append(cleanups, d)
			}
		}
		markerRel := skillDirRel + "/" + ManagedSkillFile
		mIns, _ := inspectTarget(p.root, markerRel, MaxSkillFileBytes)
		plans = append(plans, filePlan{
			rel:         markerRel,
			kind:        "skill",
			client:      client,
			action:      ActionRemove,
			reason:      "managed_skill_marker_removed",
			del:         true,
			hadExisting: mIns.exists,
			existing:    mIns.content,
			mode:        DefaultFilePerm,
		})
		cleanups = append(cleanups, skillDirRel)
		delete(p.newState.ManagedSkills[client], id)
		return plans, cleanups, ""
	}

	// Desired present (dry-run / apply / check).
	markerBytes, err := renderManagedSkillMarker(sk, p.sourceVersion)
	if err != nil {
		return nil, nil, "skill_marker_marshal_failed"
	}
	if p.newState.ManagedSkills[client] == nil {
		p.newState.ManagedSkills[client] = map[string]string{}
	}
	p.newState.ManagedSkills[client][id] = sk.digest

	if !exists {
		var plans []filePlan
		for _, sub := range sortedByteMapKeys(sk.files) {
			fullRel := skillDirRel + "/" + sub
			plans = append(plans, filePlan{
				rel:        fullRel,
				kind:       "skill",
				client:     client,
				action:     ActionCreate,
				reason:     "managed_skill_created",
				write:      true,
				newContent: sk.files[sub],
				preview:    string(sk.files[sub]),
				mode:       DefaultFilePerm,
			})
		}
		plans = append(plans, filePlan{
			rel:        skillDirRel + "/" + ManagedSkillFile,
			kind:       "skill",
			client:     client,
			action:     ActionCreate,
			reason:     "managed_skill_marker_created",
			write:      true,
			newContent: markerBytes,
			preview:    string(markerBytes),
			mode:       DefaultFilePerm,
		})
		return plans, nil, ""
	}

	// Refuse to trust a self-reported .xzhi-managed.json unless sync-state.json
	// records this (client, id) with a matching deterministic digest.
	if !inState {
		return []filePlan{{
			rel:    skillDirRel,
			kind:   "skill",
			client: client,
			action: ActionConflict,
			reason: "unmanaged_skill_conflict",
		}}, nil, ""
	}
	if !validSHA256(stateDigest) {
		return []filePlan{{
			rel:    skillDirRel,
			kind:   "skill",
			client: client,
			action: ActionConflict,
			reason: "managed_skill_state_digest_invalid",
		}}, nil, ""
	}
	marker, stateReason, fatal := readTargetSkillMarker(p.root, id, skillDirRel)
	if fatal != "" {
		return nil, nil, fatal
	}
	if stateReason != "" {
		return []filePlan{{
			rel:    skillDirRel,
			kind:   "skill",
			client: client,
			action: ActionConflict,
			reason: "unmanaged_skill_conflict",
		}}, nil, ""
	}
	markerDigest := computeFilesDigest(marker.Files)
	if subtle.ConstantTimeCompare([]byte(markerDigest), []byte(stateDigest)) != 1 {
		return []filePlan{{
			rel:    skillDirRel,
			kind:   "skill",
			client: client,
			action: ActionConflict,
			reason: "managed_skill_modified",
		}}, nil, ""
	}
	actualHashes, actualContent, walkFatal := walkTargetSkillDir(p.root, skillDirRel)
	if walkFatal != "" {
		return nil, nil, walkFatal
	}
	if !equalStringMaps(actualHashes, marker.Files) {
		return []filePlan{{
			rel:    skillDirRel,
			kind:   "skill",
			client: client,
			action: ActionConflict,
			reason: "managed_skill_modified",
		}}, nil, ""
	}

	var plans []filePlan
	var cleanups []string
	// Create or update files from source.
	for _, sub := range sortedByteMapKeys(sk.files) {
		fullRel := skillDirRel + "/" + sub
		curData, existed := actualContent[sub]
		wantData := sk.files[sub]
		if !existed {
			plans = append(plans, filePlan{
				rel:        fullRel,
				kind:       "skill",
				client:     client,
				action:     ActionCreate,
				reason:     "managed_skill_file_added",
				write:      true,
				newContent: wantData,
				preview:    string(wantData),
				mode:       DefaultFilePerm,
			})
		} else if !bytes.Equal(curData, wantData) {
			plans = append(plans, filePlan{
				rel:         fullRel,
				kind:        "skill",
				client:      client,
				action:      ActionUpdate,
				reason:      "managed_skill_file_updated",
				write:       true,
				newContent:  wantData,
				preview:     string(wantData),
				hadExisting: true,
				existing:    curData,
				mode:        DefaultFilePerm,
			})
		} else {
			plans = append(plans, filePlan{
				rel:         fullRel,
				kind:        "skill",
				client:      client,
				action:      ActionUnchanged,
				reason:      "managed_skill_up_to_date",
				hadExisting: true,
				existing:    curData,
				mode:        DefaultFilePerm,
			})
		}
	}
	// Remove files no longer in source.
	for _, sub := range sortedMapKeys(actualHashes) {
		if _, keep := sk.files[sub]; keep {
			continue
		}
		fullRel := skillDirRel + "/" + sub
		plans = append(plans, filePlan{
			rel:         fullRel,
			kind:        "skill",
			client:      client,
			action:      ActionRemove,
			reason:      "managed_skill_stale_file_removed",
			del:         true,
			hadExisting: true,
			existing:    actualContent[sub],
			mode:        DefaultFilePerm,
		})
		if d := path.Dir(fullRel); d != "." && d != skillDirRel {
			cleanups = append(cleanups, d)
		}
	}
	markerRel := skillDirRel + "/" + ManagedSkillFile
	mIns, _ := inspectTarget(p.root, markerRel, MaxSkillFileBytes)
	if !bytes.Equal(mIns.content, markerBytes) {
		plans = append(plans, filePlan{
			rel:         markerRel,
			kind:        "skill",
			client:      client,
			action:      ActionUpdate,
			reason:      "managed_skill_marker_updated",
			write:       true,
			newContent:  markerBytes,
			preview:     string(markerBytes),
			hadExisting: mIns.exists,
			existing:    mIns.content,
			mode:        DefaultFilePerm,
		})
	} else {
		plans = append(plans, filePlan{
			rel:         markerRel,
			kind:        "skill",
			client:      client,
			action:      ActionUnchanged,
			reason:      "managed_skill_marker_up_to_date",
			hadExisting: mIns.exists,
			existing:    mIns.content,
			mode:        DefaultFilePerm,
		})
	}
	return plans, cleanups, ""
}

func readTargetSkillMarker(root *os.Root, expectedID, skillDirRel string) (managedSkillMarker, string, string) {
	markerRel := skillDirRel + "/" + ManagedSkillFile
	ins, err := inspectTarget(root, markerRel, MaxSkillFileBytes)
	if err != nil {
		return managedSkillMarker{}, "", "skill_marker_read_failed"
	}
	if ins.conflict != "" {
		return managedSkillMarker{}, "", "skill_marker_" + ins.conflict
	}
	if !ins.exists {
		return managedSkillMarker{}, "unmanaged", ""
	}
	var m managedSkillMarker
	if err := strictjson.UnmarshalStrict(ins.content, strictjson.Options{
		MaxBytes: MaxSkillFileBytes, MaxDepth: 8, MaxElements: 10000,
	}, &m); err != nil {
		return managedSkillMarker{}, "unmanaged", ""
	}
	if m.SchemaVersion != SchemaVersion || m.ManagedBy != "xzhi-sync" || m.SkillID != expectedID || m.Files == nil {
		return managedSkillMarker{}, "unmanaged", ""
	}
	return m, "", ""
}

func walkTargetSkillDir(root *os.Root, skillDirRel string) (map[string]string, map[string][]byte, string) {
	hashes := map[string]string{}
	contents := map[string][]byte{}
	if code := walkTargetSkillDirRec(root, skillDirRel, "", hashes, contents, 0); code != "" {
		return nil, nil, code
	}
	return hashes, contents, ""
}

func walkTargetSkillDirRec(root *os.Root, baseRel, subRel string, hashes map[string]string, contents map[string][]byte, depth int) string {
	if depth > 8 {
		return "skill_depth_exceeded"
	}
	curRel := baseRel
	if subRel != "" {
		curRel = baseRel + "/" + subRel
	}
	d, err := root.Open(curRel)
	if err != nil {
		return "skill_dir_open_failed"
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return "skill_dir_read_failed"
	}
	for _, ent := range entries {
		name := ent.Name()
		if subRel == "" && name == ManagedSkillFile {
			continue
		}
		childSub := name
		if subRel != "" {
			childSub = subRel + "/" + name
		}
		childRel := baseRel + "/" + childSub
		fi, lErr := root.Lstat(childRel)
		if lErr != nil {
			return "skill_entry_stat_failed"
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "skill_symlink_rejected"
		}
		if fi.IsDir() {
			if code := walkTargetSkillDirRec(root, baseRel, childSub, hashes, contents, depth+1); code != "" {
				return code
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			return "skill_non_regular_file"
		}
		f, oErr := safeio.RootOpenNoFollowRead(root, childRel)
		if oErr != nil {
			if safeio.IsSymlinkError(oErr) {
				return "skill_symlink_rejected"
			}
			return "skill_file_read_failed"
		}
		data, rErr := readFileBounded(f, MaxSkillFileBytes)
		_ = f.Close()
		if rErr != nil {
			return "skill_file_read_failed"
		}
		hashes[childSub] = sha256Hex(data)
		contents[childSub] = data
	}
	return ""
}

func readFileBounded(f *os.File, maxBytes int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, errors.New("invalid_file")
	}
	buf := make([]byte, 0, fi.Size())
	tmp := make([]byte, 4096)
	for {
		n, rErr := f.Read(tmp)
		if n > 0 {
			if int64(len(buf)+n) > maxBytes {
				return nil, errors.New("file_too_large")
			}
			buf = append(buf, tmp[:n]...)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			return nil, rErr
		}
	}
	return buf, nil
}

func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va != vb {
			return false
		}
	}
	return true
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedByteMapKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Keep unused imports check clean on non-unix paths.
var _ = filepath.Separator
