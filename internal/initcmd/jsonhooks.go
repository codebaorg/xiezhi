package initcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

type jKind byte

const (
	jObject jKind = 'o'
	jArray  jKind = 'a'
	jString jKind = 's'
	jNumber jKind = 'n'
	jBool   jKind = 'b'
	jNull   jKind = 'z'
)

type jNode struct {
	kind     jKind
	raw      []byte
	members  []jMember
	elems    []*jNode
	modified bool
}

type jMember struct {
	key    string
	keyRaw []byte
	val    *jNode
}

var errInvalidJSON = errors.New("invalid_json")

type jParser struct {
	data    []byte
	pos     int
	depth   int
	elems   int
	maxDep  int
	maxElem int
}

func parseJSONObject(data []byte) (*jNode, error) {
	if !utf8.Valid(data) {
		return nil, errInvalidJSON
	}
	p := &jParser{data: data, maxDep: 64, maxElem: 200000}
	p.skipWS()
	n, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, errInvalidJSON
	}
	if n.kind != jObject {
		return nil, errInvalidJSON
	}
	return n, nil
}

func (p *jParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jParser) parseValue() (*jNode, error) {
	p.skipWS()
	if p.pos >= len(p.data) {
		return nil, errInvalidJSON
	}
	p.elems++
	if p.elems > p.maxElem {
		return nil, errInvalidJSON
	}
	start := p.pos
	switch p.data[p.pos] {
	case '{':
		return p.parseObject(start)
	case '[':
		return p.parseArray(start)
	case '"':
		if _, _, _, err := p.parseString(); err != nil {
			return nil, err
		}
		return &jNode{kind: jString, raw: p.data[start:p.pos]}, nil
	case 't':
		if !p.matchLiteral("true") {
			return nil, errInvalidJSON
		}
		return &jNode{kind: jBool, raw: p.data[start:p.pos]}, nil
	case 'f':
		if !p.matchLiteral("false") {
			return nil, errInvalidJSON
		}
		return &jNode{kind: jBool, raw: p.data[start:p.pos]}, nil
	case 'n':
		if !p.matchLiteral("null") {
			return nil, errInvalidJSON
		}
		return &jNode{kind: jNull, raw: p.data[start:p.pos]}, nil
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			if err := p.parseNumber(); err != nil {
				return nil, err
			}
			return &jNode{kind: jNumber, raw: p.data[start:p.pos]}, nil
		}
		return nil, errInvalidJSON
	}
}

func (p *jParser) enter() error {
	p.depth++
	if p.depth > p.maxDep {
		return errInvalidJSON
	}
	return nil
}

func (p *jParser) parseObject(start int) (*jNode, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.pos++ // {
	node := &jNode{kind: jObject}
	seen := make(map[string]bool)
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		node.raw = p.data[start:p.pos]
		return node, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, errInvalidJSON
		}
		keyStart := p.pos
		key, keyEnd, _, err := p.parseString()
		if err != nil {
			return nil, err
		}
		keyRaw := p.data[keyStart:keyEnd]
		if seen[key] {
			return nil, errInvalidJSON
		}
		seen[key] = true
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, errInvalidJSON
		}
		p.pos++
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		node.members = append(node.members, jMember{key: key, keyRaw: keyRaw, val: val})
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errInvalidJSON
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case '}':
			p.pos++
			node.raw = p.data[start:p.pos]
			return node, nil
		default:
			return nil, errInvalidJSON
		}
	}
}

func (p *jParser) parseArray(start int) (*jNode, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	p.pos++ // [
	node := &jNode{kind: jArray}
	p.skipWS()
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		node.raw = p.data[start:p.pos]
		return node, nil
	}
	for {
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		node.elems = append(node.elems, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return nil, errInvalidJSON
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case ']':
			p.pos++
			node.raw = p.data[start:p.pos]
			return node, nil
		default:
			return nil, errInvalidJSON
		}
	}
}

// parseString parses a JSON string starting at p.pos and returns decoded string, end offset.
func (p *jParser) parseString() (string, int, int, error) {
	start := p.pos
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", 0, 0, errInvalidJSON
	}
	p.pos++
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			raw := p.data[start:p.pos]
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return "", 0, 0, errInvalidJSON
			}
			return s, p.pos, start, nil
		}
		if c < 0x20 {
			return "", 0, 0, errInvalidJSON
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", 0, 0, errInvalidJSON
			}
			switch p.data[p.pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				p.pos++
			case 'u':
				if p.pos+4 >= len(p.data) {
					return "", 0, 0, errInvalidJSON
				}
				v1, ok1 := hex4(p.data[p.pos+1 : p.pos+5])
				if !ok1 {
					return "", 0, 0, errInvalidJSON
				}
				p.pos += 5
				if v1 >= 0xD800 && v1 <= 0xDBFF {
					if p.pos+5 >= len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
						return "", 0, 0, errInvalidJSON
					}
					v2, ok2 := hex4(p.data[p.pos+2 : p.pos+6])
					if !ok2 || v2 < 0xDC00 || v2 > 0xDFFF {
						return "", 0, 0, errInvalidJSON
					}
					p.pos += 6
				} else if v1 >= 0xDC00 && v1 <= 0xDFFF {
					return "", 0, 0, errInvalidJSON
				}
			default:
				return "", 0, 0, errInvalidJSON
			}
			continue
		}
		p.pos++
	}
	return "", 0, 0, errInvalidJSON
}

func hex4(b []byte) (int, bool) {
	if len(b) != 4 {
		return 0, false
	}
	v := 0
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func (p *jParser) parseNumber() error {
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return errInvalidJSON
	}
	if p.data[p.pos] == '0' {
		p.pos++
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return errInvalidJSON
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return errInvalidJSON
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return errInvalidJSON
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	return nil
}

func (p *jParser) matchLiteral(lit string) bool {
	if p.pos+len(lit) > len(p.data) {
		return false
	}
	if string(p.data[p.pos:p.pos+len(lit)]) != lit {
		return false
	}
	p.pos += len(lit)
	return true
}

func (n *jNode) emit(b *bytes.Buffer, indent int) {
	if !n.modified && len(n.raw) > 0 {
		b.Write(n.raw)
		return
	}
	switch n.kind {
	case jObject:
		if len(n.members) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{\n")
		for i, m := range n.members {
			b.WriteString(strings.Repeat("  ", indent+1))
			if len(m.keyRaw) > 0 {
				b.Write(m.keyRaw)
			} else {
				b.Write(jsonStringRaw(m.key))
			}
			b.WriteString(": ")
			m.val.emit(b, indent+1)
			if i < len(n.members)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(strings.Repeat("  ", indent))
		b.WriteByte('}')
	case jArray:
		if len(n.elems) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[\n")
		for i, e := range n.elems {
			b.WriteString(strings.Repeat("  ", indent+1))
			e.emit(b, indent+1)
			if i < len(n.elems)-1 {
				b.WriteByte(',')
			}
			b.WriteByte('\n')
		}
		b.WriteString(strings.Repeat("  ", indent))
		b.WriteByte(']')
	default:
		if len(n.raw) > 0 {
			b.Write(n.raw)
		} else {
			b.WriteString("null")
		}
	}
}

func emitJSONRoot(root *jNode) string {
	var b bytes.Buffer
	root.emit(&b, 0)
	b.WriteByte('\n')
	return b.String()
}

func jsonStringRaw(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func newJString(s string) *jNode {
	return &jNode{kind: jString, raw: jsonStringRaw(s)}
}

func newJObject(members ...jMember) *jNode {
	return &jNode{kind: jObject, members: members, modified: true}
}

func newJArray(elems ...*jNode) *jNode {
	return &jNode{kind: jArray, elems: elems, modified: true}
}

func jm(key string, val *jNode) jMember {
	return jMember{key: key, val: val}
}

func (n *jNode) strValue() (string, bool) {
	if n == nil || n.kind != jString {
		return "", false
	}
	var s string
	if err := json.Unmarshal(n.raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func findMember(obj *jNode, key string) int {
	if obj == nil || obj.kind != jObject {
		return -1
	}
	for i := range obj.members {
		if obj.members[i].key == key {
			return i
		}
	}
	return -1
}

func removeMemberAt(obj *jNode, idx int) {
	if obj == nil || idx < 0 || idx >= len(obj.members) {
		return
	}
	obj.members = append(obj.members[:idx], obj.members[idx+1:]...)
	obj.modified = true
}

func addMember(obj *jNode, key string, val *jNode) {
	obj.members = append(obj.members, jMember{key: key, val: val})
	obj.modified = true
}

type desiredHook struct {
	event      string
	hasMatcher bool
	matcher    string
	command    string
}

type hooksSpec struct {
	rel             string
	client          string
	corruptReason   string
	malformedReason string
	createReason    string
	missingReason   string
	modifiedReason  string
	removedReason   string
	removedEmpty    string
	preserveReason  string
	desired         []desiredHook
	exes            []string
}

func claudeHooksSpec(hp hookPaths) hooksSpec {
	return hooksSpec{
		rel:             ClaudeSettingsRel,
		client:          "claude",
		corruptReason:   "claude_settings_json_corrupt",
		malformedReason: "claude_settings_hooks_malformed",
		createReason:    "claude_settings_managed_hooks_created",
		missingReason:   "claude_settings_managed_hooks_missing",
		modifiedReason:  "claude_settings_controlled_hooks_modified",
		removedReason:   "claude_settings_controlled_hooks_removed",
		removedEmpty:    "claude_settings_removed_empty",
		preserveReason:  "claude_settings_no_controlled_hooks_preserved",
		exes:            []string{"<trusted-xzhi>", hp.xzhi},
		desired: []desiredHook{
			{
				event:      "PostToolUse",
				hasMatcher: true,
				matcher:    "Edit|Write|MultiEdit",
				command:    hp.postToolCommand("claude"),
			},
			{
				event:      "Stop",
				hasMatcher: false,
				command:    hp.stopCommand("claude"),
			},
		},
	}
}

func codexHooksSpec(hp hookPaths) hooksSpec {
	return hooksSpec{
		rel:             CodexHooksRel,
		client:          "codex",
		corruptReason:   "codex_hooks_json_corrupt",
		malformedReason: "codex_hooks_malformed",
		createReason:    "codex_hooks_managed_hooks_created",
		missingReason:   "codex_hooks_managed_hooks_missing",
		modifiedReason:  "codex_hooks_controlled_hooks_modified",
		removedReason:   "codex_hooks_controlled_hooks_removed",
		removedEmpty:    "codex_hooks_removed_empty",
		preserveReason:  "codex_hooks_no_controlled_hooks_preserved",
		exes:            []string{"<trusted-xzhi>", hp.xzhi},
		desired: []desiredHook{
			{
				event:      "PostToolUse",
				hasMatcher: true,
				matcher:    "apply_patch",
				command:    hp.postToolCommand("codex"),
			},
			{
				event:      "Stop",
				hasMatcher: false,
				command:    hp.stopCommand("codex"),
			},
		},
	}
}

func tokenizeShellCommand(s string) []string {
	return tokenizeShellCommandForOS(s, runtime.GOOS)
}

func tokenizeShellCommandForOS(s, goos string) []string {
	isWin := goos == "windows"
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble, esc, has := false, false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if esc {
			cur.WriteByte(c)
			esc = false
			has = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			has = true
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				if isWin {
					if i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
						esc = true
					} else {
						cur.WriteByte(c)
					}
				} else {
					esc = true
				}
			default:
				cur.WriteByte(c)
			}
			has = true
			continue
		}
		switch c {
		case '\\':
			if isWin {
				cur.WriteByte(c)
			} else {
				esc = true
			}
			has = true
		case '\'':
			inSingle = true
			has = true
		case '"':
			inDouble = true
			has = true
		case ' ', '\t', '\n', '\r':
			if has {
				tokens = append(tokens, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteByte(c)
			has = true
		}
	}
	if has {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// isManagedCommand identifies Hook entries whose command is an xzhi command
// (or the xzhi check hook protocol) so manual/third-party hooks are preserved.
func isManagedCommand(cmd string, spec hooksSpec) bool {
	return isManagedCommandForOS(cmd, spec, runtime.GOOS)
}

func isManagedCommandForOS(cmd string, spec hooksSpec, goos string) bool {
	tokens := tokenizeShellCommandForOS(cmd, goos)
	if len(tokens) < 2 {
		return false
	}
	exe := tokens[0]
	if !isTrustedXzhiExeForOS(exe, spec, goos) {
		return false
	}
	if tokens[1] != "check" {
		return false
	}
	hasStage := false
	hasClient := false
	for _, t := range tokens[2:] {
		switch t {
		case "--stage=post-tool", "--stage=stop":
			hasStage = true
		case "--client=" + spec.client:
			hasClient = true
		}
	}
	return hasStage && hasClient
}

// isTrustedXzhiExe matches only the controlled xzhi executable identities:
// the placeholder, basenames `xzhi` / `xzhi.exe` / `xzhi-launcher` /
// `xzhi-launcher.exe`, or the exact configured trusted binary paths. It never
// matches arbitrary path substrings.
func isTrustedXzhiExe(exe string, spec hooksSpec) bool {
	return isTrustedXzhiExeForOS(exe, spec, runtime.GOOS)
}

func isTrustedXzhiExeForOS(exe string, spec hooksSpec, goos string) bool {
	if exe == "<trusted-xzhi>" {
		return true
	}
	if goos == "windows" {
		norm := strings.ReplaceAll(exe, `\`, "/")
		if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
			norm = norm[idx+1:]
		}
		switch strings.ToLower(norm) {
		case "xzhi", "xzhi.exe", "xzhi-launcher", "xzhi-launcher.exe":
			return true
		}
		wantNorm := strings.ReplaceAll(exe, "/", `\`)
		for _, e := range spec.exes {
			if e != "" && strings.EqualFold(wantNorm, strings.ReplaceAll(e, "/", `\`)) {
				return true
			}
		}
		return false
	}
	base := filepath.Base(exe)
	if base == "xzhi" || base == "xzhi.exe" || base == "xzhi-launcher" || base == "xzhi-launcher.exe" {
		return true
	}
	for _, e := range spec.exes {
		if e != "" && exe == e {
			return true
		}
	}
	return false
}

// validateHooksStructure returns the hooks object (nil when absent) or a
// malformed reason when one of the managed events has an unexpected shape.
func validateHooksStructure(root *jNode, spec hooksSpec) (*jNode, string) {
	hooksIdx := findMember(root, "hooks")
	if hooksIdx < 0 {
		return nil, ""
	}
	hooksVal := root.members[hooksIdx].val
	if hooksVal.kind != jObject {
		return nil, spec.malformedReason
	}
	for _, d := range spec.desired {
		evIdx := findMember(hooksVal, d.event)
		if evIdx < 0 {
			continue
		}
		evVal := hooksVal.members[evIdx].val
		if evVal.kind != jArray {
			return nil, spec.malformedReason
		}
		for _, group := range evVal.elems {
			if group.kind != jObject {
				return nil, spec.malformedReason
			}
			if mi := findMember(group, "matcher"); mi >= 0 && group.members[mi].val.kind != jString {
				return nil, spec.malformedReason
			}
			hi := findMember(group, "hooks")
			if hi < 0 {
				return nil, spec.malformedReason
			}
			hooksArr := group.members[hi].val
			if hooksArr.kind != jArray {
				return nil, spec.malformedReason
			}
			for _, entry := range hooksArr.elems {
				if entry.kind != jObject {
					return nil, spec.malformedReason
				}
				if ci := findMember(entry, "command"); ci >= 0 && entry.members[ci].val.kind != jString {
					return nil, spec.malformedReason
				}
			}
		}
	}
	return hooksVal, ""
}

type managedOccurrence struct {
	event      string
	matcher    string
	hasMatcher bool
	command    string
	entry      *jNode
}

func collectManagedOccurrences(hooksVal *jNode, spec hooksSpec) []managedOccurrence {
	if hooksVal == nil {
		return nil
	}
	var out []managedOccurrence
	for _, d := range spec.desired {
		evIdx := findMember(hooksVal, d.event)
		if evIdx < 0 {
			continue
		}
		evVal := hooksVal.members[evIdx].val
		for _, group := range evVal.elems {
			matcher := ""
			hasMatcher := false
			if mi := findMember(group, "matcher"); mi >= 0 {
				if s, ok := group.members[mi].val.strValue(); ok {
					matcher = s
					hasMatcher = true
				}
			}
			hi := findMember(group, "hooks")
			if hi < 0 {
				continue
			}
			hooksArr := group.members[hi].val
			if hooksArr.kind != jArray {
				continue
			}
			for _, entry := range hooksArr.elems {
				ci := findMember(entry, "command")
				if ci < 0 {
					continue
				}
				cmd, ok := entry.members[ci].val.strValue()
				if !ok || !isManagedCommand(cmd, spec) {
					continue
				}
				out = append(out, managedOccurrence{
					event:      d.event,
					matcher:    matcher,
					hasMatcher: hasMatcher,
					command:    cmd,
					entry:      entry,
				})
			}
		}
	}
	return out
}

func entryMatchesDesired(entry *jNode, command string) bool {
	if entry == nil || entry.kind != jObject || len(entry.members) != 2 {
		return false
	}
	ti := findMember(entry, "type")
	ci := findMember(entry, "command")
	if ti < 0 || ci < 0 {
		return false
	}
	typ, ok1 := entry.members[ti].val.strValue()
	cmd, ok2 := entry.members[ci].val.strValue()
	return ok1 && ok2 && typ == "command" && cmd == command
}

func analyzeHooks(root *jNode, spec hooksSpec, hooksVal *jNode) string {
	if hooksVal == nil {
		return "none"
	}
	occs := collectManagedOccurrences(hooksVal, spec)
	if len(occs) == 0 {
		return "none"
	}
	for _, d := range spec.desired {
		var matches []managedOccurrence
		for _, o := range occs {
			if o.event == d.event {
				matches = append(matches, o)
			}
		}
		if len(matches) != 1 {
			return "mismatch"
		}
		o := matches[0]
		if o.command != d.command {
			return "mismatch"
		}
		if o.hasMatcher != d.hasMatcher || (d.hasMatcher && o.matcher != d.matcher) {
			return "mismatch"
		}
		if !entryMatchesDesired(o.entry, d.command) {
			return "mismatch"
		}
	}
	return "consistent"
}

func buildDesiredGroup(d desiredHook) *jNode {
	entry := newJObject(
		jm("type", newJString("command")),
		jm("command", newJString(d.command)),
	)
	hooksArr := newJArray(entry)
	if d.hasMatcher {
		return newJObject(
			jm("matcher", newJString(d.matcher)),
			jm("hooks", hooksArr),
		)
	}
	return newJObject(jm("hooks", hooksArr))
}

func buildFreshHooksRoot(spec hooksSpec) *jNode {
	hooksObj := newJObject()
	for _, d := range spec.desired {
		arr := newJArray(buildDesiredGroup(d))
		addMember(hooksObj, d.event, arr)
	}
	root := newJObject()
	addMember(root, "hooks", hooksObj)
	return root
}

func insertDesiredHooks(root *jNode, spec hooksSpec, hooksVal *jNode) *jNode {
	if hooksVal == nil {
		hooksVal = newJObject()
		addMember(root, "hooks", hooksVal)
	}
	root.modified = true
	for _, d := range spec.desired {
		evIdx := findMember(hooksVal, d.event)
		var arr *jNode
		if evIdx < 0 {
			arr = newJArray()
			addMember(hooksVal, d.event, arr)
		} else {
			arr = hooksVal.members[evIdx].val
		}
		arr.elems = append(arr.elems, buildDesiredGroup(d))
		arr.modified = true
		hooksVal.modified = true
	}
	return hooksVal
}

func removeManagedHooks(root *jNode, spec hooksSpec, hooksVal *jNode) (removed bool, rootEmpty bool) {
	if hooksVal == nil {
		return false, false
	}
	for _, d := range spec.desired {
		evIdx := findMember(hooksVal, d.event)
		if evIdx < 0 {
			continue
		}
		evVal := hooksVal.members[evIdx].val
		if evVal.kind != jArray {
			continue
		}
		var newGroups []*jNode
		eventChanged := false
		for _, group := range evVal.elems {
			hi := findMember(group, "hooks")
			if hi < 0 {
				newGroups = append(newGroups, group)
				continue
			}
			hooksArr := group.members[hi].val
			if hooksArr.kind != jArray {
				newGroups = append(newGroups, group)
				continue
			}
			var kept []*jNode
			removedEntry := false
			for _, entry := range hooksArr.elems {
				ci := findMember(entry, "command")
				if ci >= 0 {
					if cmd, ok := entry.members[ci].val.strValue(); ok && isManagedCommand(cmd, spec) {
						removedEntry = true
						continue
					}
				}
				kept = append(kept, entry)
			}
			if removedEntry {
				removed = true
				eventChanged = true
				if len(kept) == 0 {
					continue
				}
				hooksArr.elems = kept
				hooksArr.modified = true
				group.modified = true
			}
			newGroups = append(newGroups, group)
		}
		if eventChanged {
			hooksVal.modified = true
			root.modified = true
			if len(newGroups) == 0 {
				removeMemberAt(hooksVal, findMember(hooksVal, d.event))
			} else {
				evVal.elems = newGroups
				evVal.modified = true
			}
		}
	}
	if hooksVal.modified && len(hooksVal.members) == 0 {
		removeMemberAt(root, findMember(root, "hooks"))
	}
	if len(root.members) == 0 {
		rootEmpty = true
	}
	return removed, rootEmpty
}

func (p *planner) planJSONHooks(spec hooksSpec) (filePlan, error) {
	plan := filePlan{rel: spec.rel, mode: DefaultConfigPerm}
	ins, err := p.inspectTarget(spec.rel, MaxJSONSettingsRead)
	if err != nil {
		return plan, fmt.Errorf("read_%s_failed", spec.client)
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

	if p.mode == ModeUninstall {
		if !ins.exists {
			plan.action = ActionAbsent
			plan.reason = spec.client + "_hooks_file_absent"
			return plan, nil
		}
		root, err := parseJSONObject(ins.content)
		if err != nil {
			plan.action = ActionConflict
			plan.reason = spec.corruptReason
			return plan, nil
		}
		hooksVal, malformed := validateHooksStructure(root, spec)
		if malformed != "" {
			plan.action = ActionConflict
			plan.reason = malformed
			return plan, nil
		}
		removed, rootEmpty := removeManagedHooks(root, spec, hooksVal)
		if !removed {
			plan.action = ActionPreserve
			plan.reason = spec.preserveReason
			return plan, nil
		}
		if rootEmpty {
			plan.action = ActionRemove
			plan.reason = spec.removedEmpty
			plan.delete = true
			return plan, nil
		}
		out := emitJSONRoot(root)
		plan.action = ActionUpdate
		plan.reason = spec.removedReason
		plan.write = true
		plan.newContent = []byte(out)
		plan.preview = out
		return plan, nil
	}

	if !ins.exists {
		root := buildFreshHooksRoot(spec)
		out := emitJSONRoot(root)
		plan.action = ActionCreate
		plan.reason = spec.createReason
		plan.write = true
		plan.newContent = []byte(out)
		plan.preview = out
		return plan, nil
	}
	root, err := parseJSONObject(ins.content)
	if err != nil {
		plan.action = ActionConflict
		plan.reason = spec.corruptReason
		return plan, nil
	}
	hooksVal, malformed := validateHooksStructure(root, spec)
	if malformed != "" {
		plan.action = ActionConflict
		plan.reason = malformed
		return plan, nil
	}
	switch analyzeHooks(root, spec, hooksVal) {
	case "consistent":
		plan.action = ActionUnchanged
		plan.reason = spec.client + "_controlled_hooks_up_to_date"
		return plan, nil
	case "none":
		hooksVal = insertDesiredHooks(root, spec, hooksVal)
		_ = hooksVal
		out := emitJSONRoot(root)
		plan.action = ActionUpdate
		plan.reason = spec.missingReason
		plan.write = true
		plan.newContent = []byte(out)
		plan.preview = out
		return plan, nil
	default:
		plan.action = ActionConflict
		plan.reason = spec.modifiedReason
		return plan, nil
	}
}
