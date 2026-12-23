package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// MaxYAMLConfigBytes bounds .xiezhi/config.yaml input size.
	MaxYAMLConfigBytes = 64 << 10 // 64 KiB
	// MaxYAMLConfigDepth bounds mapping/sequence nesting depth.
	MaxYAMLConfigDepth = 16
)

var (
	ErrYAMLTooLarge       = errors.New("yaml_too_large")
	ErrYAMLInvalidUTF8    = errors.New("yaml_invalid_utf8")
	ErrYAMLIndentTab      = errors.New("yaml_tab_indentation_not_allowed")
	ErrYAMLIndent         = errors.New("yaml_invalid_indentation")
	ErrYAMLDuplicateKey   = errors.New("yaml_duplicate_key")
	ErrYAMLAnchorAlias    = errors.New("yaml_anchor_alias_or_merge_key_not_allowed")
	ErrYAMLDepthExceeded  = errors.New("yaml_depth_exceeded")
	ErrYAMLSyntax         = errors.New("yaml_syntax_error")
	ErrYAMLUnsupported    = errors.New("yaml_unsupported_construct")
	ErrYAMLNullNotAllowed = errors.New("yaml_null_not_allowed")
)

// ParseYAML parses the strictly bounded YAML subset used by .xiezhi/config.yaml.
// It rejects duplicate keys, anchors/aliases/merge keys, tab indentation, invalid UTF-8,
// inputs over 64 KiB, nesting deeper than 16, unknown fields, and schema_version != 1.
func ParseYAML(r io.Reader) (Config, error) {
	data, err := readBoundedYAML(r)
	if err != nil {
		return Config{}, invalidYAMLError(err)
	}
	return ParseYAMLBytes(data)
}

// ParseYAMLBytes is the []byte variant of ParseYAML.
func ParseYAMLBytes(data []byte) (Config, error) {
	if len(data) > MaxYAMLConfigBytes {
		return Config{}, invalidYAMLError(ErrYAMLTooLarge)
	}
	if !utf8.Valid(data) {
		return Config{}, invalidYAMLError(ErrYAMLInvalidUTF8)
	}
	lines, err := preprocessYAML(data)
	if err != nil {
		return Config{}, invalidYAMLError(err)
	}
	root, err := parseYAMLRoot(lines)
	if err != nil {
		return Config{}, invalidYAMLError(err)
	}
	if root.kind != yamlMapping {
		return Config{}, invalidYAMLError(ErrYAMLSyntax)
	}
	var buf bytes.Buffer
	if err := yamlNodeToJSON(root, &buf); err != nil {
		return Config{}, invalidYAMLError(err)
	}
	cfg, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func invalidYAMLError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("invalid_yaml_config: %w", err)
}

func readBoundedYAML(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, ErrYAMLSyntax
	}
	lr := io.LimitReader(r, MaxYAMLConfigBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, ErrYAMLSyntax
	}
	if len(data) > MaxYAMLConfigBytes {
		return nil, ErrYAMLTooLarge
	}
	return data, nil
}

type yamlLine struct {
	indent int
	text   string
	line   int
}

type yamlKind int

const (
	yamlScalar yamlKind = iota
	yamlMapping
	yamlSequence
)

type yamlScalarKind int

const (
	yamlString yamlScalarKind = iota
	yamlInt
	yamlBool
)

type yamlMapEntry struct {
	key   string
	value *yamlNode
}

type yamlNode struct {
	kind       yamlKind
	line       int
	scalarKind yamlScalarKind
	str        string
	intVal     int64
	boolVal    bool
	entries    []yamlMapEntry
	seq        []*yamlNode
}

func preprocessYAML(data []byte) ([]yamlLine, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, ErrYAMLSyntax
	}
	rawLines := strings.Split(string(data), "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for i, raw := range rawLines {
		raw = strings.TrimSuffix(raw, "\r")
		indent := 0
		hasTab := false
		for indent < len(raw) && (raw[indent] == ' ' || raw[indent] == '\t') {
			if raw[indent] == '\t' {
				hasTab = true
			}
			indent++
		}
		if hasTab {
			return nil, ErrYAMLIndentTab
		}
		content := raw[indent:]
		if strings.TrimSpace(content) == "" {
			continue
		}
		stripped, err := stripYAMLComment(content)
		if err != nil {
			return nil, err
		}
		stripped = strings.TrimRight(stripped, " \t")
		if strings.TrimSpace(stripped) == "" {
			continue
		}
		lines = append(lines, yamlLine{indent: indent, text: stripped, line: i + 1})
	}
	return lines, nil
}

func stripYAMLComment(s string) (string, error) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			if isYAMLQuoteStart(s, i) {
				inDouble = true
			}
		case '\'':
			if isYAMLQuoteStart(s, i) {
				inSingle = true
			}
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " \t"), nil
			}
		}
	}
	return s, nil
}

// isYAMLQuoteStart reports whether a quote at index i can open a quoted scalar instead
// of being a literal apostrophe/quote inside a plain scalar (e.g. "name: don't").
func isYAMLQuoteStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	switch s[i-1] {
	case ' ', '\t', ':', ',', '[', '{':
		return true
	default:
		return false
	}
}

type yamlParser struct {
	lines []yamlLine
	pos   int
}

func parseYAMLRoot(lines []yamlLine) (*yamlNode, error) {
	if len(lines) == 0 {
		return nil, ErrYAMLSyntax
	}
	if lines[0].indent != 0 {
		return nil, ErrYAMLIndent
	}
	p := &yamlParser{lines: lines}
	node, err := p.parseBlock(0, 1)
	if err != nil {
		return nil, err
	}
	if p.pos != len(lines) {
		return nil, ErrYAMLIndent
	}
	return node, nil
}

func (p *yamlParser) parseBlock(indent, depth int) (*yamlNode, error) {
	if depth > MaxYAMLConfigDepth {
		return nil, ErrYAMLDepthExceeded
	}
	if p.pos >= len(p.lines) {
		return nil, ErrYAMLSyntax
	}
	cur := p.lines[p.pos]
	if cur.indent != indent {
		return nil, ErrYAMLIndent
	}
	if isYAMLSequenceLine(cur.text) {
		return p.parseSequence(indent, depth)
	}
	_, _, has, err := splitYAMLMappingEntry(cur.text)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, ErrYAMLSyntax
	}
	return p.parseMapping(indent, depth)
}

func isYAMLSequenceLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *yamlParser) parseMapping(indent, depth int) (*yamlNode, error) {
	node := &yamlNode{kind: yamlMapping, line: p.lines[p.pos].line}
	seen := make(map[string]struct{})
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, ErrYAMLIndent
		}
		if isYAMLSequenceLine(line.text) {
			return nil, ErrYAMLIndent
		}
		key, rawVal, has, err := splitYAMLMappingEntry(line.text)
		if err != nil {
			return nil, err
		}
		if !has {
			return nil, ErrYAMLSyntax
		}
		p.pos++
		if err := p.addMappingEntry(node, seen, key, rawVal, line, indent, depth); err != nil {
			return nil, err
		}
	}
	return node, nil
}

func (p *yamlParser) parseSequence(indent, depth int) (*yamlNode, error) {
	node := &yamlNode{kind: yamlSequence, line: p.lines[p.pos].line}
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return nil, ErrYAMLIndent
		}
		if !isYAMLSequenceLine(line.text) {
			return nil, ErrYAMLSyntax
		}
		spacesAfterDash := 0
		for 1+spacesAfterDash < len(line.text) && line.text[1+spacesAfterDash] == ' ' {
			spacesAfterDash++
		}
		afterDash := strings.TrimLeft(line.text[1:], " ")
		p.pos++
		if afterDash == "" {
			if p.pos >= len(p.lines) {
				return nil, ErrYAMLSyntax
			}
			next := p.lines[p.pos]
			if next.indent <= indent {
				return nil, ErrYAMLSyntax
			}
			item, err := p.parseBlock(next.indent, depth+1)
			if err != nil {
				return nil, err
			}
			node.seq = append(node.seq, item)
			continue
		}

		key, rawVal, has, err := splitYAMLMappingEntry(afterDash)
		if err != nil {
			return nil, err
		}
		if has {
			if depth+1 > MaxYAMLConfigDepth {
				return nil, ErrYAMLDepthExceeded
			}
			contentIndent := indent + 1 + spacesAfterDash
			itemNode := &yamlNode{kind: yamlMapping, line: line.line}
			seen := make(map[string]struct{})
			firstLine := yamlLine{indent: contentIndent, text: afterDash, line: line.line}
			if err := p.addMappingEntry(itemNode, seen, key, rawVal, firstLine, contentIndent, depth+1); err != nil {
				return nil, err
			}
			for p.pos < len(p.lines) {
				nextLine := p.lines[p.pos]
				if nextLine.indent < contentIndent {
					break
				}
				if nextLine.indent > contentIndent {
					return nil, ErrYAMLIndent
				}
				if isYAMLSequenceLine(nextLine.text) {
					return nil, ErrYAMLIndent
				}
				nextKey, nextVal, nextHas, splitErr := splitYAMLMappingEntry(nextLine.text)
				if splitErr != nil {
					return nil, splitErr
				}
				if !nextHas {
					return nil, ErrYAMLSyntax
				}
				p.pos++
				if err := p.addMappingEntry(itemNode, seen, nextKey, nextVal, nextLine, contentIndent, depth+1); err != nil {
					return nil, err
				}
			}
			node.seq = append(node.seq, itemNode)
			continue
		}

		item, err := parseYAMLValueToken(afterDash, line.line, depth)
		if err != nil {
			return nil, err
		}
		if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
			return nil, ErrYAMLIndent
		}
		node.seq = append(node.seq, item)
	}
	return node, nil
}

func (p *yamlParser) addMappingEntry(node *yamlNode, seen map[string]struct{}, key, rawVal string, line yamlLine, ownIndent, depth int) error {
	if err := validateYAMLKey(key); err != nil {
		return err
	}
	if _, dup := seen[key]; dup {
		return ErrYAMLDuplicateKey
	}
	seen[key] = struct{}{}

	var val *yamlNode
	if rawVal == "" {
		if p.pos >= len(p.lines) {
			return ErrYAMLSyntax
		}
		next := p.lines[p.pos]
		if next.indent <= ownIndent {
			return ErrYAMLSyntax
		}
		child, err := p.parseBlock(next.indent, depth+1)
		if err != nil {
			return err
		}
		val = child
	} else {
		child, err := parseYAMLValueToken(rawVal, line.line, depth)
		if err != nil {
			return err
		}
		val = child
	}
	node.entries = append(node.entries, yamlMapEntry{key: key, value: val})
	return nil
}

func validateYAMLKey(key string) error {
	if key == "" {
		return ErrYAMLSyntax
	}
	if key == "<<" || strings.HasPrefix(key, "<<") || strings.HasPrefix(key, "&") || strings.HasPrefix(key, "*") {
		return ErrYAMLAnchorAlias
	}
	if strings.HasPrefix(key, "!") || strings.HasPrefix(key, "?") ||
		strings.HasPrefix(key, "[") || strings.HasPrefix(key, "{") ||
		strings.HasPrefix(key, "]") || strings.HasPrefix(key, "}") ||
		strings.HasPrefix(key, ",") {
		return ErrYAMLUnsupported
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 {
			return ErrYAMLSyntax
		}
	}
	return nil
}

func splitYAMLMappingEntry(text string) (key, rawVal string, has bool, err error) {
	if text == "" {
		return "", "", false, nil
	}
	if strings.HasPrefix(text, "&") || strings.HasPrefix(text, "*") {
		return "", "", false, ErrYAMLAnchorAlias
	}
	if strings.HasPrefix(text, "?") || strings.HasPrefix(text, "!") {
		return "", "", false, ErrYAMLUnsupported
	}
	if text[0] == '"' || text[0] == '\'' {
		keyStr, end, qErr := parseYAMLQuotedScalar(text, 0)
		if qErr != nil {
			return "", "", false, qErr
		}
		i := end
		for i < len(text) && text[i] == ' ' {
			i++
		}
		if i >= len(text) || text[i] != ':' {
			return "", "", false, nil
		}
		if i+1 < len(text) && text[i+1] != ' ' && text[i+1] != '\t' {
			return "", "", false, nil
		}
		val := ""
		if i+1 < len(text) {
			val = strings.TrimLeft(text[i+1:], " \t")
		}
		return keyStr, val, true, nil
	}
	colon := -1
	for i := 0; i < len(text); i++ {
		if text[i] != ':' {
			continue
		}
		if i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' {
			colon = i
			break
		}
	}
	if colon < 0 {
		return "", "", false, nil
	}
	key = strings.TrimRight(text[:colon], " ")
	if key == "" {
		return "", "", false, ErrYAMLSyntax
	}
	val := strings.TrimLeft(text[colon+1:], " \t")
	return key, val, true, nil
}

func parseYAMLValueToken(raw string, lineNo, parentDepth int) (*yamlNode, error) {
	if raw == "" {
		return nil, ErrYAMLSyntax
	}
	if strings.HasPrefix(raw, "&") || strings.HasPrefix(raw, "*") {
		return nil, ErrYAMLAnchorAlias
	}
	if strings.HasPrefix(raw, "<<") {
		return nil, ErrYAMLAnchorAlias
	}
	if strings.HasPrefix(raw, "!") || strings.HasPrefix(raw, "?") ||
		strings.HasPrefix(raw, "|") || strings.HasPrefix(raw, ">") {
		return nil, ErrYAMLUnsupported
	}
	if strings.HasPrefix(raw, "{") {
		return nil, ErrYAMLUnsupported
	}
	if raw[0] == '"' || raw[0] == '\'' {
		str, end, err := parseYAMLQuotedScalar(raw, 0)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(raw[end:]) != "" {
			return nil, ErrYAMLSyntax
		}
		return &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlString, str: str}, nil
	}
	if raw[0] == '[' {
		if parentDepth+1 > MaxYAMLConfigDepth {
			return nil, ErrYAMLDepthExceeded
		}
		return parseYAMLFlowSequence(raw, lineNo)
	}
	if isYAMLSequenceLine(raw) {
		return nil, ErrYAMLSyntax
	}
	return parseYAMLBareScalar(raw, lineNo)
}

func parseYAMLQuotedScalar(s string, start int) (string, int, error) {
	if start >= len(s) {
		return "", start, ErrYAMLSyntax
	}
	quote := s[start]
	var out strings.Builder
	i := start + 1
	if quote == '\'' {
		for i < len(s) {
			c := s[i]
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					out.WriteByte('\'')
					i += 2
					continue
				}
				return out.String(), i + 1, nil
			}
			if c < 0x20 && c != '\t' {
				return "", i, ErrYAMLSyntax
			}
			out.WriteByte(c)
			i++
		}
		return "", i, ErrYAMLSyntax
	}
	if quote != '"' {
		return "", start, ErrYAMLSyntax
	}
	for i < len(s) {
		c := s[i]
		if c == '"' {
			return out.String(), i + 1, nil
		}
		if c == '\\' {
			if i+1 >= len(s) {
				return "", i, ErrYAMLSyntax
			}
			i++
			esc := s[i]
			switch esc {
			case '"':
				out.WriteByte('"')
				i++
			case '\\':
				out.WriteByte('\\')
				i++
			case '/':
				out.WriteByte('/')
				i++
			case 'n':
				out.WriteByte('\n')
				i++
			case 'r':
				out.WriteByte('\r')
				i++
			case 't':
				out.WriteByte('\t')
				i++
			case 'b':
				out.WriteByte('\b')
				i++
			case 'f':
				out.WriteByte('\f')
				i++
			case 'u':
				r, next, err := parseYAMLHexRune(s, i+1, 4)
				if err != nil {
					return "", i, err
				}
				i = next
				if utf16.IsSurrogate(r) {
					if r >= 0xDC00 && r <= 0xDFFF {
						return "", i, ErrYAMLSyntax
					}
					if i+1 >= len(s) || s[i] != '\\' || s[i+1] != 'u' {
						return "", i, ErrYAMLSyntax
					}
					low, nextLow, lowErr := parseYAMLHexRune(s, i+2, 4)
					if lowErr != nil || low < 0xDC00 || low > 0xDFFF {
						return "", i, ErrYAMLSyntax
					}
					r = utf16.DecodeRune(r, low)
					i = nextLow
				}
				if !utf8.ValidRune(r) {
					return "", i, ErrYAMLSyntax
				}
				if r == 0 || r == 0x7f {
					return "", i, ErrYAMLSyntax
				}
				out.WriteRune(r)
			case 'U':
				r, next, err := parseYAMLHexRune(s, i+1, 8)
				if err != nil || !utf8.ValidRune(r) {
					return "", i, ErrYAMLSyntax
				}
				if r == 0 || r == 0x7f {
					return "", i, ErrYAMLSyntax
				}
				out.WriteRune(r)
				i = next
			default:
				return "", i, ErrYAMLSyntax
			}
			continue
		}
		if c < 0x20 && c != '\t' {
			return "", i, ErrYAMLSyntax
		}
		out.WriteByte(c)
		i++
	}
	return "", i, ErrYAMLSyntax
}

func parseYAMLHexRune(s string, start, width int) (rune, int, error) {
	if start+width > len(s) {
		return 0, start, ErrYAMLSyntax
	}
	v, err := strconv.ParseUint(s[start:start+width], 16, 32)
	if err != nil {
		return 0, start, ErrYAMLSyntax
	}
	return rune(v), start + width, nil
}

func parseYAMLFlowSequence(raw string, lineNo int) (*yamlNode, error) {
	node := &yamlNode{kind: yamlSequence, line: lineNo}
	i := 1
	skipSpaces := func() {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
	}
	skipSpaces()
	if i < len(raw) && raw[i] == ']' {
		i++
		if strings.TrimSpace(raw[i:]) != "" {
			return nil, ErrYAMLSyntax
		}
		return node, nil
	}
	for {
		skipSpaces()
		if i >= len(raw) {
			return nil, ErrYAMLSyntax
		}
		if raw[i] == ',' || raw[i] == ']' {
			return nil, ErrYAMLSyntax
		}
		var item *yamlNode
		if raw[i] == '"' || raw[i] == '\'' {
			str, next, err := parseYAMLQuotedScalar(raw, i)
			if err != nil {
				return nil, err
			}
			item = &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlString, str: str}
			i = next
		} else {
			switch raw[i] {
			case '&', '*':
				return nil, ErrYAMLAnchorAlias
			case '[', '{', '}', '!', '?', '|', '>':
				return nil, ErrYAMLUnsupported
			}
			start := i
			for i < len(raw) && raw[i] != ',' && raw[i] != ']' {
				i++
			}
			token := strings.TrimSpace(raw[start:i])
			if token == "" {
				return nil, ErrYAMLSyntax
			}
			scalar, err := parseYAMLBareScalar(token, lineNo)
			if err != nil {
				return nil, err
			}
			item = scalar
		}
		node.seq = append(node.seq, item)
		skipSpaces()
		if i >= len(raw) {
			return nil, ErrYAMLSyntax
		}
		switch raw[i] {
		case ',':
			i++
			skipSpaces()
			if i < len(raw) && raw[i] == ']' {
				return nil, ErrYAMLSyntax
			}
		case ']':
			i++
			if strings.TrimSpace(raw[i:]) != "" {
				return nil, ErrYAMLSyntax
			}
			return node, nil
		default:
			return nil, ErrYAMLSyntax
		}
	}
}

func parseYAMLBareScalar(raw string, lineNo int) (*yamlNode, error) {
	if raw == "" {
		return nil, ErrYAMLSyntax
	}
	for _, tok := range strings.Fields(raw) {
		if tok == "<<" || strings.HasPrefix(tok, "&") || strings.HasPrefix(tok, "*") {
			return nil, ErrYAMLAnchorAlias
		}
	}
	if strings.Contains(raw, ": ") || strings.HasSuffix(raw, ":") {
		return nil, ErrYAMLSyntax
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 {
			return nil, ErrYAMLSyntax
		}
	}
	if raw == "null" || raw == "~" || raw == "Null" || raw == "NULL" {
		return nil, ErrYAMLNullNotAllowed
	}
	if raw == "true" {
		return &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlBool, boolVal: true}, nil
	}
	if raw == "false" {
		return &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlBool, boolVal: false}, nil
	}
	if isYAMLIntegerToken(raw) {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, ErrYAMLSyntax
		}
		return &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlInt, intVal: v}, nil
	}
	return &yamlNode{kind: yamlScalar, line: lineNo, scalarKind: yamlString, str: raw}, nil
}

func isYAMLIntegerToken(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func yamlNodeToJSON(node *yamlNode, buf *bytes.Buffer) error {
	if node == nil {
		return ErrYAMLSyntax
	}
	switch node.kind {
	case yamlMapping:
		buf.WriteByte('{')
		for i, e := range node.entries {
			if i > 0 {
				buf.WriteByte(',')
			}
			keyJSON, err := json.Marshal(e.key)
			if err != nil {
				return ErrYAMLSyntax
			}
			buf.Write(keyJSON)
			buf.WriteByte(':')
			if err := yamlNodeToJSON(e.value, buf); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case yamlSequence:
		buf.WriteByte('[')
		for i, item := range node.seq {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := yamlNodeToJSON(item, buf); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case yamlScalar:
		switch node.scalarKind {
		case yamlString:
			b, err := json.Marshal(node.str)
			if err != nil {
				return ErrYAMLSyntax
			}
			buf.Write(b)
		case yamlInt:
			buf.WriteString(strconv.FormatInt(node.intVal, 10))
		case yamlBool:
			if node.boolVal {
				buf.WriteString("true")
			} else {
				buf.WriteString("false")
			}
		default:
			return ErrYAMLSyntax
		}
		return nil
	default:
		return ErrYAMLSyntax
	}
}
