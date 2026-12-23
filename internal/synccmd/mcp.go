package synccmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"xiezhi/internal/strictjson"
)

const (
	mcpCatalogSourceRel = "mcp/catalog.json"

	codexMCPBegin      = "# xzhi:mcp:begin"
	codexMCPEnd        = "# xzhi:mcp:end"
	codexMCPMetaPrefix = "# xzhi:mcp:meta "
	codexMCPAnyPrefix  = "# xzhi:mcp:"
)

type mcpCatalogWire struct {
	SchemaVersion *int            `json:"schema_version"`
	Servers       *[]mcpServerDef `json:"servers"`
}

type mcpServerDef struct {
	ID          *string            `json:"id"`
	ReadOnly    *bool              `json:"read_only"`
	Transport   *string            `json:"transport"`
	Description *string            `json:"description,omitempty"`
	Command     *string            `json:"command,omitempty"`
	Args        *[]string          `json:"args,omitempty"`
	URL         *string            `json:"url,omitempty"`
	Headers     *map[string]string `json:"headers,omitempty"`
	Env         *map[string]string `json:"env,omitempty"`
	Clients     *[]string          `json:"clients,omitempty"`
}

type loadedMCPServer struct {
	id        string
	transport string
	command   string
	args      []string
	url       string
	headers   map[string]string
	env       map[string]string
	clients   map[string]bool
}

func (s loadedMCPServer) hasClient(c string) bool { return s.clients[c] }

func loadMCPCatalog(sourceRoot *os.Root, mf loadedManifest) ([]loadedMCPServer, string) {
	ins, err := inspectTarget(sourceRoot, mcpCatalogSourceRel, MaxMCPJSONBytes)
	if err != nil {
		return nil, "mcp_catalog_read_failed"
	}
	if ins.conflict != "" {
		return nil, "mcp_catalog_" + ins.conflict
	}
	if !ins.exists {
		return nil, ""
	}
	if !mf.hasFile(mcpCatalogSourceRel) {
		return nil, "mcp_catalog_not_in_manifest"
	}

	var wire mcpCatalogWire
	if err := strictjson.UnmarshalStrict(ins.content, strictjson.Options{
		MaxBytes: MaxMCPJSONBytes, MaxDepth: 12, MaxElements: 20000,
	}, &wire); err != nil {
		return nil, "mcp_catalog_invalid_json"
	}
	if wire.SchemaVersion == nil || *wire.SchemaVersion != SchemaVersion || wire.Servers == nil {
		return nil, "mcp_catalog_schema_invalid"
	}
	if len(*wire.Servers) > MaxMCPServers {
		return nil, "mcp_servers_limit_exceeded"
	}

	seen := map[string]bool{}
	var out []loadedMCPServer
	for _, raw := range *wire.Servers {
		sv, code := validateMCPServer(raw)
		if code != "" {
			return nil, code
		}
		if seen[sv.id] {
			return nil, "mcp_duplicate_server_id"
		}
		seen[sv.id] = true
		out = append(out, sv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, ""
}

func validateMCPServer(raw mcpServerDef) (loadedMCPServer, string) {
	if raw.ID == nil || !validSafeID(*raw.ID) {
		return loadedMCPServer{}, "mcp_server_id_invalid"
	}
	if raw.ReadOnly == nil || !*raw.ReadOnly {
		return loadedMCPServer{}, "mcp_non_readonly_rejected"
	}
	if raw.Transport == nil {
		return loadedMCPServer{}, "mcp_transport_invalid"
	}
	transport := *raw.Transport
	switch transport {
	case "stdio", "http", "sse", "streamable-http":
	default:
		return loadedMCPServer{}, "mcp_transport_invalid"
	}

	clients := map[string]bool{"claude": true, "codex": true}
	if raw.Clients != nil {
		if len(*raw.Clients) == 0 {
			return loadedMCPServer{}, "mcp_clients_invalid"
		}
		clients = map[string]bool{}
		for _, c := range *raw.Clients {
			if c != "claude" && c != "codex" {
				return loadedMCPServer{}, "mcp_clients_invalid"
			}
			if clients[c] {
				return loadedMCPServer{}, "mcp_clients_duplicate"
			}
			clients[c] = true
		}
	}

	sv := loadedMCPServer{
		id:        *raw.ID,
		transport: transport,
		clients:   clients,
	}

	if raw.Description != nil {
		if !utf8.ValidString(*raw.Description) || hasForbiddenControlChars(*raw.Description) {
			return loadedMCPServer{}, "mcp_description_invalid"
		}
		if looksLikeSecret(*raw.Description) || containsPersonalPath(*raw.Description) {
			return loadedMCPServer{}, "mcp_secret_or_personal_path_rejected"
		}
	}

	if transport == "stdio" {
		if raw.Command == nil || strings.TrimSpace(*raw.Command) == "" {
			return loadedMCPServer{}, "mcp_stdio_command_required"
		}
		if raw.URL != nil && *raw.URL != "" {
			return loadedMCPServer{}, "mcp_stdio_url_forbidden"
		}
		cmd := *raw.Command
		if hasControlOrNewline(cmd) || containsPersonalPath(cmd) || looksLikeSecret(cmd) {
			return loadedMCPServer{}, "mcp_command_rejected"
		}
		sv.command = cmd
		if raw.Args != nil {
			for _, a := range *raw.Args {
				if hasControlOrNewline(a) || containsPersonalPath(a) || looksLikeSecret(a) {
					return loadedMCPServer{}, "mcp_arg_rejected"
				}
			}
			// Reject flag-style literal secrets in args (e.g. --token=abc).
			for i := 0; i < len(*raw.Args); i++ {
				if hasLiteralSecretFlag(*raw.Args, i) {
					return loadedMCPServer{}, "mcp_plaintext_secret_rejected"
				}
			}
			sv.args = append([]string(nil), (*raw.Args)...)
		}
	} else {
		if raw.URL == nil || strings.TrimSpace(*raw.URL) == "" {
			return loadedMCPServer{}, "mcp_url_required"
		}
		if raw.Command != nil && *raw.Command != "" {
			return loadedMCPServer{}, "mcp_remote_command_forbidden"
		}
		uStr := *raw.URL
		if hasControlOrNewline(uStr) || containsPersonalPath(uStr) || looksLikeSecret(uStr) {
			return loadedMCPServer{}, "mcp_url_rejected"
		}
		if !isSafeMCPURL(uStr) {
			return loadedMCPServer{}, "mcp_url_invalid"
		}
		if hasSensitiveURLQuerySecret(uStr) {
			return loadedMCPServer{}, "mcp_plaintext_secret_rejected"
		}
		sv.url = uStr
	}

	if raw.Env != nil {
		sv.env = make(map[string]string, len(*raw.Env))
		for k, v := range *raw.Env {
			if !validEnvVarName(k) {
				return loadedMCPServer{}, "mcp_env_key_invalid"
			}
			if !isExactEnvPlaceholder(v) {
				return loadedMCPServer{}, "mcp_plaintext_secret_rejected"
			}
			sv.env[k] = v
		}
	}

	if raw.Headers != nil {
		sv.headers = make(map[string]string, len(*raw.Headers))
		for k, v := range *raw.Headers {
			if k == "" || hasControlOrNewline(k) || hasControlOrNewline(v) {
				return loadedMCPServer{}, "mcp_header_invalid"
			}
			if containsPersonalPath(v) || looksLikeSecret(v) {
				return loadedMCPServer{}, "mcp_plaintext_secret_rejected"
			}
			// Only allowlisted non-sensitive fixed headers may carry literal values;
			// all other headers (including custom names) must use ${ENV_VAR} placeholders.
			if isSensitiveHeaderName(k) || !isAllowlistedFixedHeader(k) {
				if !isSecretHeaderPlaceholder(v) {
					return loadedMCPServer{}, "mcp_plaintext_secret_rejected"
				}
			}
			sv.headers[k] = v
		}
	}

	return sv, ""
}

func hasControlOrNewline(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validEnvVarName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func isExactEnvPlaceholder(s string) bool {
	if !strings.HasPrefix(s, "${") || !strings.HasSuffix(s, "}") {
		return false
	}
	return validEnvVarName(s[2 : len(s)-1])
}

func isAllowlistedFixedHeader(k string) bool {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "content-type", "accept", "mcp-protocol-version", "user-agent", "accept-language", "cache-control":
		return true
	default:
		return false
	}
}

func isSensitiveHeaderName(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, kw := range []string{
		"authorization", "proxy-authorization", "token", "secret",
		"password", "passwd", "api-key", "apikey", "api_key", "cookie", "credential", "private-key", "auth",
	} {
		if strings.Contains(lk, kw) {
			return true
		}
	}
	return false
}

func normalizeSecretName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' {
			b.WriteByte('_')
			continue
		}
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				prev := s[i-1]
				prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
				prevUpper := prev >= 'A' && prev <= 'Z'
				nextLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
				if prevLowerOrDigit || (prevUpper && nextLower) {
					b.WriteByte('_')
				}
			}
			b.WriteByte(c + ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isSensitiveParamOrFlag(raw string) bool {
	norm := normalizeSecretName(raw)
	switch norm {
	case "token", "password", "passwd", "pwd", "passcode", "secret", "secret_key",
		"api_key", "apikey", "x_api_key", "access_key", "auth_token", "access_token",
		"client_secret", "private_key", "credential", "auth", "authorization",
		"key", "sig", "signature", "bearer", "session", "cookie":
		return true
	}
	for _, suffix := range []string{"_token", "_password", "_passwd", "_pwd", "_passcode", "_secret", "_secret_key", "_api_key", "_apikey", "_access_key", "_credential", "_auth", "_authorization", "_key", "_sig", "_signature"} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func hasSensitiveURLQuerySecret(raw string) bool {
	// Parse sanitized URL query parameters first.
	sanitized := replaceEnvPlaceholders(raw, "XZHI_ENV_PLACEHOLDER")
	if u, err := url.Parse(sanitized); err == nil && u.RawQuery != "" {
		// Split raw query on '&' and ';' to inspect exact unescaped/placeholder values.
		rawQuery := ""
		if qIdx := strings.IndexByte(raw, '?'); qIdx >= 0 {
			rawQuery = raw[qIdx+1:]
			if fIdx := strings.IndexByte(rawQuery, '#'); fIdx >= 0 {
				rawQuery = rawQuery[:fIdx]
			}
		}
		for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			if pair == "" {
				continue
			}
			k, v, hasEq := strings.Cut(pair, "=")
			if uk, err := url.QueryUnescape(k); err == nil {
				k = uk
			}
			if !isSensitiveParamOrFlag(k) {
				continue
			}
			if !hasEq || v == "" {
				return true
			}
			if uv, err := url.QueryUnescape(v); err == nil {
				v = uv
			}
			if !isExactEnvPlaceholder(strings.TrimSpace(v)) {
				return true
			}
		}
	}
	return false
}

func isSecretHeaderPlaceholder(v string) bool {
	trimmed := strings.TrimSpace(v)
	for _, prefix := range []string{"Bearer ", "bearer ", "Basic ", "basic ", "Token ", "token "} {
		if strings.HasPrefix(trimmed, prefix) {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
			break
		}
	}
	return isExactEnvPlaceholder(trimmed)
}

func hasLiteralSecretFlag(args []string, i int) bool {
	a := args[i]
	if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
		return false
	}
	flagPart, origVal, hasEq := strings.Cut(a, "=")
	flagName := strings.TrimLeft(flagPart, "-")
	if !isSensitiveParamOrFlag(flagName) {
		return false
	}
	if hasEq {
		return !isExactEnvPlaceholder(strings.TrimSpace(origVal))
	}
	if i+1 < len(args) {
		return !isExactEnvPlaceholder(strings.TrimSpace(args[i+1]))
	}
	return false
}

func looksLikeSecret(s string) bool {
	lower := strings.ToLower(s)
	// Hardcoded token prefixes.
	for _, prefix := range []string{
		"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "glpat-",
		"xoxb-", "xoxp-", "xoxa-", "akia", "asia", "aiza", "eyj",
	} {
		idx := 0
		for {
			pos := strings.Index(lower[idx:], prefix)
			if pos < 0 {
				break
			}
			abs := idx + pos
			// Check token boundary.
			if abs == 0 || !isIdentChar(lower[abs-1]) {
				rest := s[abs+len(prefix):]
				if len(rest) >= 8 && !strings.HasPrefix(s[abs:], "${") {
					return true
				}
			}
			idx = abs + len(prefix)
		}
	}
	if strings.Contains(s, "-----BEGIN ") {
		return true
	}
	if strings.Contains(lower, "bearer ") {
		idx := strings.Index(lower, "bearer ")
		rest := strings.TrimSpace(s[idx+len("bearer "):])
		if tok, _, _ := strings.Cut(rest, " "); tok != "" && !isExactEnvPlaceholder(tok) {
			return true
		}
	}
	for _, kw := range []string{"password=", "passwd=", "secret=", "token=", "api_key=", "api-key=", "x-api-key=", "x_api_key=", "access-key=", "access_key=", "apikey=", "auth="} {
		if idx := strings.Index(lower, kw); idx >= 0 {
			rest := s[idx+len(kw):]
			val, _, _ := strings.Cut(rest, "&")
			val, _, _ = strings.Cut(val, ";")
			val, _, _ = strings.Cut(val, " ")
			if val != "" && !isExactEnvPlaceholder(val) {
				return true
			}
		}
	}
	return false
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
}

func containsPersonalPath(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "/users/") ||
		strings.Contains(lower, "/home/") ||
		strings.Contains(lower, `c:\users\`) ||
		strings.Contains(lower, "c:/users/") ||
		strings.Contains(lower, "file://~") {
		return true
	}
	// Detect ~/ at start or after common delimiters (=, :, quotes, whitespace, etc.).
	for idx := 0; idx < len(s); {
		pos := strings.Index(s[idx:], "~/")
		if pos < 0 {
			break
		}
		abs := idx + pos
		if abs == 0 {
			return true
		}
		prev := s[abs-1]
		switch prev {
		case ' ', '\t', '\r', '\n', '=', ':', '"', '\'', '(', ',', ';', '[', '{', '<', '`', '|':
			return true
		}
		idx = abs + 2
	}
	return false
}

func isSafeMCPURL(raw string) bool {
	if isExactEnvPlaceholder(raw) {
		return true
	}
	// Replace ${ENV_VAR} placeholders temporarily to validate URL structure.
	sanitized := replaceEnvPlaceholders(raw, "placeholder")
	u, err := url.Parse(sanitized)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" {
		return false
	}
	if u.User != nil {
		return false
	}
	return true
}

func replaceEnvPlaceholders(s, repl string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "${") {
			if end := strings.IndexByte(s[i+2:], '}'); end >= 0 {
				name := s[i+2 : i+2+end]
				if validEnvVarName(name) {
					b.WriteString(repl)
					i = i + 2 + end + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func (p *planner) planMCP() ([]filePlan, []string, string) {
	var plans []filePlan
	var cleanupDirs []string

	if p.client.includesClaude() {
		var desired []loadedMCPServer
		if p.mode != ModeUninstall {
			for _, sv := range p.mcpServers {
				if sv.hasClient("claude") {
					desired = append(desired, sv)
				}
			}
		}
		cp, fatal := p.planClaudeMCP(desired)
		if fatal != "" {
			return nil, nil, fatal
		}
		if cp != nil {
			plans = append(plans, *cp)
		}
	}

	if p.client.includesCodex() {
		var desired []loadedMCPServer
		if p.mode != ModeUninstall {
			for _, sv := range p.mcpServers {
				if sv.hasClient("codex") {
					desired = append(desired, sv)
				}
			}
		}
		cp, fatal := p.planCodexMCP(desired)
		if fatal != "" {
			return nil, nil, fatal
		}
		if cp != nil {
			plans = append(plans, *cp)
		}
	}

	return plans, cleanupDirs, ""
}

func renderClaudeMCPEntry(sv loadedMCPServer) ([]byte, string, error) {
	obj := map[string]any{
		"type": sv.transport,
	}
	if sv.transport == "stdio" {
		obj["command"] = sv.command
		if len(sv.args) > 0 {
			obj["args"] = sv.args
		}
		if len(sv.env) > 0 {
			obj["env"] = sv.env
		}
	} else {
		obj["url"] = sv.url
		if len(sv.headers) > 0 {
			obj["headers"] = sv.headers
		}
	}
	b, err := marshalCanonicalJSON(obj)
	if err != nil {
		return nil, "", err
	}
	return b, sha256Hex(b), nil
}

func marshalCanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func canonicalJSONSHA(raw json.RawMessage) (string, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", err
	}
	b, err := marshalCanonicalJSON(v)
	if err != nil {
		return "", err
	}
	return sha256Hex(b), nil
}

func (p *planner) planClaudeMCP(desired []loadedMCPServer) (*filePlan, string) {
	ins, err := inspectTarget(p.root, ClaudeMCPRel, MaxMCPJSONBytes)
	if err != nil {
		return nil, "read_claude_mcp_failed"
	}
	if ins.conflict != "" {
		return nil, "claude_mcp_" + ins.conflict
	}

	prevManaged := p.state.ManagedMCP["claude"]
	if len(desired) == 0 && len(prevManaged) == 0 {
		// Zero pollution: empty catalog and nothing previously managed.
		return nil, ""
	}

	desiredMap := make(map[string]loadedMCPServer, len(desired))
	desiredRaw := make(map[string]json.RawMessage, len(desired))
	desiredHash := make(map[string]string, len(desired))
	for _, sv := range desired {
		raw, h, mErr := renderClaudeMCPEntry(sv)
		if mErr != nil {
			return nil, "claude_mcp_marshal_failed"
		}
		desiredMap[sv.id] = sv
		desiredRaw[sv.id] = raw
		desiredHash[sv.id] = h
	}

	if !ins.exists {
		if len(desired) == 0 {
			delete(p.newState.ManagedMCP, "claude")
			return &filePlan{
				rel:    ClaudeMCPRel,
				kind:   "mcp",
				client: "claude",
				action: ActionAbsent,
				reason: "claude_mcp_absent",
			}, ""
		}
		rootObj := map[string]any{"mcpServers": desiredRaw}
		out, mErr := marshalPrettyJSON(rootObj)
		if mErr != nil {
			return nil, "claude_mcp_marshal_failed"
		}
		p.newState.ManagedMCP["claude"] = desiredHash
		return &filePlan{
			rel:        ClaudeMCPRel,
			kind:       "mcp",
			client:     "claude",
			action:     ActionCreate,
			reason:     "claude_mcp_created",
			write:      true,
			newContent: out,
			preview:    string(out),
			mode:       DefaultFilePerm,
		}, ""
	}

	// Validate existing .mcp.json strictly (no duplicate keys).
	if err := strictjson.ValidateSyntax(ins.content, strictjson.Options{
		MaxBytes: MaxMCPJSONBytes, MaxDepth: 32, MaxElements: 50000,
	}); err != nil {
		return nil, "claude_mcp_json_corrupt"
	}
	var rootMap map[string]json.RawMessage
	if err := json.Unmarshal(ins.content, &rootMap); err != nil || rootMap == nil {
		return nil, "claude_mcp_json_corrupt"
	}
	serversMap := map[string]json.RawMessage{}
	if rawServers, ok := rootMap["mcpServers"]; ok {
		trimmed := bytes.TrimSpace(rawServers)
		if !bytes.HasPrefix(trimmed, []byte("{")) {
			return nil, "claude_mcp_servers_malformed"
		}
		if err := json.Unmarshal(trimmed, &serversMap); err != nil {
			return nil, "claude_mcp_servers_malformed"
		}
	}

	// Check conflicts for desired keys and previously managed keys.
	changed := false
	newManaged := map[string]string{}

	for _, id := range sortedByteRawKeys(desiredRaw) {
		wantRaw := desiredRaw[id]
		wantSHA := desiredHash[id]
		prevSHA, wasManaged := prevManaged[id]
		existingRaw, exists := serversMap[id]
		if exists {
			if !wasManaged {
				return &filePlan{
					rel:         ClaudeMCPRel,
					kind:        "mcp",
					client:      "claude",
					action:      ActionConflict,
					reason:      "mcp_unmanaged_conflict:" + id,
					hadExisting: true,
					existing:    ins.content,
					mode:        ins.info.Mode().Perm(),
				}, ""
			}
			curSHA, cErr := canonicalJSONSHA(existingRaw)
			if cErr != nil || curSHA != prevSHA {
				return &filePlan{
					rel:         ClaudeMCPRel,
					kind:        "mcp",
					client:      "claude",
					action:      ActionConflict,
					reason:      "mcp_managed_modified:" + id,
					hadExisting: true,
					existing:    ins.content,
					mode:        ins.info.Mode().Perm(),
				}, ""
			}
			if curSHA != wantSHA {
				serversMap[id] = wantRaw
				changed = true
			}
		} else {
			serversMap[id] = wantRaw
			changed = true
		}
		newManaged[id] = wantSHA
	}

	for _, id := range sortedMapKeys(prevManaged) {
		if _, keep := desiredMap[id]; keep {
			continue
		}
		prevSHA := prevManaged[id]
		existingRaw, exists := serversMap[id]
		if !exists {
			continue
		}
		curSHA, cErr := canonicalJSONSHA(existingRaw)
		if cErr != nil || curSHA != prevSHA {
			return &filePlan{
				rel:         ClaudeMCPRel,
				kind:        "mcp",
				client:      "claude",
				action:      ActionConflict,
				reason:      "mcp_managed_modified:" + id,
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		delete(serversMap, id)
		changed = true
	}

	if len(newManaged) > 0 {
		p.newState.ManagedMCP["claude"] = newManaged
	} else {
		delete(p.newState.ManagedMCP, "claude")
	}

	if !changed {
		return &filePlan{
			rel:         ClaudeMCPRel,
			kind:        "mcp",
			client:      "claude",
			action:      ActionUnchanged,
			reason:      "claude_mcp_up_to_date",
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	}

	if len(serversMap) == 0 {
		delete(rootMap, "mcpServers")
	} else {
		smBytes, mErr := marshalPrettyJSON(serversMap)
		if mErr != nil {
			return nil, "claude_mcp_marshal_failed"
		}
		rootMap["mcpServers"] = bytes.TrimSuffix(smBytes, []byte("\n"))
	}

	if len(rootMap) == 0 {
		return &filePlan{
			rel:         ClaudeMCPRel,
			kind:        "mcp",
			client:      "claude",
			action:      ActionRemove,
			reason:      "claude_mcp_removed_empty",
			del:         true,
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	}

	// NOTE (design boundary): .mcp.json preserves user entries and top-level keys
	// semantically (Go map marshaling may normalize formatting and key order).
	out, mErr := marshalPrettyJSON(rootMap)
	if mErr != nil {
		return nil, "claude_mcp_marshal_failed"
	}
	return &filePlan{
		rel:         ClaudeMCPRel,
		kind:        "mcp",
		client:      "claude",
		action:      ActionUpdate,
		reason:      "claude_mcp_updated",
		write:       true,
		newContent:  out,
		preview:     string(out),
		hadExisting: true,
		existing:    ins.content,
		mode:        ins.info.Mode().Perm(),
	}, ""
}

func renderCodexMCPBlock(sourceVersion string, servers []loadedMCPServer, leadingNL bool) string {
	var body strings.Builder
	for i, sv := range servers {
		if i > 0 {
			body.WriteByte('\n')
		}
		key := formatTOMLKey(sv.id)
		fmt.Fprintf(&body, "[mcp_servers.%s]\n", key)
		if sv.transport == "stdio" {
			fmt.Fprintf(&body, "command = %s\n", strconv.Quote(sv.command))
			if len(sv.args) > 0 {
				quoted := make([]string, len(sv.args))
				for j, a := range sv.args {
					quoted[j] = strconv.Quote(a)
				}
				fmt.Fprintf(&body, "args = [%s]\n", strings.Join(quoted, ", "))
			}
			if len(sv.env) > 0 {
				fmt.Fprintf(&body, "\n[mcp_servers.%s.env]\n", key)
				for _, k := range sortedMapKeys(sv.env) {
					fmt.Fprintf(&body, "%s = %s\n", formatTOMLKey(k), strconv.Quote(sv.env[k]))
				}
			}
		} else {
			fmt.Fprintf(&body, "url = %s\n", strconv.Quote(sv.url))
			if len(sv.headers) > 0 {
				fmt.Fprintf(&body, "\n[mcp_servers.%s.http_headers]\n", key)
				for _, k := range sortedMapKeys(sv.headers) {
					fmt.Fprintf(&body, "%s = %s\n", formatTOMLKey(k), strconv.Quote(sv.headers[k]))
				}
			}
		}
	}
	norm := normalizeBlockBody(body.String())
	digest := sha256Hex([]byte(norm))
	ver := sourceVersion
	if ver == "" {
		ver = "unversioned"
	}
	extra := ""
	if leadingNL {
		extra = " leading_nl=1"
	}
	return fmt.Sprintf("%s\n%ssource_version=%s sha256=%s%s\n%s%s\n",
		codexMCPBegin, codexMCPMetaPrefix, ver, digest, extra, norm, codexMCPEnd)
}

func formatTOMLKey(k string) string {
	bare := k != ""
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			bare = false
			break
		}
	}
	if bare {
		return k
	}
	return strconv.Quote(k)
}

func parseCodexMetaComment(trimmed string) (ver, sha string, leadingNL bool, ok bool) {
	if !strings.HasPrefix(trimmed, codexMCPMetaPrefix) {
		return "", "", false, false
	}
	inner := strings.TrimPrefix(trimmed, codexMCPMetaPrefix)
	seenLeadingNL := false
	for _, p := range strings.Fields(inner) {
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

func scanCodexMCPBlock(content string) (blockInfo, string) {
	var info blockInfo
	lines := splitTextLines(content)
	beginCount, endCount, metaCount := 0, 0, 0
	beginIdx, endIdx, metaIdx := -1, -1, -1
	metaVer, metaSHA := "", ""
	metaLeadingNL := false

	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln.text)
		if !strings.HasPrefix(trimmed, codexMCPAnyPrefix) {
			continue
		}
		switch {
		case trimmed == codexMCPBegin:
			beginCount++
			if beginCount == 1 {
				beginIdx = i
			}
		case trimmed == codexMCPEnd:
			endCount++
			if endCount == 1 {
				endIdx = i
			}
		case strings.HasPrefix(trimmed, codexMCPMetaPrefix):
			metaCount++
			if metaCount == 1 {
				metaIdx = i
				v, s, lnl, ok := parseCodexMetaComment(trimmed)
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
	bodyStart := beginIdx + 1
	if metaCount == 1 {
		bodyStart = metaIdx + 1
	}
	var body string
	if bodyStart < endIdx {
		body = normalizeBlockBody(content[lines[bodyStart].start:lines[endIdx].start])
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

// findCodexUnmanagedMCPCollision detects unmanaged TOML declarations for any
// desired server ID, handling whitespace, quoted keys, dotted keys, and
// [mcp_servers] inline tables. Malformed mcp_servers declarations fail closed.
func findCodexUnmanagedMCPCollision(outside string, desired []loadedMCPServer) (collisionID string, malformed bool) {
	want := make(map[string]bool, len(desired))
	for _, sv := range desired {
		want[sv.id] = true
	}

	inTopLevel := true
	inMCPServersRoot := false
	inMultiline := "" // `"""` or `'''`

	for _, ln := range splitTextLines(outside) {
		raw := ln.text
		if inMultiline != "" {
			if strings.Contains(raw, inMultiline) {
				inMultiline = ""
			}
			continue
		}
		trimmed := strings.TrimSpace(stripTOMLComment(raw))
		if trimmed == "" {
			continue
		}

		// Table header: [ ... ] or [[ ... ]]
		if strings.HasPrefix(trimmed, "[") {
			inTopLevel = false
			isArray := strings.HasPrefix(trimmed, "[[")
			var inner string
			var closed bool
			if isArray {
				if strings.HasSuffix(trimmed, "]]") && len(trimmed) >= 4 {
					inner = trimmed[2 : len(trimmed)-2]
					closed = true
				}
			} else {
				if strings.HasSuffix(trimmed, "]") && len(trimmed) >= 2 {
					inner = trimmed[1 : len(trimmed)-1]
					closed = true
				}
			}
			if !closed {
				if strings.Contains(trimmed, "mcp_servers") {
					return "", true
				}
				inMCPServersRoot = false
				continue
			}
			keys, ok := parseTOMLKeyPath(inner)
			if !ok {
				if strings.Contains(trimmed, "mcp_servers") {
					return "", true
				}
				inMCPServersRoot = false
				continue
			}
			if len(keys) == 1 && keys[0] == "mcp_servers" {
				if isArray {
					return "", true
				}
				inMCPServersRoot = true
				continue
			}
			if len(keys) >= 2 && keys[0] == "mcp_servers" {
				if want[keys[1]] {
					return keys[1], false
				}
				inMCPServersRoot = false
				continue
			}
			inMCPServersRoot = false
			continue
		}

		// Assignment line: key = value
		eqIdx := findUnquotedEquals(trimmed)
		if eqIdx <= 0 {
			if inMCPServersRoot || strings.Contains(trimmed, "mcp_servers") {
				return "", true
			}
			continue
		}
		lhs := trimmed[:eqIdx]
		rhs := strings.TrimSpace(trimmed[eqIdx+1:])
		if strings.HasPrefix(rhs, `"""`) && strings.Count(rhs[3:], `"""`) == 0 {
			inMultiline = `"""`
		} else if strings.HasPrefix(rhs, `'''`) && strings.Count(rhs[3:], `'''`) == 0 {
			inMultiline = `'''`
		}

		keys, ok := parseTOMLKeyPath(lhs)
		if !ok {
			if inMCPServersRoot || strings.Contains(lhs, "mcp_servers") {
				return "", true
			}
			continue
		}
		if inMCPServersRoot {
			if len(keys) >= 1 && want[keys[0]] {
				return keys[0], false
			}
			continue
		}
		if inTopLevel && len(keys) == 1 && keys[0] == "mcp_servers" {
			// Root-level `mcp_servers = {}` or inline table cannot safely have
			// `[mcp_servers.<id>]` tables appended after it.
			return "", true
		}
		if inTopLevel && len(keys) >= 2 && keys[0] == "mcp_servers" && want[keys[1]] {
			return keys[1], false
		}
	}
	return "", false
}

func stripTOMLComment(line string) string {
	inBasic := false
	inLiteral := false
	esc := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inBasic {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if c == '\'' {
				inLiteral = false
			}
			continue
		}
		switch c {
		case '"':
			inBasic = true
		case '\'':
			inLiteral = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func findUnquotedEquals(s string) int {
	inBasic := false
	inLiteral := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inBasic {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if c == '\'' {
				inLiteral = false
			}
			continue
		}
		switch c {
		case '"':
			inBasic = true
		case '\'':
			inLiteral = true
		case '=':
			return i
		}
	}
	return -1
}

func parseTOMLKeyPath(s string) ([]string, bool) {
	var keys []string
	i := 0
	skipWS := func() {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	for {
		skipWS()
		if i >= len(s) {
			return nil, false
		}
		var key string
		switch s[i] {
		case '"':
			start := i
			i++
			esc := false
			closed := false
			for i < len(s) {
				c := s[i]
				if esc {
					esc = false
					i++
					continue
				}
				if c == '\\' {
					esc = true
					i++
					continue
				}
				if c == '"' {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, false
			}
			unq, err := strconv.Unquote(s[start:i])
			if err != nil {
				return nil, false
			}
			key = unq
		case '\'':
			start := i + 1
			i++
			for i < len(s) && s[i] != '\'' {
				i++
			}
			if i >= len(s) {
				return nil, false
			}
			key = s[start:i]
			i++
		default:
			start := i
			for i < len(s) && isTOMLBareKeyChar(s[i]) {
				i++
			}
			if i == start {
				return nil, false
			}
			key = s[start:i]
		}
		keys = append(keys, key)
		skipWS()
		if i >= len(s) {
			return keys, true
		}
		if s[i] != '.' {
			return nil, false
		}
		i++
	}
}

func isTOMLBareKeyChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func (p *planner) planCodexMCP(desired []loadedMCPServer) (*filePlan, string) {
	_, dirConflict, err := inspectDirPath(p.root, ".codex")
	if err != nil {
		return nil, "codex_dir_inspect_failed"
	}
	if dirConflict != "" {
		return nil, "codex_" + dirConflict
	}
	ins, err := inspectTarget(p.root, CodexConfigTOMLRel, MaxTextFileBytes)
	if err != nil {
		return nil, "read_codex_config_failed"
	}
	if ins.conflict != "" {
		return nil, "codex_config_" + ins.conflict
	}

	if !ins.exists {
		if len(desired) == 0 {
			delete(p.newState.ManagedMCP, "codex")
			return nil, ""
		}
		rendered := renderCodexMCPBlock(p.sourceVersion, desired, false)
		hashes := make(map[string]string, len(desired))
		for _, sv := range desired {
			hashes[sv.id] = sha256Hex([]byte(renderCodexMCPBlock(p.sourceVersion, []loadedMCPServer{sv}, false)))
		}
		p.newState.ManagedMCP["codex"] = hashes
		return &filePlan{
			rel:        CodexConfigTOMLRel,
			kind:       "mcp",
			client:     "codex",
			action:     ActionCreate,
			reason:     "codex_mcp_block_created",
			write:      true,
			newContent: []byte(rendered),
			preview:    rendered,
			mode:       DefaultFilePerm,
		}, ""
	}

	content := string(ins.content)
	if !utf8.ValidString(content) {
		return nil, "codex_config_invalid_utf8"
	}
	info, reason := scanCodexMCPBlock(content)
	if reason != "" {
		return nil, "codex_mcp_" + reason
	}

	if len(desired) == 0 {
		delete(p.newState.ManagedMCP, "codex")
		if !info.present {
			// Zero pollution: no desired servers and no controlled block.
			return nil, ""
		}
		if p.mode != ModeUninstall && info.hasMeta && info.bodyDigest != info.metaSHA {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionConflict,
				reason:      "codex_mcp_block_modified",
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		if p.mode != ModeUninstall && !info.hasMeta {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionConflict,
				reason:      "codex_mcp_block_modified",
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		start := info.start
		if info.leadingNL && info.end == len(content) && start > 0 && content[start-1] == '\n' {
			start--
		}
		outside := content[:start] + content[info.end:]
		if strings.TrimSpace(outside) == "" {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionRemove,
				reason:      "codex_config_removed_empty",
				del:         true,
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		return &filePlan{
			rel:         CodexConfigTOMLRel,
			kind:        "mcp",
			client:      "codex",
			action:      ActionUpdate,
			reason:      "codex_mcp_block_removed",
			write:       true,
			newContent:  []byte(outside),
			preview:     outside,
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	}

	outside := content
	if info.present {
		outside = content[:info.start] + content[info.end:]
	}
	if hit, malformed := findCodexUnmanagedMCPCollision(outside, desired); malformed {
		return &filePlan{
			rel:         CodexConfigTOMLRel,
			kind:        "mcp",
			client:      "codex",
			action:      ActionConflict,
			reason:      "codex_config_toml_malformed",
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	} else if hit != "" {
		return &filePlan{
			rel:         CodexConfigTOMLRel,
			kind:        "mcp",
			client:      "codex",
			action:      ActionConflict,
			reason:      "mcp_unmanaged_conflict:" + hit,
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	}

	hashes := make(map[string]string, len(desired))
	for _, sv := range desired {
		hashes[sv.id] = sha256Hex([]byte(renderCodexMCPBlock(p.sourceVersion, []loadedMCPServer{sv}, false)))
	}
	p.newState.ManagedMCP["codex"] = hashes

	if info.present {
		rendered := renderCodexMCPBlock(p.sourceVersion, desired, info.leadingNL)
		if info.hasMeta && info.bodyDigest != info.metaSHA {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionConflict,
				reason:      "codex_mcp_block_modified",
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		if !info.hasMeta && strings.ReplaceAll(info.fullBlock, "\r\n", "\n") != rendered {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionConflict,
				reason:      "codex_mcp_block_modified",
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		if strings.ReplaceAll(info.fullBlock, "\r\n", "\n") == rendered {
			return &filePlan{
				rel:         CodexConfigTOMLRel,
				kind:        "mcp",
				client:      "codex",
				action:      ActionUnchanged,
				reason:      "codex_mcp_up_to_date",
				hadExisting: true,
				existing:    ins.content,
				mode:        ins.info.Mode().Perm(),
			}, ""
		}
		updated := content[:info.start] + rendered + content[info.end:]
		return &filePlan{
			rel:         CodexConfigTOMLRel,
			kind:        "mcp",
			client:      "codex",
			action:      ActionUpdate,
			reason:      "codex_mcp_block_updated",
			write:       true,
			newContent:  []byte(updated),
			preview:     updated,
			hadExisting: true,
			existing:    ins.content,
			mode:        ins.info.Mode().Perm(),
		}, ""
	}

	needSep := content != "" && !strings.HasSuffix(content, "\n")
	sep := ""
	if needSep {
		sep = "\n"
	}
	rendered := renderCodexMCPBlock(p.sourceVersion, desired, needSep)
	updated := content + sep + rendered
	return &filePlan{
		rel:         CodexConfigTOMLRel,
		kind:        "mcp",
		client:      "codex",
		action:      ActionUpdate,
		reason:      "codex_mcp_block_inserted",
		write:       true,
		newContent:  []byte(updated),
		preview:     updated,
		hadExisting: true,
		existing:    ins.content,
		mode:        ins.info.Mode().Perm(),
	}, ""
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortedByteRawKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
