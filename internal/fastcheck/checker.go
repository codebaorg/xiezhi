package fastcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"xiezhi/internal/config"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/verdict"
)

const (
	MaxFileBytes  = 524288 // 512 KiB
	MaxLineBytes  = 65536
	MaxXMLTokens  = 50000
	MaxXMLDepth   = 64
	MaxJSONDepth  = 64
	MaxHintsTotal = 5
	MaxHintRunes  = 200
)

// FileChange is the unified input unit for fastcheck across gitstate and hooks.
type FileChange struct {
	Action           string // A, M, D, R, C, T, U
	OldPath          string
	NewPath          string
	Content          []byte // nil for deletes or unexported objects
	HasData          bool   // true when Content represents actual file bytes
	Size             int64  // original file size (to flag >512 KiB without reading whole file)
	SkipPolicyCheck  bool   // true for untouched target-tree files scanned ONLY for content (no bogus A denial)
}

// Finding is a strictly redacted fastcheck issue.
// Raw file paths are replaced by opaque SHA-256 refs to prevent leaking sensitive markers in filenames.
type Finding struct {
	RuleID   string         `json:"rule_id"`
	FileRef  string         `json:"file_ref"`
	Line     int            `json:"line,omitempty"`
	Status   verdict.Status `json:"status"`
	Message  string         `json:"message"`
	Redacted bool           `json:"redacted,omitempty"`
}

// Report aggregates fastcheck findings, controlled hints, and overall status.
type Report struct {
	Status        verdict.Status
	ExecutedCount int64
	SkippedCount  int64
	Findings      []Finding
	Hints         []string
}

var (
	privateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	akRe         = regexp.MustCompile(`\b(AKIA|ASIA|LTAI)[0-9A-Z]{16,20}\b`)
	// Catch bare/quoted password, secret, api_key, access_token, and token assignments.
	secretAssign = regexp.MustCompile(`(?i)["']?\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\b["']?\s*[:=]\s*["'][^"'\s]{8,}["']`)
	domainImpRe  = regexp.MustCompile(`^\s*import\s+(?:static\s+)?(org\.springframework\.|org\.apache\.ibatis\.|com\.baomidou\.)`)
	mapperVarRe  = regexp.MustCompile(`\$\{`)
)

// Check evaluates a list of file changes against config rules with strict bounds.
func Check(changes []FileChange, cfg config.Config) Report {
	rep := Report{
		Status:   verdict.StatusPass,
		Findings: []Finding{},
		Hints:    []string{},
	}
	hintSeen := make(map[string]struct{})

	for _, ch := range changes {
		if ch.Action == "U" {
			rep.addFinding(Finding{
				RuleID:  "git-unmerged",
				FileRef: opaqueFileRef(firstNonEmpty(ch.NewPath, ch.OldPath)),
				Status:  verdict.StatusViolation,
				Message: "git_unmerged_conflict",
			})
			continue
		}

		// Always run protected-path checks unless explicitly marked content-only (untouched target-tree files).
		if !ch.SkipPolicyCheck {
			checkProtectedPaths(&rep, ch, cfg.ProtectedPaths)
		}

		hintPath := firstNonEmpty(ch.NewPath, ch.OldPath)
		if hintPath != "" && len(rep.Hints) < MaxHintsTotal {
			for _, id := range cfg.PathHints {
				if _, ok := hintSeen[id]; ok {
					continue
				}
				if matchHintID(id, hintPath) {
					msg := sanitizeHint(config.ApprovedHintTemplates[id])
					if msg != "" {
						rep.Hints = append(rep.Hints, msg)
						hintSeen[id] = struct{}{}
						if len(rep.Hints) >= MaxHintsTotal {
							break
						}
					}
				}
			}
		}

		if ch.Action == "D" || !ch.HasData {
			continue
		}
		path := firstNonEmpty(ch.NewPath, ch.OldPath)

		// Size bound check BEFORE counting as executed!
		if ch.Size > MaxFileBytes || int64(len(ch.Content)) > MaxFileBytes {
			rep.SkippedCount++
			rep.addFinding(Finding{
				RuleID:  "fastcheck-size-limit",
				FileRef: opaqueFileRef(path),
				Status:  verdict.StatusUncovered,
				Message: "file_exceeds_max_bytes",
			})
			continue
		}

		rep.ExecutedCount++
		checkLines(&rep, path, ch.Content)

		lower := strings.ToLower(path)
		if strings.HasSuffix(lower, ".json") {
			err := strictjson.ValidateSyntax(ch.Content, strictjson.Options{
				MaxBytes:    MaxFileBytes,
				MaxDepth:    MaxJSONDepth,
				MaxElements: 20000,
			})
			if err != nil {
				if errors.Is(err, strictjson.ErrTooLarge) ||
					errors.Is(err, strictjson.ErrDepthExceeded) ||
					errors.Is(err, strictjson.ErrElementsExceeded) {
					rep.addFinding(Finding{
						RuleID:  "json-limit",
						FileRef: opaqueFileRef(path),
						Status:  verdict.StatusUncovered,
						Message: err.Error(),
					})
				} else {
					rep.addFinding(Finding{
						RuleID:  "json-syntax",
						FileRef: opaqueFileRef(path),
						Status:  verdict.StatusViolation,
						Message: err.Error(),
					})
				}
			}
		} else if strings.HasSuffix(lower, ".xml") {
			checkXML(&rep, path, ch.Content)
		}
	}
	return rep
}

func (r *Report) addFinding(f Finding) {
	r.Findings = append(r.Findings, f)
	if f.Status.Severity() > r.Status.Severity() {
		r.Status = f.Status
	}
}

func checkProtectedPaths(rep *Report, ch FileChange, rules []config.ProtectedPath) {
	type checkTarget struct {
		path   string
		action string
		code   string
	}
	var targets []checkTarget
	switch ch.Action {
	case "A", "C":
		targets = []checkTarget{{ch.NewPath, "add", "protected_path_add_denied"}}
	case "M":
		targets = []checkTarget{{ch.NewPath, "modify", "protected_path_modify_denied"}}
	case "D":
		targets = []checkTarget{{ch.OldPath, "delete", "protected_path_delete_denied"}}
	case "R":
		targets = []checkTarget{
			{ch.OldPath, "rename", "protected_path_rename_out_denied"},
			{ch.NewPath, "rename", "protected_path_rename_in_denied"},
		}
	case "T":
		targets = []checkTarget{
			{ch.OldPath, "delete", "protected_path_type_change_out_denied"},
			{ch.NewPath, "add", "protected_path_type_change_in_denied"},
		}
	default:
		return
	}

	for _, t := range targets {
		if t.path == "" {
			continue
		}
		for _, rule := range rules {
			matched, err := config.MatchGlob(rule.Pattern, t.path)
			if err != nil {
				rep.addFinding(Finding{
					RuleID:  "protected-path-match",
					FileRef: opaqueFileRef(t.path),
					Status:  verdict.StatusUncovered,
					Message: "protected_path_match_error",
				})
				continue
			}
			if !matched {
				continue
			}
			allowed := false
			for _, a := range rule.AllowActions {
				if strings.EqualFold(a, t.action) {
					allowed = true
					break
				}
			}
			if !allowed {
				rep.addFinding(Finding{
					RuleID:  "protected-path",
					FileRef: opaqueFileRef(t.path),
					Status:  verdict.StatusViolation,
					Message: t.code,
				})
			}
		}
	}
}

func checkLines(rep *Report, path string, content []byte) {
	isJava := strings.HasSuffix(strings.ToLower(path), ".java")
	isDomain := isJava && hasPathSegment(path, "domain")
	inBlockComment := false
	inTextBlock := false

	start := 0
	lineNum := 0
	for start <= len(content) {
		end := bytes.IndexByte(content[start:], '\n')
		var line []byte
		last := false
		if end < 0 {
			line = content[start:]
			last = true
		} else {
			line = content[start : start+end]
			start += end + 1
		}
		lineNum++
		if len(line) > MaxLineBytes {
			rep.addFinding(Finding{
				RuleID:  "fastcheck-line-limit",
				FileRef: opaqueFileRef(path),
				Line:    lineNum,
				Status:  verdict.StatusUncovered,
				Message: "line_exceeds_max_bytes",
			})
			if last {
				break
			}
			continue
		}
		s := strings.TrimSuffix(string(line), "\r")

		if privateKeyRe.MatchString(s) {
			rep.addFinding(Finding{
				RuleID:   "secret-private-key",
				FileRef:  opaqueFileRef(path),
				Line:     lineNum,
				Status:   verdict.StatusViolation,
				Message:  "secret_private_key_detected",
				Redacted: true,
			})
		} else if akRe.MatchString(s) {
			rep.addFinding(Finding{
				RuleID:   "secret-access-key",
				FileRef:  opaqueFileRef(path),
				Line:     lineNum,
				Status:   verdict.StatusViolation,
				Message:  "secret_access_key_detected",
				Redacted: true,
			})
		} else if secretAssign.MatchString(s) {
			rep.addFinding(Finding{
				RuleID:   "secret-hardcoded-credential",
				FileRef:  opaqueFileRef(path),
				Line:     lineNum,
				Status:   verdict.StatusUncovered,
				Message:  "secret_hardcoded_credential_suspected",
				Redacted: true,
			})
		}

		if isDomain {
			codeLine := stripJavaCommentsAndTextBlocks(s, &inBlockComment, &inTextBlock)
			if domainImpRe.MatchString(codeLine) {
				rep.addFinding(Finding{
					RuleID:  "domain-import-boundary",
					FileRef: opaqueFileRef(path),
					Line:    lineNum,
					Status:  verdict.StatusUncovered,
					Message: "domain_import_boundary_suspected",
				})
			}
		}

		if last {
			break
		}
	}
}

func checkXML(rep *Report, path string, content []byte) {
	if !utf8.Valid(content) {
		rep.addFinding(Finding{
			RuleID:  "xml-syntax",
			FileRef: opaqueFileRef(path),
			Status:  verdict.StatusUncovered,
			Message: "xml_invalid_utf8",
		})
		return
	}
	isMapper := strings.HasSuffix(path, "Mapper.xml")
	dec := xml.NewDecoder(bytes.NewReader(content))
	dec.Strict = true
	// No HTML entity map: enforce strict XML entities and zero network DTD resolution.

	tokens := 0
	depth := 0
	roots := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			rep.addFinding(Finding{
				RuleID:  "xml-syntax",
				FileRef: opaqueFileRef(path),
				Status:  verdict.StatusViolation,
				Message: "xml_syntax_error",
			})
			return
		}
		tokens++
		if tokens > MaxXMLTokens {
			rep.addFinding(Finding{
				RuleID:  "xml-limit",
				FileRef: opaqueFileRef(path),
				Status:  verdict.StatusUncovered,
				Message: "xml_token_limit_exceeded",
			})
			return
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if roots > 1 {
					rep.addFinding(Finding{
						RuleID:  "xml-syntax",
						FileRef: opaqueFileRef(path),
						Status:  verdict.StatusViolation,
						Message: "xml_multiple_roots",
					})
					return
				}
			}
			depth++
			if depth > MaxXMLDepth {
				rep.addFinding(Finding{
					RuleID:  "xml-limit",
					FileRef: opaqueFileRef(path),
					Status:  verdict.StatusUncovered,
					Message: "xml_depth_limit_exceeded",
				})
				return
			}
			// Check MyBatis ${} inside XML attributes too!
			if isMapper {
				for _, attr := range t.Attr {
					if mapperVarRe.MatchString(attr.Value) {
						rep.addFinding(Finding{
							RuleID:  "mybatis-dollar-placeholder",
							FileRef: opaqueFileRef(path),
							Status:  verdict.StatusUncovered,
							Message: "mybatis_dollar_placeholder_in_attr",
						})
					}
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				rep.addFinding(Finding{
					RuleID:  "xml-syntax",
					FileRef: opaqueFileRef(path),
					Status:  verdict.StatusViolation,
					Message: "xml_text_outside_root",
				})
				return
			}
			if isMapper && mapperVarRe.Match(t) {
				rep.addFinding(Finding{
					RuleID:  "mybatis-dollar-placeholder",
					FileRef: opaqueFileRef(path),
					Status:  verdict.StatusUncovered,
					Message: "mybatis_dollar_placeholder_suspected",
				})
			}
		case xml.Directive, xml.Comment:
			continue
		}
	}
	if roots == 0 {
		rep.addFinding(Finding{
			RuleID:  "xml-syntax",
			FileRef: opaqueFileRef(path),
			Status:  verdict.StatusViolation,
			Message: "xml_missing_root",
		})
	}
}

func stripJavaCommentsAndTextBlocks(line string, inBlock, inText *bool) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		if *inBlock {
			if i+1 < len(line) && line[i] == '*' && line[i+1] == '/' {
				*inBlock = false
				out.WriteByte(' ') // preserve token separator
				i += 2
				continue
			}
			i++
			continue
		}
		if *inText {
			if i+2 < len(line) && line[i] == '"' && line[i+1] == '"' && line[i+2] == '"' {
				*inText = false
				i += 3
				continue
			}
			i++
			continue
		}
		if i+2 < len(line) && line[i] == '"' && line[i+1] == '"' && line[i+2] == '"' {
			*inText = true
			i += 3
			continue
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '/' {
			break
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '*' {
			*inBlock = true
			out.WriteByte(' ')
			i += 2
			continue
		}
		out.WriteByte(line[i])
		i++
	}
	return out.String()
}

func hasPathSegment(path, seg string) bool {
	for _, s := range strings.Split(path, "/") {
		if s == seg {
			return true
		}
	}
	return false
}

func matchHintID(id, path string) bool {
	switch id {
	case "mq-idempotency":
		return hasPathSegment(path, "mq")
	case "mybatis-xml":
		return strings.HasSuffix(path, "Mapper.xml")
	case "domain-boundary":
		return strings.HasSuffix(strings.ToLower(path), ".java") && hasPathSegment(path, "domain")
	case "migration-sql":
		ok, err := config.MatchGlob("**/src/main/resources/db/migration/V*.sql", path)
		return err == nil && ok
	case "api-contract":
		ok, err := config.MatchGlob("**/*-api/src/main/java/**", path)
		return err == nil && ok
	default:
		return false
	}
}

func sanitizeHint(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > MaxHintRunes {
		return string(r[:MaxHintRunes])
	}
	return s
}

func opaqueFileRef(path string) string {
	sum := sha256.Sum256([]byte(path))
	return "<file:" + hex.EncodeToString(sum[:8]) + ">"
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
