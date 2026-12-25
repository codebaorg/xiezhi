package hooks

import (
	"encoding/json"
	"strings"
)

const MaxContextRunes = 4000

type PostToolUseOutput struct {
	HookSpecificOutput *PostToolSpecific `json:"hookSpecificOutput,omitempty"`
}

type PostToolSpecific struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

// StopOutput encodes strict single-JSON output for read-only Stop hooks.
// Decision and AdditionalContext MUST never be emitted.
type StopOutput struct {
	SystemMessage string `json:"systemMessage,omitempty"`
}

// EncodePostToolUse encodes PostToolUse feedback as a single JSON line.
func EncodePostToolUse(lines []string, maxLines int) []byte {
	msg := formatSafeLines(lines, maxLines)
	if msg == "" {
		return []byte("{}\n")
	}
	out := PostToolUseOutput{
		HookSpecificOutput: &PostToolSpecific{
			HookEventName:     "PostToolUse",
			AdditionalContext: msg,
		},
	}
	b, _ := json.Marshal(out)
	return append(b, '\n')
}

// EncodeStopDefault encodes read-only Stop output (zero continuation).
// Clean pass outputs `{}`; unresolved issues output `{"systemMessage":"..."}` without decision/additionalContext.
func EncodeStopDefault(lines []string, maxLines int) []byte {
	msg := formatSafeLines(lines, maxLines)
	if msg == "" {
		return []byte("{}\n")
	}
	b, _ := json.Marshal(StopOutput{SystemMessage: msg})
	return append(b, '\n')
}

func formatSafeLines(lines []string, maxLines int) string {
	if maxLines <= 0 {
		maxLines = 50
	}
	var cleaned []string
	for _, l := range lines {
		s := strings.TrimSpace(sanitizeControl(l))
		if s == "" {
			continue
		}
		cleaned = append(cleaned, s)
		if len(cleaned) >= maxLines {
			break
		}
	}
	if len(cleaned) == 0 {
		return ""
	}
	msg := strings.Join(cleaned, "\n")
	r := []rune(msg)
	if len(r) > MaxContextRunes {
		msg = string(r[:MaxContextRunes])
	}
	return msg
}

func sanitizeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
