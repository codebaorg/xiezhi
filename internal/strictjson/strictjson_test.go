package strictjson

import (
	"errors"
	"strings"
	"testing"
)

type sampleDTO struct {
	SchemaVersion *int    `json:"schema_version"`
	Name          *string `json:"name"`
	Enabled       *bool   `json:"enabled"`
}

func TestDecodeStrictRejectsEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{"nested duplicate key", `{"schema_version":1,"name":"a","name":"b"}`, ErrDuplicateKey},
		{"escaped duplicate key", `{"schema_version":1,"\u006eame":"a","name":"b"}`, ErrDuplicateKey},
		{"wrong case field", `{"Schema_Version":1,"name":"a"}`, ErrUnknownField},
		{"unknown field", `{"schema_version":1,"extra":true}`, ErrUnknownField},
		{"second json value", `{"schema_version":1}{"schema_version":1}`, ErrTrailingData},
		{"trailing garbage no leak", `{"schema_version":1} "SYNTH_SECRET_TOKEN"`, ErrTrailingData},
		{"invalid utf8", "{\"schema_version\":1,\"name\":\"\xff\"}", ErrInvalidUTF8},
		{"lone high surrogate", `{"schema_version":1,"name":"\uD800"}`, ErrLoneSurrogate},
		{"lone low surrogate", `{"schema_version":1,"name":"\uDC00"}`, ErrLoneSurrogate},
		{"valid surrogate pair", `{"schema_version":1,"name":"\uD83D\uDE00"}`, nil},
		{"non-rfc8259 nbsp", "\u00a0{\"schema_version\":1}", ErrInvalidUTF8}, // or syntax
		{"empty input", `   `, ErrUnexpectedEOF},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var dst sampleDTO
			err := DecodeStrict(strings.NewReader(tc.raw), 4096, 16, &dst)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if tc.name == "non-rfc8259 nbsp" {
				if err == nil {
					t.Fatal("expected error for non-RFC8259 whitespace")
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "SYNTH_SECRET_TOKEN") {
				t.Fatalf("raw token leaked in error: %v", err)
			}
		})
	}
}

func TestDecodeStrictContainerRecursion(t *testing.T) {
	type item struct {
		OK int `json:"ok"`
	}
	var rootMap map[string]item
	if err := DecodeStrict(strings.NewReader(`{"k":{"OK":1}}`), 4096, 16, &rootMap); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("expected wrong-case inside root map[string]DTO rejected, got %v", err)
	}
	var nestedSlice [][]item
	if err := DecodeStrict(strings.NewReader(`[[{"OK":1}]]`), 4096, 16, &nestedSlice); !errors.Is(err, ErrUnknownField) {
		t.Fatalf("expected wrong-case inside [][]DTO rejected, got %v", err)
	}
}

func TestDecodeStrictSizeAndDepth(t *testing.T) {
	var dst sampleDTO
	err := DecodeStrict(strings.NewReader(`{"schema_version":1}`), 5, 16, &dst)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	deep := strings.Repeat(`{"a":`, 10) + `1` + strings.Repeat(`}`, 10)
	var m map[string]any
	err = DecodeStrict(strings.NewReader(deep), 4096, 4, &m)
	if !errors.Is(err, ErrDepthExceeded) {
		t.Fatalf("expected ErrDepthExceeded, got %v", err)
	}
}

func TestDecodeLenientObjectNestedCriticalAndNilAll(t *testing.T) {
	// Nested duplicate critical key rejected.
	_, err := DecodeLenientObject(
		strings.NewReader(`{"hook_event_name":"PostToolUse","tool_input":{"file_path":"bad.json","file_path":"good.json"}}`),
		4096, 16, []string{"hook_event_name", "tool_input.file_path"},
	)
	if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected nested duplicate critical key rejected, got %v", err)
	}
	// nil criticalKeys rejects ALL duplicates at ALL depths.
	_, err = DecodeLenientObject(
		strings.NewReader(`{"a":{"x":1,"x":2}}`),
		4096, 16, nil,
	)
	if !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected nil criticalKeys to reject nested duplicates, got %v", err)
	}
	// Non-critical duplicate allowed when criticalKeys is non-nil.
	raw, err := DecodeLenientObject(
		strings.NewReader(`{"hook_event_name":"PostToolUse","future":{"a":1,"a":2}}`),
		4096, 16, []string{"hook_event_name"},
	)
	if err != nil {
		t.Fatalf("expected non-critical duplicate allowed: %v", err)
	}
	if _, ok := raw["future"]; !ok {
		t.Fatal("missing future field")
	}
}
