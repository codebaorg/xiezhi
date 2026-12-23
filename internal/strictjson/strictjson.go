package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	DefaultMaxDepth    = 32
	DefaultMaxElements = 10000
)

var (
	ErrTooLarge          = errors.New("json_too_large")
	ErrInvalidUTF8       = errors.New("json_invalid_utf8")
	ErrLoneSurrogate     = errors.New("json_lone_surrogate")
	ErrDuplicateKey      = errors.New("json_duplicate_key")
	ErrTrailingData      = errors.New("json_trailing_data")
	ErrDepthExceeded     = errors.New("json_depth_exceeded")
	ErrElementsExceeded  = errors.New("json_elements_exceeded")
	ErrUnknownField      = errors.New("json_unknown_or_wrong_case_field")
	ErrNullNotAllowed    = errors.New("json_null_not_allowed")
	ErrExpectedObject    = errors.New("json_expected_object")
	ErrUnexpectedEOF     = errors.New("json_empty_or_truncated")
	ErrInvalidJSONSyntax = errors.New("json_syntax_error")
	ErrUnsupportedType   = errors.New("json_unsupported_type")
)

type Options struct {
	MaxBytes    int64
	MaxDepth    int
	MaxElements int
}

func (o Options) withDefaults() Options {
	if o.MaxBytes <= 0 {
		o.MaxBytes = 1 << 20 // 1 MiB
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	if o.MaxElements <= 0 {
		o.MaxElements = DefaultMaxElements
	}
	return o
}

// TrimJSONSpace trims only RFC 8259 JSON whitespace bytes (SP, HT, CR, LF).
func TrimJSONSpace(data []byte) []byte {
	start := 0
	for start < len(data) {
		switch data[start] {
		case ' ', '\t', '\r', '\n':
			start++
		default:
			goto trimRight
		}
	}
trimRight:
	end := len(data)
	for end > start {
		switch data[end-1] {
		case ' ', '\t', '\r', '\n':
			end--
		default:
			return data[start:end]
		}
	}
	return data[start:end]
}

// ReadBounded reads up to maxBytes+1 bytes and fails with ErrTooLarge if exceeded.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrInvalidJSONSyntax
	}
	lr := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// DecodeStrict parses a single JSON value from r with strict UTF-8, lone-surrogate,
// duplicate-key, depth, element-count, trailing-token, exact-case key, and unknown-field checks.
// Error messages never echo raw input tokens, keys, or values.
func DecodeStrict(r io.Reader, maxBytes int64, maxDepth int, dst any) error {
	return DecodeStrictBytes(r, Options{
		MaxBytes:    maxBytes,
		MaxDepth:    maxDepth,
		MaxElements: DefaultMaxElements,
	}, dst)
}

// DecodeStrictBytes parses JSON from r using opts into dst.
func DecodeStrictBytes(r io.Reader, opts Options, dst any) error {
	opts = opts.withDefaults()
	data, err := ReadBounded(r, opts.MaxBytes)
	if err != nil {
		return err
	}
	return UnmarshalStrict(data, opts, dst)
}

// UnmarshalStrict validates raw JSON bytes and decodes into dst with exact field matching.
func UnmarshalStrict(data []byte, opts Options, dst any) error {
	opts = opts.withDefaults()
	if int64(len(data)) > opts.MaxBytes {
		return ErrTooLarge
	}
	trimmed := TrimJSONSpace(data)
	if err := validateRawJSON(trimmed, opts, true, nil); err != nil {
		return err
	}
	if dst == nil {
		return ErrUnsupportedType
	}
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return ErrUnsupportedType
	}

	visited := make(map[reflect.Type]int)
	if err := validateTypeKeys(trimmed, rv.Elem().Type(), visited, 0); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return ErrInvalidJSONSyntax
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrTrailingData
	}
	return nil
}

// RejectNullKeys verifies that no provided key in rawObj (a JSON object) has an explicit JSON null value.
func RejectNullKeys(data []byte, disallowNull map[string]bool) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(TrimJSONSpace(data), &m); err != nil {
		return ErrInvalidJSONSyntax
	}
	for k, v := range m {
		if disallowNull == nil || disallowNull[k] {
			if bytes.Equal(TrimJSONSpace(v), []byte("null")) {
				return ErrNullNotAllowed
			}
		}
	}
	return nil
}

// DecodeLenientObject parses a third-party JSON object, allowing unknown extension fields,
// while enforcing maxBytes, RFC 8259 whitespace, valid UTF-8, lone surrogates, maxDepth,
// element count, single root object, trailing EOF, and duplicate-key rejection.
//
// If criticalKeys is nil, ALL duplicate keys at ALL nesting depths are rejected.
// If criticalKeys is non-nil, entries without "." match top-level keys, and entries with "."
// (e.g. "tool_input.file_path") match exact nested object paths.
func DecodeLenientObject(r io.Reader, maxBytes int64, maxDepth int, criticalKeys []string) (map[string]json.RawMessage, error) {
	opts := Options{
		MaxBytes:    maxBytes,
		MaxDepth:    maxDepth,
		MaxElements: DefaultMaxElements,
	}.withDefaults()
	data, err := ReadBounded(r, opts.MaxBytes)
	if err != nil {
		return nil, err
	}
	trimmed := TrimJSONSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrUnexpectedEOF
	}
	if !bytes.HasPrefix(trimmed, []byte("{")) {
		if !utf8.Valid(trimmed) {
			return nil, ErrInvalidUTF8
		}
		return nil, ErrExpectedObject
	}
	rejectAll := criticalKeys == nil
	if err := validateRawJSON(trimmed, opts, rejectAll, criticalKeys); err != nil {
		return nil, err
	}
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil, ErrInvalidJSONSyntax
	}
	if raw == nil {
		return nil, ErrExpectedObject
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, ErrTrailingData
	}
	return raw, nil
}

// ValidateSyntax validates a business JSON document for strict RFC 8259 syntax, UTF-8,
// lone surrogates, duplicate keys, depth, element count, and trailing data.
// Error messages never echo raw input text.
func ValidateSyntax(data []byte, opts Options) error {
	opts = opts.withDefaults()
	if int64(len(data)) > opts.MaxBytes {
		return ErrTooLarge
	}
	return validateRawJSON(TrimJSONSpace(data), opts, true, nil)
}

func validateRawJSON(data []byte, opts Options, rejectAllDupKeys bool, criticalKeys []string) error {
	if !utf8.Valid(data) {
		return ErrInvalidUTF8
	}
	if len(data) == 0 {
		return ErrUnexpectedEOF
	}
	if err := checkLoneSurrogates(data); err != nil {
		return err
	}

	var criticalSet map[string]struct{}
	if !rejectAllDupKeys && len(criticalKeys) > 0 {
		criticalSet = make(map[string]struct{}, len(criticalKeys))
		for _, k := range criticalKeys {
			criticalSet[k] = struct{}{}
		}
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var elements int
	if err := scanValue(dec, opts, 0, "", &elements, rejectAllDupKeys, criticalSet); err != nil {
		return err
	}
	// Ensure no trailing tokens or second JSON value.
	_, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	return ErrTrailingData
}

func scanValue(dec *json.Decoder, opts Options, depth int, objPath string, elements *int, rejectAllDupKeys bool, criticalSet map[string]struct{}) error {
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return ErrUnexpectedEOF
		}
		return ErrInvalidJSONSyntax
	}
	*elements++
	if *elements > opts.MaxElements {
		return ErrElementsExceeded
	}

	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		if depth+1 > opts.MaxDepth {
			return ErrDepthExceeded
		}
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return ErrInvalidJSONSyntax
			}
			key, ok := keyTok.(string)
			if !ok {
				return ErrInvalidJSONSyntax
			}
			*elements++
			if *elements > opts.MaxElements {
				return ErrElementsExceeded
			}
			fullKey := key
			if objPath != "" {
				fullKey = objPath + "." + key
			}
			checkDup := rejectAllDupKeys
			if !checkDup && len(criticalSet) > 0 {
				if _, hit := criticalSet[fullKey]; hit {
					checkDup = true
				}
			}
			if checkDup {
				if _, exists := seen[key]; exists {
					return ErrDuplicateKey
				}
				seen[key] = struct{}{}
			}
			if err := scanValue(dec, opts, depth+1, fullKey, elements, rejectAllDupKeys, criticalSet); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return ErrInvalidJSONSyntax
		}
		return nil
	case '[':
		if depth+1 > opts.MaxDepth {
			return ErrDepthExceeded
		}
		for dec.More() {
			if err := scanValue(dec, opts, depth+1, objPath, elements, rejectAllDupKeys, criticalSet); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return ErrInvalidJSONSyntax
		}
		return nil
	default:
		return ErrInvalidJSONSyntax
	}
}

func checkLoneSurrogates(data []byte) error {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return ErrInvalidJSONSyntax
		}
		next := data[i+1]
		if next != 'u' {
			i++
			continue
		}
		if i+6 > len(data) {
			return ErrInvalidJSONSyntax
		}
		val, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		if err != nil {
			return ErrInvalidJSONSyntax
		}
		r := rune(val)
		if utf16.IsSurrogate(r) {
			if r >= 0xDC00 && r <= 0xDFFF {
				return ErrLoneSurrogate
			}
			if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return ErrLoneSurrogate
			}
			lowVal, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 16)
			if err != nil {
				return ErrInvalidJSONSyntax
			}
			low := rune(lowVal)
			if low < 0xDC00 || low > 0xDFFF {
				return ErrLoneSurrogate
			}
			i += 11
			continue
		}
		i += 5
	}
	return nil
}

// validateTypeKeys recursively validates exact case-sensitive field names across all containers
// (struct, pointer, slice, array, map) with a recursion/cycle guard.
func validateTypeKeys(data []byte, t reflect.Type, visited map[reflect.Type]int, depth int) error {
	if depth > DefaultMaxDepth {
		return ErrDepthExceeded
	}
	trimmed := TrimJSONSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return ErrInvalidJSONSyntax
		}
		if obj == nil {
			return nil
		}
		fields, err := structJSONFields(t, map[reflect.Type]bool{})
		if err != nil {
			return err
		}
		for k, v := range obj {
			ft, ok := fields[k]
			if !ok {
				return ErrUnknownField
			}
			if err := validateTypeKeys(v, ft, visited, depth+1); err != nil {
				return err
			}
		}
		return nil
	case reflect.Slice, reflect.Array:
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return ErrInvalidJSONSyntax
		}
		for _, elem := range arr {
			if err := validateTypeKeys(elem, t.Elem(), visited, depth+1); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return ErrInvalidJSONSyntax
		}
		for _, mv := range m {
			if err := validateTypeKeys(mv, t.Elem(), visited, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func structJSONFields(t reflect.Type, seen map[reflect.Type]bool) (map[string]reflect.Type, error) {
	if seen[t] {
		return nil, fmt.Errorf("%w: recursive anonymous embed", ErrUnsupportedType)
	}
	seen[t] = true
	defer delete(seen, t)

	out := make(map[string]reflect.Type)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" { // unexported
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if name == "" {
			if f.Anonymous {
				ft := f.Type
				for ft.Kind() == reflect.Pointer {
					ft = ft.Elem()
				}
				if ft.Kind() == reflect.Struct {
					sub, err := structJSONFields(ft, seen)
					if err != nil {
						return nil, err
					}
					for k, v := range sub {
						out[k] = v
					}
					continue
				}
			}
			name = f.Name
		}
		out[name] = f.Type
	}
	return out, nil
}
