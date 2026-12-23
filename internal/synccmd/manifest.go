package synccmd

import (
	"crypto/subtle"
	"os"
	"strconv"
	"strings"

	"xiezhi/internal/strictjson"
)

const rulesManifestFile = "rules-manifest.json"

type rulesManifestWire struct {
	SchemaVersion  *int                  `json:"schema_version"`
	RulesVersion   *string               `json:"rules_version"`
	MinXzhiVersion *string               `json:"min_xzhi_version"`
	Files          *[]rulesManifestEntry `json:"files"`
}

type rulesManifestEntry struct {
	Path      *string `json:"path"`
	SHA256    *string `json:"sha256"`
	SizeBytes *int64  `json:"size_bytes"`
}

type loadedManifest struct {
	verified bool
	version  string
	files    map[string]string // relPath -> sha256
}

func (m loadedManifest) hasFile(rel string) bool {
	if !m.verified {
		return true
	}
	_, ok := m.files[rel]
	return ok
}

func (m loadedManifest) effectiveVersion() string {
	if m.version == "" {
		return "unversioned"
	}
	return m.version
}

// loadAndVerifyManifest validates rules-manifest.json when present in sourceRoot.
// If absent, verified=false is returned honestly without failing.
// If present, every entry's path, symlink status, size, and SHA-256 are verified,
// and min_xzhi_version is checked against currentVersion when supplied.
//
// NOTE (design boundary): Unlisted files outside consumed assets (e.g. root
// documentation or unused rule subdirs) are not copied or loaded by sync; all
// consumed assets (sync/AGENTS.block.md, skills/**, mcp/catalog.json) are
// required to be listed in the manifest when rules-manifest.json is present.
func loadAndVerifyManifest(sourceRoot *os.Root, currentVersion string) (loadedManifest, string) {
	ins, err := inspectTarget(sourceRoot, rulesManifestFile, MaxManifestBytes)
	if err != nil {
		return loadedManifest{}, "manifest_read_failed"
	}
	if ins.conflict != "" {
		return loadedManifest{}, "manifest_" + ins.conflict
	}
	if !ins.exists {
		return loadedManifest{verified: false}, ""
	}

	var wire rulesManifestWire
	if err := strictjson.UnmarshalStrict(ins.content, strictjson.Options{
		MaxBytes: MaxManifestBytes, MaxDepth: 16, MaxElements: 100000,
	}, &wire); err != nil {
		return loadedManifest{}, "manifest_invalid_json"
	}
	if wire.SchemaVersion == nil || *wire.SchemaVersion != SchemaVersion ||
		wire.RulesVersion == nil || wire.Files == nil {
		return loadedManifest{}, "manifest_schema_invalid"
	}
	ver := *wire.RulesVersion
	if !validVersionToken(ver) {
		return loadedManifest{}, "manifest_version_invalid"
	}
	if wire.MinXzhiVersion != nil {
		if !validVersionToken(*wire.MinXzhiVersion) {
			return loadedManifest{}, "manifest_min_version_invalid"
		}
		if currentVersion != "" && !isVersionCompatible(currentVersion, *wire.MinXzhiVersion) {
			return loadedManifest{}, "rules_version_incompatible"
		}
	}
	if len(*wire.Files) == 0 {
		return loadedManifest{}, "manifest_empty_files"
	}

	filesMap := make(map[string]string, len(*wire.Files))
	for _, ent := range *wire.Files {
		if ent.Path == nil || ent.SHA256 == nil || ent.SizeBytes == nil {
			return loadedManifest{}, "manifest_entry_incomplete"
		}
		rel := *ent.Path
		if !validRelTarget(rel) {
			return loadedManifest{}, "manifest_entry_path_invalid"
		}
		if _, dup := filesMap[rel]; dup {
			return loadedManifest{}, "manifest_duplicate_entry"
		}
		wantSHA := *ent.SHA256
		if !validSHA256(wantSHA) {
			return loadedManifest{}, "manifest_entry_sha256_invalid"
		}
		wantSize := *ent.SizeBytes
		if wantSize < 0 || wantSize > MaxTextFileBytes {
			return loadedManifest{}, "manifest_entry_size_invalid"
		}

		fIns, rErr := inspectTarget(sourceRoot, rel, MaxTextFileBytes)
		if rErr != nil {
			return loadedManifest{}, "manifest_file_read_failed"
		}
		if fIns.conflict != "" {
			return loadedManifest{}, "manifest_file_" + fIns.conflict
		}
		if !fIns.exists {
			return loadedManifest{}, "manifest_file_missing"
		}
		if int64(len(fIns.content)) != wantSize {
			return loadedManifest{}, "manifest_size_mismatch"
		}
		gotSHA := sha256Hex(fIns.content)
		if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA)) != 1 {
			return loadedManifest{}, "manifest_sha256_mismatch"
		}
		filesMap[rel] = wantSHA
	}

	return loadedManifest{
		verified: true,
		version:  ver,
		files:    filesMap,
	}, ""
}

func validVersionToken(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	if v[0] == '.' || v[0] == '-' {
		return false
	}
	prevDot := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '+' || c == '-'
		if !ok {
			return false
		}
		if c == '.' && prevDot {
			return false
		}
		prevDot = c == '.'
	}
	return true
}

func parseSemverCore(v string) (major, minor, patch int, ok bool) {
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	vals := [3]int{}
	for i, p := range parts {
		if p == "" {
			return 0, 0, 0, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		vals[i] = n
	}
	return vals[0], vals[1], vals[2], true
}

func isVersionCompatible(current, minRequired string) bool {
	cmaj, cmin, cpat, ok1 := parseSemverCore(current)
	mmaj, mmin, mpat, ok2 := parseSemverCore(minRequired)
	if !ok1 || !ok2 {
		return false
	}
	if cmaj != mmaj {
		return cmaj > mmaj
	}
	if cmin != mmin {
		return cmin > mmin
	}
	return cpat >= mpat
}
