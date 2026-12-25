// Package acceptance validates version-bound evidence, separately from business verdicts.
package acceptance

import (
	"encoding/json"
	"errors"
	"path/filepath"

	"xiezhi/internal/architecture"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/strictjson"
)

type Identity struct {
	ManifestSHA256 string `json:"manifest_sha256"`
	RulesSHA256    string `json:"rules_sha256"`
	BindingSHA256  string `json:"binding_sha256"`
	HookSHA256     string `json:"hook_sha256"`
}
type Event struct {
	Observed         bool `json:"observed"`
	FeedbackConsumed bool `json:"feedback_consumed"`
	StdoutJSON       bool `json:"stdout_json"`
	ExitCode         int  `json:"exit_code"`
	StderrBytes      int  `json:"stderr_bytes"`
}
type Receipt struct {
	SchemaVersion           int              `json:"schema_version"`
	Kind                    string           `json:"kind"`
	Client                  string           `json:"client"`
	OS                      string           `json:"os"`
	Arch                    string           `json:"arch"`
	ClientVersion           string           `json:"client_version"`
	RuntimeArchiveSHA256    string           `json:"runtime_archive_sha256"`
	HarnessSHA256           string           `json:"harness_sha256"`
	Identity                Identity         `json:"identity"`
	ProjectTrustChecked     bool             `json:"project_trust_checked"`
	DefinitionChangeChecked bool             `json:"definition_change_checked"`
	Events                  map[string]Event `json:"events"`
}

func Verify(r Receipt, current Identity, clientVersion string) error {
	for _, digest := range []string{current.ManifestSHA256, current.RulesSHA256, current.BindingSHA256, current.HookSHA256, r.RuntimeArchiveSHA256, r.HarnessSHA256} {
		if !xzruntime.ValidToolSHA256(digest) {
			return errors.New("host_evidence_invalid_identity")
		}
	}
	if r.SchemaVersion != 1 || r.Kind != "real-host" {
		return errors.New("real_host_evidence_required")
	}
	if r.Identity != current || current.ManifestSHA256 == "" || current.RulesSHA256 == "" || current.BindingSHA256 == "" || current.HookSHA256 == "" {
		return errors.New("host_evidence_stale")
	}
	if clientVersion == "" || r.ClientVersion != clientVersion {
		return errors.New("host_version_changed")
	}
	if (r.Client != "claude" && r.Client != "codex") || !r.ProjectTrustChecked || !r.DefinitionChangeChecked {
		return errors.New("host_trust_evidence_missing")
	}
	for _, name := range []string{"PostToolUse", "Stop"} {
		e, ok := r.Events[name]
		if !ok || !e.Observed || !e.FeedbackConsumed || !e.StdoutJSON || e.ExitCode != 0 || e.StderrBytes != 0 {
			return errors.New("host_event_unverified")
		}
	}
	return nil
}

func Read(path string) (Receipt, error) {
	var r Receipt
	data, err := architecture.Read(path)
	if err != nil {
		return r, err
	}
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return r, errors.New("host_evidence_invalid")
	}
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{MaxBytes: architecture.MaxBytes, MaxDepth: 8, MaxElements: 256}, &r); err != nil {
		return r, errors.New("host_evidence_invalid")
	}
	return r, nil
}

// IdentityFor binds evidence to the installed tools, rules and exact host hook file.
func IdentityFor(repo, manifest, rules, client string) (Identity, error) {
	var id Identity
	files := map[string]*string{manifest: &id.ManifestSHA256, filepath.Join(rules, "rules-manifest.json"): &id.RulesSHA256, filepath.Join(repo, architecture.FileName): &id.BindingSHA256}
	hook := ".claude/settings.json"
	if client == "codex" {
		hook = ".codex/hooks.json"
	}
	files[filepath.Join(repo, hook)] = &id.HookSHA256
	for p, target := range files {
		data, err := architecture.Read(p)
		if err != nil {
			return id, err
		}
		*target = architecture.Digest(data)
	}
	return id, nil
}

type Matrix struct {
	Status   string   `json:"status"`
	Missing  []string `json:"missing"`
	Verified []string `json:"verified"`
}

// Matrix requires protected release digests in addition to the individual receipts.
func CheckMatrix(dir string, archives map[string]string, rules, binding, harness string) Matrix {
	m := Matrix{Status: "VERIFIED", Missing: []string{}, Verified: []string{}}
	for _, target := range []string{"darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64"} {
		for _, client := range []string{"claude", "codex"} {
			name := client + "-" + target
			r, err := Read(filepath.Join(dir, name+".json"))
			if err == nil {
				err = Verify(r, r.Identity, r.ClientVersion)
			}
			if err != nil || r.Client != client || r.OS+"-"+r.Arch != target || archives[target] == "" || r.RuntimeArchiveSHA256 != archives[target] || rules == "" || r.Identity.RulesSHA256 != rules || binding == "" || r.Identity.BindingSHA256 != binding || harness == "" || r.HarnessSHA256 != harness {
				m.Missing = append(m.Missing, name)
			} else {
				m.Verified = append(m.Verified, name)
			}
		}
	}
	if len(m.Missing) > 0 {
		m.Status = "UNVERIFIED"
	}
	return m
}

func ReadArchiveDigests(path string) (map[string]string, error) {
	data, err := architecture.Read(path)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, errors.New("archive_digests_invalid")
	}
	if len(m) != 4 {
		return nil, errors.New("archive_digests_invalid")
	}
	for _, target := range []string{"darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64"} {
		if !xzruntime.ValidToolSHA256(m[target]) {
			return nil, errors.New("archive_digests_invalid")
		}
	}
	return m, nil
}
