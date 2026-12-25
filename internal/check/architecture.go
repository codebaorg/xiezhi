package check

import (
	"errors"
	"os"
	"path/filepath"

	"xiezhi/internal/architecture"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
)

// The binding digest must come from protected CI inputs, not the checked branch.
func bindArchitecture(opts Options, configPath, policyDigest string) (string, func(), error) {
	cleanup := func() {}
	p := opts.ArchUnitBindings
	if p == "" {
		p = filepath.Join(opts.RepoPath, architecture.FileName)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			if opts.ArchUnitBindingsSHA256 != "" {
				return "", cleanup, errors.New("archunit_bindings_required")
			}
			return configPath, cleanup, nil
		}
	}
	if opts.ArchUnitBindingsSHA256 == "" {
		return "", cleanup, errors.New("archunit_bindings_digest_required")
	}
	if !xzruntime.ValidToolSHA256(opts.ArchUnitBindingsSHA256) {
		return "", cleanup, errors.New("archunit_bindings_digest_invalid")
	}
	data, err := architecture.Read(normalizeCLIPath(p))
	if err != nil {
		return "", cleanup, err
	}
	if architecture.Digest(data) != opts.ArchUnitBindingsSHA256 {
		return "", cleanup, errors.New("archunit_bindings_digest_mismatch")
	}
	binding, err := architecture.Parse(data)
	if err != nil {
		return "", cleanup, err
	}
	if opts.RulesPackDir == "" {
		return "", cleanup, errors.New("archunit_bindings_rules_pack_required")
	}
	pack, err := rulespack.Verify(rulespack.VerifyOptions{PackDir: normalizeCLIPath(opts.RulesPackDir), CurrentXzhiVersion: opts.XzhiVersion, ExpectedVersion: opts.RulesVersion, ExpectedSHA256: opts.RulesSHA256})
	if err != nil {
		return "", cleanup, err
	}
	declaration, ok := pack.FilePath(architecture.PolicyName)
	if !ok {
		return "", cleanup, errors.New("architecture_binding_not_supported")
	}
	if architecture.PolicyDigest(pack.ManifestSHA256, opts.ArchUnitBindingsSHA256) != policyDigest {
		return "", cleanup, errors.New("architecture_policy_digest_mismatch")
	}
	dec, err := architecture.Read(declaration)
	if err != nil {
		return "", cleanup, err
	}
	lockedConfig, ok := pack.FilePath(rulespack.RelArchUnitConfig)
	if !ok {
		return "", cleanup, errors.New("architecture_binding_rules_missing")
	}
	source, err := architecture.Read(lockedConfig)
	if err != nil {
		return "", cleanup, err
	}
	effective, err := architecture.Apply(source, dec, binding)
	if err != nil {
		return "", cleanup, err
	}
	dir, err := os.MkdirTemp("", "xzhi-bound-policy-")
	if err != nil {
		return "", cleanup, errors.New("architecture_policy_stage_failed")
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	p = filepath.Join(dir, "archunit.json")
	if err := os.WriteFile(p, effective, 0o600); err != nil {
		cleanup()
		return "", func() {}, errors.New("architecture_policy_stage_failed")
	}
	return p, cleanup, nil
}
