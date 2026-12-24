// Package architecture binds approved repository package names to locked policy.
package architecture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
)

const FileName = ".xiezhi/archunit-bindings.json"
const PolicyName = "archunit/binding-policy.json"
const MaxBytes = 1 << 20

type Bindings struct {
	SchemaVersion   int      `json:"schema_version"`
	BasePackages    []string `json:"base_packages"`
	DomainPackages  []string `json:"domain_packages"`
	ServicePackages []string `json:"service_packages"`
	InfraPackages   []string `json:"infra_packages"`
}

var packageName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$`)
var packageDecl = regexp.MustCompile(`(?m)^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;`)

func decode(data []byte, out any) error {
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return errors.New("architecture_null_forbidden")
	}
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{MaxBytes: MaxBytes, MaxDepth: 12, MaxElements: 8192}, out); err != nil {
		return errors.New("architecture_invalid_json")
	}
	return nil
}

func Read(path string) ([]byte, error) {
	f, err := safeio.OpenNoFollowReadNonBlock(path)
	if err != nil {
		return nil, errors.New("architecture_file_unreadable")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || safeio.IsReparsePoint(fi) || fi.Size() > MaxBytes {
		return nil, errors.New("architecture_file_invalid")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil || len(b) > MaxBytes {
		return nil, errors.New("architecture_file_invalid")
	}
	return b, nil
}

func Parse(data []byte) (Bindings, error) {
	var b Bindings
	if err := decode(data, &b); err != nil {
		return b, err
	}
	if b.SchemaVersion != 1 {
		return b, errors.New("architecture_schema_unsupported")
	}
	for _, values := range b.roles() {
		if len(values) == 0 || len(values) > 256 {
			return b, errors.New("architecture_role_unconfirmed")
		}
		seen := map[string]bool{}
		for _, p := range values {
			if !packageName.MatchString(p) || len(p) > 1024 || seen[p] {
				return b, errors.New("architecture_package_invalid")
			}
			seen[p] = true
		}
	}
	for _, values := range [][]string{b.DomainPackages, b.ServicePackages, b.InfraPackages} {
		for _, p := range values {
			inside := false
			for _, base := range b.BasePackages {
				if p == base || strings.HasPrefix(p, base+".") {
					inside = true
				}
			}
			if !inside {
				return b, errors.New("architecture_package_outside_roots")
			}
		}
	}
	return b, nil
}

func (b Bindings) roles() map[string][]string {
	return map[string][]string{"base_packages": b.BasePackages, "domain_packages": b.DomainPackages, "service_packages": b.ServicePackages, "infra_packages": b.InfraPackages}
}
func Digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func PolicyDigest(pack, binding string) string {
	return Digest([]byte("xzhi-policy-v1\x00" + pack + "\x00" + binding))
}

// Apply substitutes exact declared prefixes, never arbitrary repository policy.
func Apply(config, declaration []byte, b Bindings) ([]byte, error) {
	if _, err := Parse(mustJSON(b)); err != nil {
		return nil, err
	}
	var p struct {
		SchemaVersion int               `json:"schema_version"`
		Prefixes      map[string]string `json:"prefixes"`
	}
	if err := decode(declaration, &p); err != nil {
		return nil, err
	}
	if p.SchemaVersion != 1 || len(p.Prefixes) == 0 {
		return nil, errors.New("architecture_binding_not_supported")
	}
	roles := b.roles()
	for prefix, role := range p.Prefixes {
		if !packageName.MatchString(prefix) || roles[role] == nil {
			return nil, errors.New("architecture_binding_policy_invalid")
		}
	}
	var cfg struct {
		SchemaVersion          int      `json:"schema_version"`
		BasePackage            string   `json:"base_package,omitempty"`
		BasePackages           []string `json:"base_packages,omitempty"`
		DomainPackages         []string `json:"domain_packages"`
		ServicePackages        []string `json:"service_packages"`
		InfraPackages          []string `json:"infra_packages"`
		ForbiddenDomainImports []string `json:"forbidden_domain_imports"`
		CheckCycles            *bool    `json:"check_cycles"`
	}
	if err := decode(config, &cfg); err != nil {
		return nil, err
	}
	if cfg.SchemaVersion != 1 || cfg.BasePackage == "" || cfg.CheckCycles == nil || cfg.DomainPackages == nil || cfg.ServicePackages == nil || cfg.InfraPackages == nil || cfg.ForbiddenDomainImports == nil {
		return nil, errors.New("architecture_binding_policy_invalid")
	}
	if p.Prefixes[cfg.BasePackage] != "base_packages" {
		return nil, errors.New("architecture_binding_not_supported")
	}
	replace := func(values []string) []string {
		out := []string{}
		seen := map[string]bool{}
		for _, v := range values {
			repl := []string{v}
			if role, ok := p.Prefixes[v]; ok {
				repl = roles[role]
			}
			for _, x := range repl {
				if !seen[x] {
					out = append(out, x)
					seen[x] = true
				}
			}
		}
		return out
	}
	cfg.BasePackages = append([]string{}, b.BasePackages...)
	cfg.BasePackage = ""
	cfg.SchemaVersion = 2
	cfg.DomainPackages = replace(cfg.DomainPackages)
	cfg.ServicePackages = replace(cfg.ServicePackages)
	cfg.InfraPackages = replace(cfg.InfraPackages)
	cfg.ForbiddenDomainImports = replace(cfg.ForbiddenDomainImports)
	return json.Marshal(cfg)
}

func mustJSON(b Bindings) []byte { data, _ := json.Marshal(b); return data }

// Scan is read-only; missing roles and multiple candidates require user review.
func Scan(root string) (Bindings, error) {
	sets := map[string]map[string]bool{}
	for _, role := range []string{"base_packages", "domain_packages", "service_packages", "infra_packages"} {
		sets[role] = map[string]bool{}
	}
	count := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "target" || d.Name() == "build" || d.Name() == "vendor" || d.Name() == "generated" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || filepath.Ext(p) != ".java" {
			return nil
		}
		count++
		if count > 20000 {
			return errors.New("architecture_scan_limit")
		}
		data, err := Read(p)
		if err != nil {
			return err
		}
		m := packageDecl.FindSubmatch(data)
		if len(m) != 2 {
			return nil
		}
		parts := strings.Split(string(m[1]), ".")
		for i, part := range parts {
			role := ""
			switch part {
			case "domain":
				role = "domain_packages"
			case "service":
				role = "service_packages"
			case "infra", "infrastructure":
				role = "infra_packages"
			}
			if role != "" && i > 0 {
				sets["base_packages"][strings.Join(parts[:i], ".")] = true
				sets[role][strings.Join(parts[:i+1], ".")] = true
				break
			}
		}
		return nil
	})
	b := Bindings{SchemaVersion: 1}
	sorted := func(role string) []string {
		out := []string{}
		for p := range sets[role] {
			out = append(out, p)
		}
		sort.Strings(out)
		return out
	}
	b.BasePackages = sorted("base_packages")
	b.DomainPackages = sorted("domain_packages")
	b.ServicePackages = sorted("service_packages")
	b.InfraPackages = sorted("infra_packages")
	if err != nil {
		return b, errors.New("architecture_scan_failed")
	}
	return b, nil
}
