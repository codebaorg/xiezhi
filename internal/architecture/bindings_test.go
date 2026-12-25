package architecture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bindingFixture = `{"schema_version":1,"base_packages":["org.demo","net.sample"],"domain_packages":["org.demo.domain"],"service_packages":["org.demo.service"],"infra_packages":["org.demo.infra"]}`
const policyFixture = `{"schema_version":1,"prefixes":{"com.example.app":"base_packages","com.example.app.domain":"domain_packages","com.example.app.service":"service_packages","com.example.app.infra":"infra_packages"}}`

func TestBindingsPreserveStaticPolicy(t *testing.T) {
	b, err := Parse([]byte(bindingFixture))
	if err != nil {
		t.Fatal(err)
	}
	src := []byte(`{"schema_version":1,"base_package":"com.example.app","domain_packages":["com.example.app.domain"],"service_packages":["com.example.app.service"],"infra_packages":["com.example.app.infra"],"forbidden_domain_imports":["com.example.app.service","org.fixed.forbidden"],"check_cycles":true}`)
	data, err := Apply(src, []byte(policyFixture), b)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["schema_version"] != float64(2) || got["check_cycles"] != true || !strings.Contains(string(data), "org.fixed.forbidden") || !strings.Contains(string(data), "net.sample") {
		t.Fatalf("policy lost: %s", data)
	}
	if _, err := Apply(src, []byte(`{"schema_version":1,"prefixes":{}}`), b); err == nil {
		t.Fatal("undeclared binding accepted")
	}
}

func TestBindingsRejectRuleControls(t *testing.T) {
	for _, data := range []string{strings.Replace(bindingFixture, `"schema_version":1`, `"schema_version":1,"check_cycles":false`, 1), strings.Replace(bindingFixture, `"org.demo.domain"`, `"../outside"`, 1), strings.Replace(bindingFixture, `"org.demo.domain"`, `""`, 1)} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Fatalf("accepted invalid binding: %s", data)
		}
	}
}

func TestScanSuggestsPackagesWithoutWriting(t *testing.T) {
	root := t.TempDir()
	for rel, data := range map[string]string{"src/main/java/D.java": "package org.demo.domain; class D {}", "src/main/java/S.java": "package org.demo.service; class S {}", "target/generated/G.java": "package ignored.infra;"} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.BasePackages) != 1 || b.BasePackages[0] != "org.demo" || len(b.InfraPackages) != 0 {
		t.Fatalf("bad candidate: %+v", b)
	}
	if _, err := os.Stat(filepath.Join(root, ".xiezhi")); !os.IsNotExist(err) {
		t.Fatal("scan wrote configuration")
	}
}
