//go:build unix

package check

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/verdict"
)

func TestCIBindingsRequireProtectedDigestBeforeExecution(t *testing.T) {
	f := setupCIFixture(t)
	plan, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("archunit", "", true)})
	p := filepath.Join(f.repo, ".xiezhi", "archunit-bindings.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(`{"schema_version":1,"base_packages":["org.demo"],"domain_packages":["org.demo.domain"],"service_packages":["org.demo.service"],"infra_packages":["org.demo.infra"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &ciStubRunner{}
	r := Run(context.Background(), Options{Stage: "ci", RepoPath: f.repo, PlanPath: plan, Runner: runner})
	if r.ExitCode != 2 || !strings.Contains(string(r.JSON), "archunit_bindings_digest_required") {
		t.Fatalf("unapproved binding used: %d %s", r.ExitCode, r.JSON)
	}
	if len(runner.specs) != 0 {
		t.Fatal("tool ran before digest approval")
	}
}
