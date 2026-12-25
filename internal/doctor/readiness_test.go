package doctor

import "testing"

func TestPreCommitReadinessDoesNotClaimOrRequireHostAcceptance(t *testing.T) {
	r := Report{Stage: "pre-commit", Readiness: map[string]Readiness{"git_hooks": {Status: "READY"}, "claude": {Status: "UNVERIFIED"}, "codex": {Status: "UNVERIFIED"}}}
	for _, name := range []string{"manifest", "gitleaks", "lefthook", "git"} {
		r.Tools = append(r.Tools, ToolCheck{Name: name, Status: "OK"})
	}
	if failed := StrictFailures(r); len(failed) != 0 {
		t.Fatalf("host evidence incorrectly required for Git setup: %v", failed)
	}
	r.Stage = "agent"
	if len(StrictFailures(r)) == 0 {
		t.Fatal("unverified hosts treated as accepted")
	}
}
