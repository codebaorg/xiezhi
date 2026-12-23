package verdict

import (
	"strings"
	"testing"
)

const (
	testSHA1  = "1111111111111111111111111111111111111111"
	testSHA2  = "2222222222222222222222222222222222222222"
	testIdxID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func baseCIPlan() CheckPlan {
	return CheckPlan{
		SchemaVersion: 1,
		RunID:         "run-1",
		Stage:         "ci",
		Subject: Subject{
			Kind:         "commit_range",
			ObjectFormat: "sha1",
			TargetSHA:    testSHA1,
			BaseSHA:      testSHA2,
		},
		PolicyDigest: "sha256:policy1",
		ToolDigest:   "sha256:tool1",
		Expectations: []CheckExpectation{
			{CheckID: "l1.unit", Module: "core", Required: true, Level: "block", Applicable: true, RequireNonzeroExecuted: true},
			{CheckID: "pmd", Module: "core", Required: false, Level: "warn", Applicable: true},
			{CheckID: "l1.unit", Module: "parent-pom", Required: false, Level: "warn", Applicable: false, ApplicabilityReason: "aggregator pom"},
		},
	}
}

func TestAdjudicatePassWithWarnError(t *testing.T) {
	plan := baseCIPlan()
	bundle := ResultBundle{
		SchemaVersion: 1,
		RunID:         plan.RunID,
		Stage:         plan.Stage,
		Subject:       plan.Subject,
		PolicyDigest:  plan.PolicyDigest,
		ToolDigest:    plan.ToolDigest,
		Results: []CheckResult{
			{CheckID: "l1.unit", Module: "core", Status: StatusPass, ExecutedCount: 12, SkippedCount: 0, Reason: "ok", EvidenceRef: "ev:1"},
			{CheckID: "pmd", Module: "core", Status: StatusError, ExecutedCount: 0, SkippedCount: 0, Reason: "pmd_crash", EvidenceRef: "ev:2"},
		},
	}
	rep := Adjudicate("adjudicate", plan, &bundle)
	if rep.OverallStatus != StatusError {
		t.Fatalf("expected overall ERROR, got %s", rep.OverallStatus)
	}
	if rep.GateStatus != StatusPass || !rep.AllowAction || rep.AllowMerge == nil || !*rep.AllowMerge {
		t.Fatalf("warn ERROR must not block gate: %+v", rep)
	}
	if rep.ExitCode() != 0 {
		t.Fatalf("expected exit 0, got %d", rep.ExitCode())
	}
	if len(rep.ExcludedItems) != 1 || len(rep.Warnings) != 1 {
		t.Fatalf("unexpected excluded/warnings: %+v / %+v", rep.ExcludedItems, rep.Warnings)
	}
}

func TestAdjudicateEmptyAndInvalidPlans(t *testing.T) {
	p1 := baseCIPlan()
	p1.Expectations = nil
	if rep := Adjudicate("adjudicate", p1, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("empty CI plan must ERROR (2), got %+v", rep)
	}

	// Approved empty plan passes cleanly.
	p1.ApprovedEmptyReason = "docs-only approved"
	if rep := Adjudicate("adjudicate", p1, nil); rep.GateStatus != StatusPass || rep.ExitCode() != 0 {
		t.Fatalf("approved empty CI plan must PASS, got %+v", rep)
	}

	// All inapplicable without approval => ERROR.
	pAllEx := baseCIPlan()
	pAllEx.Expectations = []CheckExpectation{{CheckID: "c", Module: "", Required: false, Level: "warn", Applicable: false, ApplicabilityReason: "na"}}
	if rep := Adjudicate("adjudicate", pAllEx, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("all-inapplicable CI plan without approval must ERROR (2), got %+v", rep)
	}

	p2 := baseCIPlan()
	p2.Expectations = []CheckExpectation{{CheckID: "pmd", Module: "", Required: false, Level: "warn", Applicable: true}}
	if rep := Adjudicate("adjudicate", p2, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("warn-only CI plan must ERROR (2), got %+v", rep)
	}

	p3 := baseCIPlan()
	p3.Expectations[0].Level = "warn"
	if rep := Adjudicate("adjudicate", p3, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("required+warn must ERROR (2), got %+v", rep)
	}

	p4 := baseCIPlan()
	p4.Expectations[1].Level = "block"
	if rep := Adjudicate("adjudicate", p4, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("optional+block must ERROR (2), got %+v", rep)
	}

	p5 := baseCIPlan()
	p5.Expectations[2].ApplicabilityReason = ""
	if rep := Adjudicate("adjudicate", p5, nil); rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("inapplicable without reason must ERROR (2), got %+v", rep)
	}

	// Unborn index with head_oid must ERROR.
	pUnborn := baseCIPlan()
	pUnborn.Stage = "pre-commit"
	pUnborn.Subject = Subject{Kind: "index", ObjectFormat: "sha1", IndexID: testIdxID, Unborn: true, HeadOID: testSHA1}
	if rep := Adjudicate("run", pUnborn, nil); rep.GateStatus != StatusError {
		t.Fatalf("unborn with head_oid must ERROR, got %+v", rep)
	}
}

func TestAdjudicateMissingAndZeroExecuted(t *testing.T) {
	plan := baseCIPlan()
	rep := Adjudicate("adjudicate", plan, nil)
	if rep.GateStatus != StatusUncovered || rep.ExitCode() != 3 || (rep.AllowMerge != nil && *rep.AllowMerge) {
		t.Fatalf("missing required must UNCOVERED (3), got %+v", rep)
	}

	bundle := ResultBundle{
		SchemaVersion: 1, RunID: plan.RunID, Stage: plan.Stage, Subject: plan.Subject,
		PolicyDigest: plan.PolicyDigest, ToolDigest: plan.ToolDigest,
		Results: []CheckResult{
			{CheckID: "l1.unit", Module: "core", Status: StatusPass, ExecutedCount: 0, SkippedCount: 5, Reason: "skipped", EvidenceRef: "ev:1"},
			{CheckID: "pmd", Module: "core", Status: StatusPass, ExecutedCount: 1, Reason: "ok", EvidenceRef: "ev:2"},
		},
	}
	rep2 := Adjudicate("adjudicate", plan, &bundle)
	if rep2.GateStatus != StatusUncovered || rep2.ExitCode() != 3 || rep2.Items[0].Reason != "zero_executed" || rep2.Items[0].SkippedCount != 5 {
		t.Fatalf("zero executed must downgrade to UNCOVERED/zero_executed keeping skipped_count, got %+v", rep2)
	}
}

func TestParseResultBundleRequiresReasonAndEvidenceRef(t *testing.T) {
	header := `"schema_version":1,"run_id":"r1","stage":"ci","subject":{"kind":"commit_range","object_format":"sha1","target_sha":"` + testSHA1 + `"},"policy_digest":"p","tool_digest":"t"`

	// Missing reason/evidence_ref (finding P0-01!)
	missingBoth := `{` + header + `,"results":[{"check_id":"l1","module":"m","status":"PASS","executed_count":1,"skipped_count":0}]}`
	if _, err := ParseResultBundle(strings.NewReader(missingBoth)); err == nil {
		t.Fatal("must reject result missing reason and evidence_ref")
	}
	// Explicit null reason
	nullReason := `{` + header + `,"results":[{"check_id":"l1","module":"m","status":"PASS","executed_count":1,"skipped_count":0,"reason":null,"evidence_ref":""}]}`
	if _, err := ParseResultBundle(strings.NewReader(nullReason)); err == nil {
		t.Fatal("must reject result with null reason")
	}
	// Unsafe URL evidence_ref
	urlRef := `{` + header + `,"results":[{"check_id":"l1","module":"m","status":"PASS","executed_count":1,"skipped_count":0,"reason":"ok","evidence_ref":"https://evil.example/x"}]}`
	if _, err := ParseResultBundle(strings.NewReader(urlRef)); err == nil {
		t.Fatal("must reject URL evidence_ref")
	}
	// Valid empty strings allowed when explicitly provided
	validEmpty := `{` + header + `,"results":[{"check_id":"l1","module":"m","status":"PASS","executed_count":1,"skipped_count":0,"reason":"","evidence_ref":""}]}`
	if _, err := ParseResultBundle(strings.NewReader(validEmpty)); err != nil {
		t.Fatalf("explicit empty reason/evidence_ref should succeed: %v", err)
	}
}

func TestParsePlanRequiresApprovedEmptyReason(t *testing.T) {
	raw := `{"schema_version":1,"run_id":"r","stage":"ci","subject":{"kind":"commit_range","object_format":"sha1","target_sha":"` + testSHA1 + `"},"policy_digest":"p","tool_digest":"t","expectations":[{"check_id":"c","module":"","required":true,"level":"block","applicable":true,"require_nonzero_executed":true,"allow_defer":false}]}`
	if _, err := ParsePlan(strings.NewReader(raw)); err == nil {
		t.Fatal("must reject plan missing approved_empty_reason")
	}
}

func TestAdjudicateHeaderMismatchAndExtraResults(t *testing.T) {
	plan := baseCIPlan()
	bad := ResultBundle{
		SchemaVersion: 1, RunID: "other-run", Stage: plan.Stage, Subject: plan.Subject,
		PolicyDigest: plan.PolicyDigest, ToolDigest: plan.ToolDigest,
		Results: []CheckResult{
			{CheckID: "l1.unit", Module: "core", Status: StatusPass, ExecutedCount: 5, Reason: "ok", EvidenceRef: "e1"},
			{CheckID: "l1.unit", Module: "parent-pom", Status: StatusPass, ExecutedCount: 1, Reason: "ok", EvidenceRef: "e2"},
			{CheckID: "unknown", Module: "", Status: StatusPass, ExecutedCount: 1, Reason: "ok", EvidenceRef: "e3"},
		},
	}
	rep := Adjudicate("adjudicate", plan, &bad)
	if rep.GateStatus != StatusError || rep.ExitCode() != 2 {
		t.Fatalf("header mismatch/extra results must ERROR (2), got %+v", rep)
	}
	if len(rep.ExtraResults) != 2 {
		t.Fatalf("expected 2 extra results, got %+v", rep.ExtraResults)
	}
}

func TestAdjudicatePrePushDefer(t *testing.T) {
	plan := CheckPlan{
		SchemaVersion: 1,
		RunID:         "push-1",
		Stage:         "pre-push",
		Subject: Subject{
			Kind: "ref_push", ObjectFormat: "sha1", TargetSHA: testSHA1,
			LocalRef: "refs/heads/main", RemoteRef: "refs/heads/main", RemoteOID: testSHA2,
		},
		PolicyDigest: "p", ToolDigest: "t",
		Expectations: []CheckExpectation{
			{CheckID: "archunit", Module: "core", Required: true, Level: "block", Applicable: true, AllowDefer: true},
		},
	}
	rep := Adjudicate("run", plan, nil)
	if rep.GateStatus != StatusPass || rep.ExitCode() != 0 || !rep.Items[0].Deferred || rep.Items[0].Status != StatusUncovered {
		t.Fatalf("authorized pre-push defer should exit 0 with deferred UNCOVERED: %+v", rep)
	}
	if rep.AllowMerge != nil {
		t.Fatalf("allow_merge must be nil outside CI, got %v", *rep.AllowMerge)
	}
}
