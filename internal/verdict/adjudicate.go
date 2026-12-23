package verdict

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"

	"xiezhi/internal/strictjson"
)

const (
	MaxDocumentBytes = 4 << 20 // 4 MiB
	MaxCheckIDLen    = 128
	MaxModuleLen     = 256
	MaxRunIDLen      = 128
	MaxDigestLen     = 256
	MaxReasonLen     = 512
	MaxEvidenceRef   = 128
)

var validModes = map[string]bool{
	"adjudicate": true,
	"run":        true,
	"replay":     true,
}

type checkKey struct {
	checkID string
	module  string
}

// MakeEvidenceRef produces a short, bounded opaque evidence ID using SHA-256.
func MakeEvidenceRef(prefix, checkID, module string) string {
	sum := sha256.Sum256([]byte(prefix + "\x00" + checkID + "\x00" + module))
	return prefix + ":" + hex.EncodeToString(sum[:12])
}

// ParsePlan strictly decodes and validates a CheckPlan JSON stream.
func ParsePlan(r io.Reader) (CheckPlan, error) {
	var raw checkPlanWire
	if err := strictjson.DecodeStrict(r, MaxDocumentBytes, 16, &raw); err != nil {
		return CheckPlan{}, fmt.Errorf("invalid check plan json: %w", err)
	}
	return raw.toPlan()
}

// ParseResultBundle strictly decodes and validates a ResultBundle JSON stream.
func ParseResultBundle(r io.Reader) (ResultBundle, error) {
	var raw resultBundleWire
	if err := strictjson.DecodeStrict(r, MaxDocumentBytes, 16, &raw); err != nil {
		return ResultBundle{}, fmt.Errorf("invalid result bundle json: %w", err)
	}
	return raw.toBundle()
}

// Adjudicate performs pure deterministic evaluation of bundle against plan.
// If bundle is nil (e.g., results file legitimately absent when plan is known trusted),
// every applicable expectation is synthesized as UNCOVERED (missing_result_record).
func Adjudicate(mode string, plan CheckPlan, bundle *ResultBundle) AdjudicationReport {
	if mode == "" {
		mode = "adjudicate"
	}
	report := AdjudicationReport{
		SchemaVersion: SchemaVersion,
		Mode:          mode,
		RunID:         truncateSafe(plan.RunID, MaxRunIDLen),
		Stage:         plan.Stage,
		Subject:       plan.Subject,
		PolicyDigest:  truncateSafe(plan.PolicyDigest, MaxDigestLen),
		ToolDigest:    truncateSafe(plan.ToolDigest, MaxDigestLen),
		OverallStatus: StatusPass,
		GateStatus:    StatusPass,
		Items:         []ReportItem{},
		ExcludedItems: []ExcludedItem{},
		ExtraResults:  []ExtraResult{},
		Warnings:      []string{},
		Errors:        []string{},
	}
	structuralErr := false
	addStructErr := func(msg string) {
		structuralErr = true
		report.Errors = append(report.Errors, msg)
	}

	if !validModes[mode] {
		addStructErr("invalid_adjudication_mode")
	}
	if err := ValidatePlan(plan); err != nil {
		addStructErr(err.Error())
		finalizeReport(&report, structuralErr)
		return report
	}

	expByKey := make(map[checkKey]CheckExpectation, len(plan.Expectations))
	for _, exp := range plan.Expectations {
		k := checkKey{checkID: exp.CheckID, module: exp.Module}
		if _, dup := expByKey[k]; dup {
			addStructErr("duplicate_expectation_key")
			continue
		}
		expByKey[k] = exp
	}

	resByKey := make(map[checkKey]CheckResult)
	if bundle != nil {
		if err := compareHeaders(plan, *bundle); err != nil {
			addStructErr(err.Error())
		}
		for _, res := range bundle.Results {
			if err := validateResultShape(res); err != nil {
				addStructErr("invalid_result_shape: " + err.Error())
				report.ExtraResults = append(report.ExtraResults, ExtraResult{
					CheckID: truncateSafe(res.CheckID, MaxCheckIDLen),
					Module:  truncateSafe(res.Module, MaxModuleLen),
					Status:  StatusError,
					Reason:  "invalid_result_shape",
				})
				continue
			}
			k := checkKey{checkID: res.CheckID, module: res.Module}
			if _, dup := resByKey[k]; dup {
				addStructErr("duplicate_result_key")
				report.ExtraResults = append(report.ExtraResults, ExtraResult{
					CheckID: res.CheckID,
					Module:  res.Module,
					Status:  StatusError,
					Reason:  "duplicate_result_key",
				})
				continue
			}
			exp, exists := expByKey[k]
			if !exists {
				addStructErr("unexpected_extra_result")
				report.ExtraResults = append(report.ExtraResults, ExtraResult{
					CheckID: res.CheckID,
					Module:  res.Module,
					Status:  res.Status,
					Reason:  "unexpected_result",
				})
				continue
			}
			if !exp.Applicable {
				addStructErr("result_for_inapplicable_expectation")
				report.ExtraResults = append(report.ExtraResults, ExtraResult{
					CheckID: res.CheckID,
					Module:  res.Module,
					Status:  res.Status,
					Reason:  "result_for_inapplicable_expectation",
				})
				continue
			}
			resByKey[k] = res
		}
	}

	// Evaluate expectations in exact plan order.
	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			report.ExcludedItems = append(report.ExcludedItems, ExcludedItem{
				CheckID:             exp.CheckID,
				Module:              exp.Module,
				ApplicabilityReason: exp.ApplicabilityReason,
			})
			continue
		}
		k := checkKey{checkID: exp.CheckID, module: exp.Module}
		item := ReportItem{
			CheckID:                exp.CheckID,
			Module:                 exp.Module,
			Required:               exp.Required,
			Level:                  exp.Level,
			RequireNonzeroExecuted: exp.RequireNonzeroExecuted,
		}
		res, found := resByKey[k]
		if !found {
			item.Status = StatusUncovered
			item.Reason = "missing_result_record"
		} else {
			item.Status = res.Status
			item.OriginalStatus = res.Status
			item.ExecutedCount = res.ExecutedCount
			item.SkippedCount = res.SkippedCount
			item.Reason = res.Reason
			item.EvidenceRef = res.EvidenceRef
			if res.Status == StatusPass && exp.RequireNonzeroExecuted && res.ExecutedCount == 0 {
				item.Status = StatusUncovered
				// Canonical v2 reason is zero_executed; skipped_count is preserved on the item.
				item.Reason = "zero_executed"
			}
		}

		// Handle pre-push explicitly authorized deferral (never allowed on CI).
		if item.Status == StatusUncovered && exp.AllowDefer && plan.Stage == "pre-push" {
			item.Deferred = true
		}

		if exp.Level == "warn" && item.Status != StatusPass {
			report.Warnings = append(report.Warnings, fmt.Sprintf("warn:%s:%s:%s", exp.CheckID, exp.Module, item.Status))
		}
		report.Items = append(report.Items, item)
	}

	// Stable two-key sorting per v2 spec.
	sort.SliceStable(report.ExcludedItems, func(i, j int) bool {
		if report.ExcludedItems[i].CheckID != report.ExcludedItems[j].CheckID {
			return report.ExcludedItems[i].CheckID < report.ExcludedItems[j].CheckID
		}
		return report.ExcludedItems[i].Module < report.ExcludedItems[j].Module
	})
	sort.SliceStable(report.ExtraResults, func(i, j int) bool {
		if report.ExtraResults[i].CheckID != report.ExtraResults[j].CheckID {
			return report.ExtraResults[i].CheckID < report.ExtraResults[j].CheckID
		}
		return report.ExtraResults[i].Module < report.ExtraResults[j].Module
	})

	finalizeReport(&report, structuralErr)
	return report
}

func finalizeReport(report *AdjudicationReport, structuralErr bool) {
	overall := StatusPass
	gate := StatusPass
	for _, it := range report.Items {
		if it.Status.Severity() > overall.Severity() {
			overall = it.Status
		}
		if it.Level == "block" && !it.Deferred {
			if it.Status.Severity() > gate.Severity() {
				gate = it.Status
			}
		}
	}
	if structuralErr {
		overall = StatusError
		gate = StatusError
	}
	report.OverallStatus = overall
	report.GateStatus = gate
	report.AllowAction = gate == StatusPass
	if report.Stage == "ci" {
		v := gate == StatusPass
		report.AllowMerge = &v
	} else {
		report.AllowMerge = nil
	}
}

// ValidatePlan enforces all Phase 0 CheckPlan invariants.
func ValidatePlan(plan CheckPlan) error {
	if plan.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported_plan_schema_version")
	}
	if strings.TrimSpace(plan.RunID) == "" || len(plan.RunID) > MaxRunIDLen {
		return fmt.Errorf("invalid_plan_run_id")
	}
	if !ValidStages[plan.Stage] {
		return fmt.Errorf("invalid_plan_stage")
	}
	if strings.TrimSpace(plan.PolicyDigest) == "" || len(plan.PolicyDigest) > MaxDigestLen {
		return fmt.Errorf("invalid_plan_policy_digest")
	}
	if strings.TrimSpace(plan.ToolDigest) == "" || len(plan.ToolDigest) > MaxDigestLen {
		return fmt.Errorf("invalid_plan_tool_digest")
	}
	if len(plan.ApprovedEmptyReason) > MaxReasonLen {
		return fmt.Errorf("invalid_approved_empty_reason_length")
	}
	if err := validateSubject(plan.Subject); err != nil {
		return err
	}

	seen := make(map[checkKey]struct{}, len(plan.Expectations))
	applicableRequired := 0
	for _, exp := range plan.Expectations {
		if strings.TrimSpace(exp.CheckID) == "" || len(exp.CheckID) > MaxCheckIDLen {
			return fmt.Errorf("invalid_expectation_check_id")
		}
		if len(exp.Module) > MaxModuleLen {
			return fmt.Errorf("invalid_expectation_module")
		}
		if len(exp.ApplicabilityReason) > MaxReasonLen {
			return fmt.Errorf("invalid_applicability_reason_length")
		}
		k := checkKey{checkID: exp.CheckID, module: exp.Module}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate_expectation_key")
		}
		seen[k] = struct{}{}
		validPair := (exp.Required && exp.Level == "block") || (!exp.Required && exp.Level == "warn")
		if !validPair {
			return fmt.Errorf("invalid_required_level_pair")
		}
		if exp.AllowDefer && plan.Stage != "pre-push" {
			return fmt.Errorf("allow_defer_only_allowed_in_pre_push")
		}
		if !exp.Applicable && strings.TrimSpace(exp.ApplicabilityReason) == "" {
			return fmt.Errorf("missing_applicability_reason")
		}
		if exp.Applicable && exp.Required {
			applicableRequired++
		}
	}

	if plan.Stage == "ci" && (len(plan.Expectations) == 0 || applicableRequired == 0) {
		if strings.TrimSpace(plan.ApprovedEmptyReason) == "" {
			return fmt.Errorf("empty_ci_plan_without_approval")
		}
	}
	return nil
}

func validateSubject(s Subject) error {
	var oidLen int
	switch s.ObjectFormat {
	case "sha1":
		oidLen = 40
	case "sha256":
		oidLen = 64
	default:
		return fmt.Errorf("invalid_object_format")
	}
	if s.ArtifactDigest != "" {
		if !strings.HasPrefix(s.ArtifactDigest, "sha256:") || !isLowerHexLen(strings.TrimPrefix(s.ArtifactDigest, "sha256:"), 64) {
			return fmt.Errorf("invalid_artifact_digest")
		}
	}
	switch s.Kind {
	case "commit_range":
		if !isLowerHexLen(s.TargetSHA, oidLen) {
			return fmt.Errorf("invalid_target_sha")
		}
		if s.BaseSHA != "" && !isLowerHexLen(s.BaseSHA, oidLen) {
			return fmt.Errorf("invalid_base_sha")
		}
		if s.SourceSHA != "" && !isLowerHexLen(s.SourceSHA, oidLen) {
			return fmt.Errorf("invalid_source_sha")
		}
		if s.MergeResultSHA != "" && !isLowerHexLen(s.MergeResultSHA, oidLen) {
			return fmt.Errorf("invalid_merge_result_sha")
		}
		if s.IndexID != "" || s.HeadOID != "" || s.Unborn || s.LocalRef != "" || s.RemoteRef != "" || s.RemoteOID != "" {
			return fmt.Errorf("unexpected_subject_fields_for_commit_range")
		}
	case "index":
		if !isLowerHexLen(s.IndexID, 64) {
			return fmt.Errorf("invalid_index_id")
		}
		if s.Unborn {
			if s.HeadOID != "" {
				return fmt.Errorf("unborn_index_must_not_have_head_oid")
			}
		} else if !isLowerHexLen(s.HeadOID, oidLen) {
			return fmt.Errorf("invalid_head_oid")
		}
		if s.TargetSHA != "" || s.BaseSHA != "" || s.SourceSHA != "" || s.MergeResultSHA != "" || s.LocalRef != "" || s.RemoteRef != "" || s.RemoteOID != "" {
			return fmt.Errorf("unexpected_subject_fields_for_index")
		}
	case "ref_push":
		if !isLowerHexLen(s.TargetSHA, oidLen) {
			return fmt.Errorf("invalid_target_sha")
		}
		if strings.TrimSpace(s.LocalRef) == "" || strings.TrimSpace(s.RemoteRef) == "" {
			return fmt.Errorf("missing_ref_push_refs")
		}
		if !isLowerHexLen(s.RemoteOID, oidLen) {
			return fmt.Errorf("invalid_remote_oid")
		}
		if s.BaseSHA != "" || s.SourceSHA != "" || s.MergeResultSHA != "" || s.IndexID != "" || s.HeadOID != "" || s.Unborn {
			return fmt.Errorf("unexpected_subject_fields_for_ref_push")
		}
	default:
		return fmt.Errorf("invalid_subject_kind")
	}
	return nil
}

func compareHeaders(plan CheckPlan, bundle ResultBundle) error {
	if bundle.SchemaVersion != SchemaVersion {
		return fmt.Errorf("header_schema_version_mismatch")
	}
	if bundle.RunID != plan.RunID {
		return fmt.Errorf("header_run_id_mismatch")
	}
	if bundle.Stage != plan.Stage {
		return fmt.Errorf("header_stage_mismatch")
	}
	if bundle.PolicyDigest != plan.PolicyDigest {
		return fmt.Errorf("header_policy_digest_mismatch")
	}
	if bundle.ToolDigest != plan.ToolDigest {
		return fmt.Errorf("header_tool_digest_mismatch")
	}
	if bundle.Subject != plan.Subject {
		return fmt.Errorf("header_subject_mismatch")
	}
	return nil
}

func validateResultShape(r CheckResult) error {
	if strings.TrimSpace(r.CheckID) == "" || len(r.CheckID) > MaxCheckIDLen {
		return fmt.Errorf("invalid_check_id")
	}
	if len(r.Module) > MaxModuleLen {
		return fmt.Errorf("invalid_module")
	}
	if !r.Status.Valid() {
		return fmt.Errorf("invalid_status")
	}
	if r.ExecutedCount < 0 || r.SkippedCount < 0 {
		return fmt.Errorf("negative_counts")
	}
	if len(r.Reason) > MaxReasonLen {
		return fmt.Errorf("reason_too_long")
	}
	if !isSafeEvidenceRef(r.EvidenceRef) {
		return fmt.Errorf("invalid_evidence_ref")
	}
	return nil
}

func isSafeEvidenceRef(ref string) bool {
	if ref == "" {
		return true
	}
	if len(ref) > MaxEvidenceRef {
		return false
	}
	if strings.Contains(ref, "://") || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

func isLowerHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func truncateSafe(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// Wire DTOs using pointers to strictly distinguish missing/null from explicit empty/zero/false.

type checkPlanWire struct {
	SchemaVersion       *int                   `json:"schema_version"`
	RunID               *string                `json:"run_id"`
	Stage               *string                `json:"stage"`
	Subject             *subjectWire           `json:"subject"`
	PolicyDigest        *string                `json:"policy_digest"`
	ToolDigest          *string                `json:"tool_digest"`
	Expectations        []checkExpectationWire `json:"expectations"`
	ApprovedEmptyReason *string                `json:"approved_empty_reason"`
}

type subjectWire struct {
	Kind           *string `json:"kind"`
	ObjectFormat   *string `json:"object_format"`
	TargetSHA      *string `json:"target_sha"`
	BaseSHA        *string `json:"base_sha"`
	SourceSHA      *string `json:"source_sha"`
	MergeResultSHA *string `json:"merge_result_sha"`
	IndexID        *string `json:"index_id"`
	HeadOID        *string `json:"head_oid"`
	Unborn         *bool   `json:"unborn"`
	LocalRef       *string `json:"local_ref"`
	RemoteRef      *string `json:"remote_ref"`
	RemoteOID      *string `json:"remote_oid"`
	ArtifactDigest *string `json:"artifact_digest"`
}

type checkExpectationWire struct {
	CheckID                *string `json:"check_id"`
	Module                 *string `json:"module"`
	Required               *bool   `json:"required"`
	Level                  *string `json:"level"`
	Applicable             *bool   `json:"applicable"`
	ApplicabilityReason    *string `json:"applicability_reason"`
	RequireNonzeroExecuted *bool   `json:"require_nonzero_executed"`
	AllowDefer             *bool   `json:"allow_defer"`
}

type resultBundleWire struct {
	SchemaVersion *int              `json:"schema_version"`
	RunID         *string           `json:"run_id"`
	Stage         *string           `json:"stage"`
	Subject       *subjectWire      `json:"subject"`
	PolicyDigest  *string           `json:"policy_digest"`
	ToolDigest    *string           `json:"tool_digest"`
	Results       []checkResultWire `json:"results"`
}

type checkResultWire struct {
	CheckID       *string `json:"check_id"`
	Module        *string `json:"module"`
	Status        *string `json:"status"`
	ExecutedCount *int64  `json:"executed_count"`
	SkippedCount  *int64  `json:"skipped_count"`
	Reason        *string `json:"reason"`
	EvidenceRef   *string `json:"evidence_ref"`
}

func (w checkPlanWire) toPlan() (CheckPlan, error) {
	if w.SchemaVersion == nil || w.RunID == nil || w.Stage == nil || w.Subject == nil ||
		w.PolicyDigest == nil || w.ToolDigest == nil || w.Expectations == nil || w.ApprovedEmptyReason == nil {
		return CheckPlan{}, fmt.Errorf("missing_required_plan_field")
	}
	sub, err := w.Subject.toSubject()
	if err != nil {
		return CheckPlan{}, err
	}
	exps := make([]CheckExpectation, 0, len(w.Expectations))
	for _, ew := range w.Expectations {
		if ew.CheckID == nil || ew.Module == nil || ew.Required == nil || ew.Level == nil ||
			ew.Applicable == nil || ew.RequireNonzeroExecuted == nil || ew.AllowDefer == nil {
			return CheckPlan{}, fmt.Errorf("missing_required_expectation_field")
		}
		if !*ew.Applicable && ew.ApplicabilityReason == nil {
			return CheckPlan{}, fmt.Errorf("missing_applicability_reason")
		}
		reason := ""
		if ew.ApplicabilityReason != nil {
			reason = *ew.ApplicabilityReason
		}
		exps = append(exps, CheckExpectation{
			CheckID:                *ew.CheckID,
			Module:                 *ew.Module,
			Required:               *ew.Required,
			Level:                  *ew.Level,
			Applicable:             *ew.Applicable,
			ApplicabilityReason:    reason,
			RequireNonzeroExecuted: *ew.RequireNonzeroExecuted,
			AllowDefer:             *ew.AllowDefer,
		})
	}
	p := CheckPlan{
		SchemaVersion:       *w.SchemaVersion,
		RunID:               *w.RunID,
		Stage:               *w.Stage,
		Subject:             sub,
		PolicyDigest:        *w.PolicyDigest,
		ToolDigest:          *w.ToolDigest,
		Expectations:        exps,
		ApprovedEmptyReason: *w.ApprovedEmptyReason,
	}
	if err := ValidatePlan(p); err != nil {
		return CheckPlan{}, err
	}
	return p, nil
}

func (w resultBundleWire) toBundle() (ResultBundle, error) {
	if w.SchemaVersion == nil || w.RunID == nil || w.Stage == nil || w.Subject == nil ||
		w.PolicyDigest == nil || w.ToolDigest == nil || w.Results == nil {
		return ResultBundle{}, fmt.Errorf("missing_required_bundle_field")
	}
	sub, err := w.Subject.toSubject()
	if err != nil {
		return ResultBundle{}, err
	}
	if *w.SchemaVersion != SchemaVersion {
		return ResultBundle{}, fmt.Errorf("unsupported_bundle_schema_version")
	}
	if err := validateSubject(sub); err != nil {
		return ResultBundle{}, err
	}
	results := make([]CheckResult, 0, len(w.Results))
	for _, rw := range w.Results {
		// reason and evidence_ref are strictly required (may be "", never missing or null).
		if rw.CheckID == nil || rw.Module == nil || rw.Status == nil ||
			rw.ExecutedCount == nil || rw.SkippedCount == nil ||
			rw.Reason == nil || rw.EvidenceRef == nil {
			return ResultBundle{}, fmt.Errorf("missing_required_result_field")
		}
		cr := CheckResult{
			CheckID:       *rw.CheckID,
			Module:        *rw.Module,
			Status:        Status(*rw.Status),
			ExecutedCount: *rw.ExecutedCount,
			SkippedCount:  *rw.SkippedCount,
			Reason:        *rw.Reason,
			EvidenceRef:   *rw.EvidenceRef,
		}
		if err := validateResultShape(cr); err != nil {
			return ResultBundle{}, err
		}
		results = append(results, cr)
	}
	return ResultBundle{
		SchemaVersion: *w.SchemaVersion,
		RunID:         *w.RunID,
		Stage:         *w.Stage,
		Subject:       sub,
		PolicyDigest:  *w.PolicyDigest,
		ToolDigest:    *w.ToolDigest,
		Results:       results,
	}, nil
}

func (s subjectWire) toSubject() (Subject, error) {
	if s.Kind == nil || s.ObjectFormat == nil {
		return Subject{}, fmt.Errorf("missing_subject_kind_or_object_format")
	}
	out := Subject{
		Kind:         *s.Kind,
		ObjectFormat: *s.ObjectFormat,
	}
	if s.TargetSHA != nil {
		out.TargetSHA = *s.TargetSHA
	}
	if s.BaseSHA != nil {
		out.BaseSHA = *s.BaseSHA
	}
	if s.SourceSHA != nil {
		out.SourceSHA = *s.SourceSHA
	}
	if s.MergeResultSHA != nil {
		out.MergeResultSHA = *s.MergeResultSHA
	}
	if s.IndexID != nil {
		out.IndexID = *s.IndexID
	}
	if s.HeadOID != nil {
		out.HeadOID = *s.HeadOID
	}
	if s.Unborn != nil {
		out.Unborn = *s.Unborn
	}
	if s.LocalRef != nil {
		out.LocalRef = *s.LocalRef
	}
	if s.RemoteRef != nil {
		out.RemoteRef = *s.RemoteRef
	}
	if s.RemoteOID != nil {
		out.RemoteOID = *s.RemoteOID
	}
	if s.ArtifactDigest != nil {
		out.ArtifactDigest = *s.ArtifactDigest
	}
	return out, nil
}
