package verdict

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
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
	if bundle != nil && bundle.Metrics != nil {
		m := *bundle.Metrics
		report.Metrics = &m
	} else if len(report.Items) > 0 {
		report.Metrics = computeMetricsFromItems(report.Items, bundle)
	}
	return report
}

// ComputeBundleMetrics computes deterministic, non-sensitive summary metrics
// (counts, rates, nearest-rank P50/P95 duration) for a set of check results.
func ComputeBundleMetrics(results []CheckResult) *BundleMetrics {
	m := &BundleMetrics{TotalChecks: len(results)}
	if len(results) == 0 {
		return m
	}
	durations := make([]int64, 0, len(results))
	for _, r := range results {
		switch r.Status {
		case StatusPass:
			m.PassCount++
		case StatusViolation:
			m.ViolationCount++
		case StatusUncovered:
			m.UncoveredCount++
			m.DegradedCount++
		case StatusError:
			m.ErrorCount++
			m.DegradedCount++
		}
		if r.DurationMs >= 0 {
			durations = append(durations, r.DurationMs)
		}
	}
	total := float64(m.TotalChecks)
	m.UncoveredRate = float64(m.UncoveredCount) / total
	m.DegradedRate = float64(m.DegradedCount) / total
	m.DurationP50Ms = percentileInt64(durations, 50)
	m.DurationP95Ms = percentileInt64(durations, 95)
	return m
}

func computeMetricsFromItems(items []ReportItem, bundle *ResultBundle) *BundleMetrics {
	durByKey := make(map[checkKey]int64)
	if bundle != nil {
		for _, r := range bundle.Results {
			if r.DurationMs >= 0 {
				durByKey[checkKey{checkID: r.CheckID, module: r.Module}] = r.DurationMs
			}
		}
	}
	results := make([]CheckResult, 0, len(items))
	for _, it := range items {
		results = append(results, CheckResult{
			CheckID:    it.CheckID,
			Module:     it.Module,
			Status:     it.Status,
			DurationMs: durByKey[checkKey{checkID: it.CheckID, module: it.Module}],
		})
	}
	return ComputeBundleMetrics(results)
}

func percentileInt64(vals []int64, pct int) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := make([]int64, len(vals))
	copy(cp, vals)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	// Nearest-rank percentile: ceil(pct/100 * N), 1-indexed.
	idx := (pct*len(cp) + 99) / 100
	if idx < 1 {
		idx = 1
	}
	if idx > len(cp) {
		idx = len(cp)
	}
	return cp[idx-1]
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

// ValidatePolicyUpgrade verifies that upgrading a CheckPlan (for example promoting
// rules from warn -> block) never shrinks the expected check set or weakens any
// existing expectation (cannot delete entries, switch applicable true -> false,
// switch required true -> false, or downgrade level block -> warn/off or warn -> off).
func ValidatePolicyUpgrade(oldPlan, newPlan CheckPlan) error {
	if err := ValidatePlan(oldPlan); err != nil {
		return fmt.Errorf("invalid_old_plan: %w", err)
	}
	if err := ValidatePlan(newPlan); err != nil {
		return fmt.Errorf("invalid_new_plan: %w", err)
	}
	levelRank := func(lvl string) int {
		switch lvl {
		case "block":
			return 2
		case "warn":
			return 1
		case "off":
			return 0
		default:
			return -1
		}
	}
	newByKey := make(map[checkKey]CheckExpectation, len(newPlan.Expectations))
	for _, exp := range newPlan.Expectations {
		newByKey[checkKey{checkID: exp.CheckID, module: exp.Module}] = exp
	}
	for _, oldExp := range oldPlan.Expectations {
		k := checkKey{checkID: oldExp.CheckID, module: oldExp.Module}
		newExp, exists := newByKey[k]
		if !exists {
			return fmt.Errorf("policy_upgrade_removed_expectation")
		}
		if oldExp.Applicable && !newExp.Applicable {
			return fmt.Errorf("policy_upgrade_disabled_expectation")
		}
		if oldExp.Required && !newExp.Required {
			return fmt.Errorf("policy_upgrade_downgraded_required")
		}
		if levelRank(newExp.Level) < levelRank(oldExp.Level) {
			return fmt.Errorf("policy_upgrade_downgraded_level")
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
	if r.ExecutedCount < 0 || r.SkippedCount < 0 || r.DurationMs < 0 {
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
	SchemaVersion *int               `json:"schema_version"`
	RunID         *string            `json:"run_id"`
	Stage         *string            `json:"stage"`
	Subject       *subjectWire       `json:"subject"`
	PolicyDigest  *string            `json:"policy_digest"`
	ToolDigest    *string            `json:"tool_digest"`
	Results       []checkResultWire  `json:"results"`
	Metrics       *bundleMetricsWire `json:"metrics,omitempty"`
}

type bundleMetricsWire struct {
	TotalChecks    *int     `json:"total_checks"`
	PassCount      *int     `json:"pass_count"`
	ViolationCount *int     `json:"violation_count"`
	UncoveredCount *int     `json:"uncovered_count"`
	ErrorCount     *int     `json:"error_count"`
	DegradedCount  *int     `json:"degraded_count"`
	UncoveredRate  *float64 `json:"uncovered_rate"`
	DegradedRate   *float64 `json:"degraded_rate"`
	DurationP50Ms  *int64   `json:"duration_p50_ms"`
	DurationP95Ms  *int64   `json:"duration_p95_ms"`
}

type checkResultWire struct {
	CheckID       *string `json:"check_id"`
	Module        *string `json:"module"`
	Status        *string `json:"status"`
	ExecutedCount *int64  `json:"executed_count"`
	SkippedCount  *int64  `json:"skipped_count"`
	Reason        *string `json:"reason"`
	EvidenceRef   *string `json:"evidence_ref"`
	DurationMs    *int64  `json:"duration_ms,omitempty"`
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
		var dur int64
		if rw.DurationMs != nil {
			dur = *rw.DurationMs
		}
		cr := CheckResult{
			CheckID:       *rw.CheckID,
			Module:        *rw.Module,
			Status:        Status(*rw.Status),
			ExecutedCount: *rw.ExecutedCount,
			SkippedCount:  *rw.SkippedCount,
			Reason:        *rw.Reason,
			EvidenceRef:   *rw.EvidenceRef,
			DurationMs:    dur,
		}
		if err := validateResultShape(cr); err != nil {
			return ResultBundle{}, err
		}
		results = append(results, cr)
	}
	var metrics *BundleMetrics
	if w.Metrics != nil {
		m, mErr := w.Metrics.toMetrics()
		if mErr != nil {
			return ResultBundle{}, mErr
		}
		if err := validateMetricsConsistency(*m, results); err != nil {
			return ResultBundle{}, err
		}
		metrics = m
	}
	return ResultBundle{
		SchemaVersion: *w.SchemaVersion,
		RunID:         *w.RunID,
		Stage:         *w.Stage,
		Subject:       sub,
		PolicyDigest:  *w.PolicyDigest,
		ToolDigest:    *w.ToolDigest,
		Results:       results,
		Metrics:       metrics,
	}, nil
}

func (mw bundleMetricsWire) toMetrics() (*BundleMetrics, error) {
	if mw.TotalChecks == nil || mw.PassCount == nil || mw.ViolationCount == nil ||
		mw.UncoveredCount == nil || mw.ErrorCount == nil || mw.DegradedCount == nil ||
		mw.UncoveredRate == nil || mw.DegradedRate == nil ||
		mw.DurationP50Ms == nil || mw.DurationP95Ms == nil {
		return nil, fmt.Errorf("missing_required_metrics_field")
	}
	if *mw.TotalChecks < 0 || *mw.PassCount < 0 || *mw.ViolationCount < 0 ||
		*mw.UncoveredCount < 0 || *mw.ErrorCount < 0 || *mw.DegradedCount < 0 ||
		*mw.DurationP50Ms < 0 || *mw.DurationP95Ms < 0 {
		return nil, fmt.Errorf("invalid_metrics_negative_value")
	}
	if math.IsNaN(*mw.UncoveredRate) || math.IsInf(*mw.UncoveredRate, 0) || *mw.UncoveredRate < 0 || *mw.UncoveredRate > 1 ||
		math.IsNaN(*mw.DegradedRate) || math.IsInf(*mw.DegradedRate, 0) || *mw.DegradedRate < 0 || *mw.DegradedRate > 1 {
		return nil, fmt.Errorf("invalid_metrics_rate")
	}
	return &BundleMetrics{
		TotalChecks:    *mw.TotalChecks,
		PassCount:      *mw.PassCount,
		ViolationCount: *mw.ViolationCount,
		UncoveredCount: *mw.UncoveredCount,
		ErrorCount:     *mw.ErrorCount,
		DegradedCount:  *mw.DegradedCount,
		UncoveredRate:  *mw.UncoveredRate,
		DegradedRate:   *mw.DegradedRate,
		DurationP50Ms:  *mw.DurationP50Ms,
		DurationP95Ms:  *mw.DurationP95Ms,
	}, nil
}

func validateMetricsConsistency(m BundleMetrics, results []CheckResult) error {
	if m.TotalChecks != len(results) {
		return fmt.Errorf("invalid_metrics_total_mismatch")
	}
	var pass, viol, uncov, errCnt int
	for _, r := range results {
		switch r.Status {
		case StatusPass:
			pass++
		case StatusViolation:
			viol++
		case StatusUncovered:
			uncov++
		case StatusError:
			errCnt++
		}
	}
	degraded := uncov + errCnt
	if m.PassCount != pass || m.ViolationCount != viol ||
		m.UncoveredCount != uncov || m.ErrorCount != errCnt ||
		m.DegradedCount != degraded {
		return fmt.Errorf("invalid_metrics_count_mismatch")
	}
	if m.PassCount+m.ViolationCount+m.UncoveredCount+m.ErrorCount != m.TotalChecks {
		return fmt.Errorf("invalid_metrics_count_mismatch")
	}
	var wantUncovRate, wantDegRate float64
	if m.TotalChecks > 0 {
		total := float64(m.TotalChecks)
		wantUncovRate = float64(uncov) / total
		wantDegRate = float64(degraded) / total
	}
	const eps = 1e-9
	if math.Abs(m.UncoveredRate-wantUncovRate) > eps || math.Abs(m.DegradedRate-wantDegRate) > eps {
		return fmt.Errorf("invalid_metrics_rate_mismatch")
	}
	return nil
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
