# Product readiness implementation

Approved scope: ship pinned Git tools on all four runtime targets, implement
one-command repository setup, bind generic architecture policy to confirmed
repository packages, and require real CLI-host evidence before stable release.
The conversation's approved plan is the specification.

## Constraints

- Preserve four-state verdict schema 1, trust boundaries, manual configuration,
  and user data. Never weaken rules to make acceptance green.
- No third-party Go dependencies. Public commits and fixtures use generic names.
- Work on feat/product-readiness in both runtime and rules repositories.
- Stable promotion requires fresh real-host evidence; missing credentials or
  runners remain UNVERIFIED. Do not publish an unverified stable release.

### Task 1: Pinned delivery and manifest discovery

Ship Gitleaks 8.30.1 and Lefthook 2.3.3 with upstream archive digests and licenses.
Share manifest discovery across doctor/check/setup; invalid explicit manifests
never fall back. Add controlled default Gitleaks assets to the rules pack.
Verify: Python downloader self-check, shell syntax, Go runtime/doctor/CLI tests.
Expected: all targeted checks exit 0; tampered downloads rejected.

### Task 2: Repository setup

Add a Go setup command with preview/apply/check/uninstall and client selection.
Use existing init/sync planners. Preflight conflicts before writes, install
managed Git hooks through pinned Lefthook, force pre-commit, preserve stdin and
arguments, and track ownership for rollback/uninstall. Thin shell wrappers.
No apply with placeholders. Partial architecture confirmation returns 1.
Verify: setup/init/sync/CLI regression and real Git fixture tests.
Expected: positive paths exit 0/1 as documented; unsafe paths exit 2 without loss.

### Task 3: Architecture bindings

Scan source packages into candidates only. Confirmed bindings support multiple
roots and role mappings; protected rules explicitly declare bindable prefixes.
Preserve policy constants and switches. Pin CI bindings with a trusted digest.
Runner report schema 2 adds per-rule match counts; preserve verdict schema 1.
Verify: Go boundary tests, Java runner tests, rules pack packaging checks.
Expected: all pass; zero/partial scope is UNCOVERED; violations stay VIOLATION.

### Task 4: Readiness, evidence and release gates

Add stage-specific doctor readiness. Real host evidence binds runtime/rules/
bindings/hook/client identity; replay never counts as host evidence. Add four-
platform package/Git/CI smoke and a two-host CLI acceptance matrix. Prepare a
0.4.0 candidate; promote only after required real-host evidence is complete.
Verify: full Go race/vet, Java tests, script self-checks and available native
smokes; record unavailable environments instead of inventing passes.
Expected: automated checks pass and evidence gaps block stable promotion.

## Review focus

Manifest conflicts, unsafe Git hooks directories, manual-content preservation,
rollback, role substitution retaining static policy, strict report compatibility,
binding digest approval, and stale/replayed host evidence rejection.
