# Repository onboarding and acceptance

## Candidate installation

The stable defaults remain 0.3.8 / 2026.12.1 until promotion. Candidate tags
carry final-version filenames so verified bytes can be promoted without a rebuild.
Use the existing URL overrides to opt in:

```bash
XZHI_VERSION=0.4.0 XZHI_RULES_VERSION=2026.12.2 \
XZHI_RUNTIME_URL=https://github.com/codebaorg/xiezhi/releases/download/v0.4.0-rc.2 \
XZHI_RULES_URL=https://github.com/codebaorg/xzhi-rules/releases/download/v2026.12.2-rc.1 \
bash scripts/install.sh
```

On Windows pass `-Version 0.4.0 -RulesVersion 2026.12.2`, and the same release
directory URLs through `-RuntimeUrl` and `-RulesUrl` to `scripts/install.ps1`.
Git and a business build JDK remain external prerequisites. Gitleaks 8.30.1,
Lefthook 2.3.3, private JRE 21, PMD and the two Java runners are bundled.

## Setup and ownership

`xzhi setup --repo <repo>` previews; `--apply` applies; `--check` detects drift;
`--uninstall` removes owned content. Shell/PowerShell wrappers explicitly apply
by default. `--client all|claude|codex` selects generated client files. Changing
that selection on an already managed repository requires uninstall/reinstall.

Setup uses the existing init/sync planners and checks all conflicts before writes.
It fills trusted tool paths and SHA-256 values from the current runtime manifest,
and default Gitleaks config/approved ignore paths from the verified rules pack.
An explicit external Gitleaks binary also requires an explicit trusted digest.
Existing manual configuration is preserved; unknown hooks, modified owned hooks,
custom `core.hooksPath` and shared worktree hooks refuse automatic installation.

Git entries call the pinned launcher, which verifies tools before dispatching to
Lefthook. `--force` covers pure type changes and `--no-auto-install` prevents
Lefthook from replacing the managed entries. Commit-message arguments and push
stdin are forwarded. Installed hook ownership is recorded in
`.git/xzhi-setup-state.json`, so machine-specific paths are not committed.
Failed operations restore affected
files; setup uses the existing init/sync backups for pre-existing configuration.
If rollback fails, the command reports `setup_rollback_failed` and preserves backups.

Exit codes: 0 = requested operation complete, 1 = drift or architecture confirmation
still required, 2 = conflict/error. Architecture awaiting confirmation is a permitted
partial result: working Git setup stays installed, but the repository is not fully
accepted. Installing Git hooks does not trust Agent hooks or validate a real host.

## Architecture binding

Scan output is a candidate, never an automatically enabled architecture policy.
The scanner reads source package declarations, excludes hidden/generated/build/
vendor directories and reports missing roles as empty lists. It does not infer
package roots from Maven group IDs. Review candidates and supply a confirmed file:

```json
{
  "schema_version": 1,
  "base_packages": ["org.demo"],
  "domain_packages": ["org.demo.domain"],
  "service_packages": ["org.demo.service"],
  "infra_packages": ["org.demo.infra"]
}
```

All role lists must be nonempty, unique valid package prefixes within the declared
roots. Multiple roots are supported; package cycles are evaluated on their union.
Setup writes confirmed bytes to `.xiezhi/archunit-bindings.json`. No bindings are
written when the user only previews or has not supplied confirmation.

Only prefixes explicitly declared by the locked
`archunit/binding-policy.json` can be replaced. Substitution is exact, not an
arbitrary prefix rewrite. Static forbidden dependencies, rule switches and
severity remain controlled by policy. Old packs without binding declarations
require upgrade; passing a repository `--archunit-config` cannot override a locked
rules-pack asset. Architectures without a required layer need an explicitly
approved applicability decision in the trusted plan, not an empty-list bypass.

CI requires `--archunit-bindings-sha256` from protected configuration, alongside
the approved plan. Never derive that approved value from the branch being checked.
The effective policy digest is SHA-256 of the UTF-8 byte concatenation
`xzhi-policy-v1`, NUL, rules-manifest digest, NUL, binding-file digest; the setup
JSON `policy_digest` provides the value for the protected plan. A digest mismatch
fails before launching Java tools. The materialized config is temporary and is
removed after checking.

ArchUnit report schema 2 keeps `executed_count` as imported classes and adds
`rule_coverage` with matched class counts per enabled rule. Zero coverage stays
UNCOVERED; actual violations take priority. Schema 1 remains readable but lacks
complete coverage evidence. With `--results-out results.json`, schema 2 coverage
details are written to `results.json.evidence.json`, keyed by `evidence_ref`.
The outer verdict schema and its four states remain unchanged.

## Readiness and real hosts

```bash
xzhi doctor --repo . --stage pre-commit --strict --json
xzhi doctor --repo . --stage ci --strict --json
xzhi doctor --repo . --stage agent --strict --evidence-dir /path/to/receipts --json
```

The pre-commit stage checks Git wiring and trusted Git tools; it does not require
host evidence. CI readiness checks installed Java tools and confirmed bindings;
actual rule coverage is established by running CI, not doctor. Agent readiness
requires current real-host receipts. Missing or stale evidence is UNVERIFIED.

`scripts/host-acceptance.py` prepares a disposable fixture and wraps the generated
hooks to record bounded event metadata. A valid hook response must include the
fixture's JSON syntax finding before the harness adds an event-specific proof
marker. Each run uses a fresh marker. PostToolUse proof must appear in an
assistant response and Stop proof in a host display entry. For Codex the
harness reads the app-server notifications used by the terminal UI. For Claude
it reads informational notices from the CLI stream. Raw hook output events and
transcripts do not count. The receipt covers the instrumented fixture
definitions.

For each client, OS and architecture:

1. Run `prepare --bundle <installed-bundle> --rules <pack> --archive <original-archive>
   --client claude|codex --out <new-fixture-directory>`. The harness compares the
   installed launcher and tools to the original archive.
2. Run `run --out <fixture-directory> --phase untrusted` before granting trust.
   Claude opens its normal interactive client. Decline the project trust prompt,
   exit, and confirm that you observed it. Codex runs the edit with hooks
   untrusted and checks that the edit succeeds without hook execution.
3. For Codex, open the repository and complete normal project/Hook trust.
   Run phase `trusted` to record the initial successful edit and both findings.
   On Claude this phase first opens the interactive client so you can observe
   and accept the project trust prompt before the headless edit.
4. Run phase `changed` before accepting the changed definitions. Codex must
   finish the edit while skipping the changed hooks. Claude's trust is at the
   project level, so its changed hooks must run with both findings.
5. Complete any required definition review in the client, then run phase
   `trusted` again to produce a receipt. If the client version, fixture inputs
   or harness changes, start with a fresh fixture.

Receipts bind runtime manifest, original runtime archive, rules, bindings, exact
Hook definition, harness, client version, OS and architecture. Replays, missing
events, unconsumed feedback, nonzero exits and stderr invalidate acceptance.
They must come from trusted test infrastructure; local JSON is not a signature
or an independent trust root.

## Release gates

Pull requests and candidate builds run native product smoke on all four targets:
real clean/blocked commits, pure type changes, push stdin, PMD discovery without
an override, non-example ArchUnit bindings, rule coverage and uninstall. Candidate
tags publish prereleases only; manually pushing a stable tag cannot publish a
stable runtime through that workflow.

Prepare normally trusted fixtures on acceptance runners under
`<XZHI_ACCEPTANCE_ROOT>/<candidate-tag>/<target>/<client>`. Each runner needs labels
`self-hosted`, `xzhi-acceptance`, and its target (`darwin-arm64`, `linux-amd64`,
`linux-arm64`, `windows-amd64`). Dispatch `Real CLI Host Acceptance` from protected
main. It reruns both real clients and uploads only receipts. No prepared runner
means that target remains unverified.

`Promote Verified Candidate` requires a successful protected host workflow,
candidate source identical to protected main, all eight current receipts and
matching archive/rules/binding/harness digests. It copies the exact candidate
bytes to a stable release without rebuilding. The compatible stable rules pack
must already be published and match the approved manifest digest. It then opens
a defaults-update PR; merge that PR to switch the installer defaults as a pair.
Until these gates pass, retain the existing stable runtime/rules defaults.

Product capability acceptance and business compliance are separate. Detecting a
real violation is successful detection, not a reason to weaken a rule or claim
the business code complies. Public fixtures and reports must use generic names;
business-specific mapping and detailed results stay in their controlled repository.
