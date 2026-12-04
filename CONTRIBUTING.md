# Contributing

This guide applies to human and automated contributors.

The daemon/CLI, isolated CPU/boot worker and test-only encrypted socket backend
are implemented. Five stock compatibility VMs and a separate expression-based
actual SDK-to-daemon fixture VM have scoped passes. The restored named check
fails for an unclassified cause; one targeted diagnostic passes without
regrading that failure or qualifying the full named check. None establishes
production deployability, complete verifier containment or a usable real route.
Teeport tracks packageable engineering, deployable-for-use delivery, offline
qualification, live model/tool compliance and actual deployment separately in
[qualification](docs/qualification/phase2.md).
Read the [design index](docs/design/README.md)
and [requirements](docs/design/requirements.md) before an implementation task.
Normative specifications are contracts, not evidence of implemented behavior.

See the [implementation roadmap](docs/design/execution.md) for dependencies and
the [acceptance rubric](docs/design/acceptance.md) for grading.

## Working on a change

- Read the relevant design specifications and component README before editing.
  Keep protocol handling, attestation verification, policy, and conversation
  translation separate.
- Inspect the working tree before making changes. Preserve unrelated work and
  keep edits within the assigned scope.
- Keep changes in atomic, logically coherent commits. Include relevant tests
  and documentation with the behavior they describe.
- Run the applicable offline checks below and the affected component's tests.
  Report exact commands, outcomes, skipped checks, and blockers. Passing
  component tests is not full runtime qualification or evidence of deployment.
  Report packageability, usable-route readiness and offline qualification
  independently of unrun live checks. Missing reviewed approval/configuration
  material prevents ready-for-use; a universally denying daemon is not a
  deployable MVP.
- Do not use credentials, real conversations, or live inference for routine
  development. Live evaluation needs a separately authorized scope and budget.

## Documentation checks

Run these from the repository root. Python 3.11 or newer is sufficient;
no third-party packages are required:

```sh
python3 scripts/check_docs.py
python3 scripts/check_dependencies.py
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 -m unittest discover -s tests/licenses -p 'test_*.py'
git diff --check
```

On `x86_64-linux`, the pinned default Nix development shell supplies Rust 1.88,
Cargo, rustfmt, Clippy, Python and pkg-config. It does not include the heavier
audit/VM tools. Prefix any Python command above as follows:

```sh
nix develop --offline --no-update-lock-file \
  --command python3 scripts/check_docs.py
```

The optional qualification shell adds cargo-audit, nixfmt, QEMU, jq and curl:

```sh
nix develop .#qualification --offline --no-update-lock-file
```

Tool availability is not evidence that a named check or VM passed. Select named
flake checks separately; do not use the default shell as proof of qualification.

Offline Nix commands require the pinned inputs and build dependencies to be
available locally. Missing inputs are a check blocker, not a reason to update
lockfiles or silently use different dependencies.

The documentation checker validates required documents, local Markdown links/anchors,
JSON/JSONC/TOML examples, root TOML syntax, and exact requirement-to-rubric
coverage. It does not validate runtime behavior, OpenCode schema compatibility,
Nix evaluation, remote links, or the security of a design. Those need the
specified independent reviews and implementation tests.

The dependency checker validates direct Cargo pins and lock source/checksum
identities. It does not establish toolchain compatibility, advisory clearance,
or verifier correctness. Dependency changes must follow the
[dependency manifest](docs/design/dependencies.md) and retain reviewed pins.

Use valid complete configuration examples in `json`, `jsonc`, and `toml`
fences. Use `text` for deliberately incomplete grammar or pseudocode.
Requirement and acceptance tables use one first-column row per stable ID.

## Component checks

Use the affected component's README and the
[verification specification](docs/design/verification.md) to select tests.
The flake's named `checks.x86_64-linux` outputs define pinned offline checks,
including component, sandbox, fixture, and dependency checks. For example:

```sh
nix build --offline --no-update-lock-file .#checks.x86_64-linux.documentation
```

Run additional affected checks for implementation changes. A documentation or
pin check does not substitute for behavioral, containment, or independent
acceptance evidence.

## Implementation constraints

Use pinned, unmodified cryptographic and attestation dependencies. Never
persist or log credentials, conversation content, decrypted outputs, or
upstream error bodies. Fixtures and public evidence use synthetic data and
sanitized summaries.

Required attestation and admission checks fail closed before inference. No
diagnostic result can authorize inference, and no protocol failure may trigger
a plaintext fallback.
Legacy Venice E2EE assumes Venice does not actively tamper with traffic.

Read [decision 0006](docs/design/decisions/0006-limited-assurance-operating-contract.md)
before changing assurance or sequencing. Keep `legacy-confidential-v1` strict.
Only the explicit `legacy-operator-trusted-route-v1` profile accepts unknown
attachment/complete serving route under operator trust. Neither profile waives
independent workload provenance, CPU/GPU authenticity/state, challenge/exact-key
binding, time or revocation. Keep strict negative tests and add profile-difference
tests; do not delete failures to manufacture a green contract.

Complete independently executable daemon, stock-client, deployment-package and
offline/VM work without waiting for live route evidence. Do not modify OpenCode:
automatic client reexecution/continuation and duplicate cost are documented
residual risks. Teeport itself must never retry inference. Do not introduce
deduplication or exactly-once claims without a separate implemented contract.

Live evaluation is separately budgeted and uses predefined synthetic workflows.
Routine CI is offline and credential-free.

Comments and documentation state current facts without conversational history.
Specification changes need an explicit decision record and updated acceptance
procedures. A failing implementation cannot silently lower its own rubric.
