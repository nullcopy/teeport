# Contributing

Teeport has offline-tested components, not a deployable service.
Read the [design index](docs/design/README.md)
and [requirements](docs/design/requirements.md) before an implementation task.
Normative specifications describe the target, not currently verified software.

See the [implementation roadmap](docs/design/execution.md) for dependencies and
the [acceptance rubric](docs/design/acceptance.md) for grading.

## Documentation checks

Python 3.11 or newer is sufficient; no third-party packages are required:

```sh
python3 scripts/check_docs.py
python3 -m unittest discover -s tests/licenses -p 'test_*.py'
git diff --check
```

With Nix, a pinned environment can supply Python:

```sh
nix shell github:NixOS/nixpkgs/1ec21f6ee4970c41e0824c539c52a50e91fab898#python3 \
  --command python3 scripts/check_docs.py
```

The checker validates required documents, local Markdown links/anchors,
JSON/JSONC/TOML examples, root TOML syntax, and exact requirement-to-rubric
coverage. It does not validate runtime behavior, OpenCode schema compatibility,
Nix evaluation, remote links, or the security of a design. Those need the
specified independent reviews and implementation tests.

Use valid complete configuration examples in `json`, `jsonc`, and `toml`
fences. Use `text` for deliberately incomplete grammar or pseudocode.
Requirement and acceptance tables use one first-column row per stable ID.

## Implementation constraints

Use pinned, unmodified cryptographic and attestation dependencies. Never
persist or log credentials, conversation content, decrypted outputs, or
upstream error bodies. Fixtures and public evidence use synthetic data and
sanitized summaries.

Required admission checks fail before inference. No diagnostic result can
authorize inference, and no protocol failure may trigger a plaintext fallback.
Legacy Venice E2EE assumes Venice does not actively tamper with traffic.

Live evaluation is separately budgeted and uses predefined synthetic workflows.
Routine CI is offline and credential-free.

Comments and documentation state current facts without conversational history.
Specification changes need an explicit decision record and updated acceptance
procedures. A failing implementation cannot silently lower its own rubric.
