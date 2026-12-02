# Contributing

Teeport is in the design phase. Read the [design index](docs/design/README.md)
and [requirements](docs/design/requirements.md) before an implementation task.
Normative specifications describe the target, not currently verified software.

## Workspace

Use [gwt](https://github.com/nullcopy/gwt) to keep Git data and branch worktrees
in one workspace:

```sh
gwt clone https://github.com/nullcopy/teeport.git
cd teeport/main
gwt add -c my-task main
gwt switch my-task
```

```text
teeport/
  .bare/       shared Git data
  .git         pointer to .bare
  main/        integration worktree
  my-task/     task branch worktree
```

`gwt` is a sourced shell function, not a standalone executable. Its README
documents shell installation. An ordinary Git checkout also works for
contributions; this layout is the project's delegation convention.

## Task ownership

- Each agent works only in its assigned branch/worktree and owned files.
- Coordinate shared interfaces before implementation. The integrator owns
  shared manifests, lockfiles, requirements, and the architecture.
- Commit coherent changes separately; report commit IDs and verification.
- Do not push or merge another task's work. The integrator reviews and merges
  completed assignments.
- A separate reviewer evaluates the requirement-specific evidence.
- Keep worktrees until their work is integrated. Remove only clean worktrees;
  deleting a worktree is not permission to discard unrelated work.

See the [execution plan](docs/design/execution.md) for task dependencies and
the [acceptance rubric](docs/design/acceptance.md) for grading.

## Documentation checks

Python 3.11 or newer is sufficient; no third-party packages are required:

```sh
python3 scripts/check_docs.py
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
