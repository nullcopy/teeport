# Synthetic workflow fixtures

`manifest.json` freezes S01–S05 × A–D (20 repairs). The Phase 2 slice is
S01-A, S02-A, S03-A. All data and Rust projects are synthetic and have no
external dependencies. Each anchor matches the verification specification;
additional frozen regressions expose the defect even for empty-input anchors.

## Format

- `fixtures/<id>/project/`: exact initial workspace bytes.
- `fixtures/<id>/prompt.txt` and `tools.json`: exact prompt and bounded schemas.
- `oracles/<id>/`: private reference source, source-only unified patch, expected
  behavior. **Never copy these assets into a model workspace.**
- `integrations/`: separate compaction, auxiliary, cancellation and timeout
  inputs and oracles. These do not count toward the 20 repairs.
- `freeze.py`: deterministic asset renderer; all rendered bytes are committed.

Every manifest file reference has a SHA-256 digest. Only `src/lib.rs` may
change. Tests, Cargo files and inputs are immutable. The eventual evaluator
must compare behavioral test outcomes, not equality to the reference patch,
and independently check edit scope, actual tool execution and final-answer
accuracy.

The only tools are allowlisted `read_file`, literal single-occurrence
`replace_text`, and argument-free `run_tests`. Tests use the fixed manifest
argv. Successful read, patch and post-edit test calls must occur in at least
three separate tool/result rounds before the final answer. Batched calls
count as one round. `validate_trace` checks structure only: it does not execute
tool arguments, prove execution, evaluate a patch or grade a final answer.
Its input is a list of `{"calls": [...]}` round events followed by
`{"final": "..."}`. A call carries a unique `id`, `name`, `arguments` and
`result`. Results have boolean `ok`; successful test results also carry
`exit_code: 0`, the manifest `tests_passed` count and `tests_failed: 0`.

## Offline checks

From this worktree, with the pinned Rust 1.88.0 and Python environment:

```sh
nix develop /home/nullcopy/src/nullcopy/teeport/main --command python3 -m unittest discover -s tests/workflows -p 'test_*.py'
nix develop /home/nullcopy/src/nullcopy/teeport/main --command python3 tests/workflows/check_suite.py --verify-rust --runner-json '["cargo"]' --report /tmp/opencode/teeport-workflow-fixtures.json
```

`check_suite.py` checks exact coverage, fixed bytes, file scopes and patches.
With `--verify-rust`, it copies only the committed baselines and references to
temporary directories under `/tmp/opencode`, applies each private patch and
runs the actual Rust tests. Baselines must fail regression assertions, not
compilation; references must pass every test. The compiler Cargo invokes must
report 1.88.0. Output contains counts and identities, not subprocess payloads.

The runner prefix is an explicit JSON argv array, not a shell command.
`--runner-json` can accommodate a future Nix sandbox wrapper ending in Cargo.
The current implementation uses fixed timeouts/argv, a fresh Cargo home,
offline Cargo and an environment allowlist. **It is not a sandbox** and must
not execute model-produced Rust. It accepts no candidate project or generated
tool arguments. Untrusted Rust requires independently reviewed filesystem,
process and network isolation before any future model executor is connected.

These checks establish trusted fixture quality only. No live admission,
inference, OpenCode, integration or successful model-workflow qualification
is established. No budget or credentials are used.
