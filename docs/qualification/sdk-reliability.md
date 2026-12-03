# Fresh SDK reliability

This qualification uses synthetic local-model responses. Native SDK tool
execution followed by separate encrypted codec replay does not establish
encrypted model compliance, an admitted route, TOOL-04/05, V14 or deployability.

## Frozen inputs

The investigation starts at Teeport `2dc25f6`, with unmodified OpenCode V2
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`, Bun 1.4.4 and runtime NAR
`sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=`.
All historical candidate-1 through candidate-5 evidence remains unchanged.
The candidate-6 diagnostic retains the original plan, configuration, schemas,
original HTTP body acceptance, independent file oracles and stage limits.

## Execution boundary

`candidate-6/fresh.py` executes a preregistered fixed number of driver
invocations, serially. Every invocation gets a new output directory and private
`XDG_RUNTIME_DIR` and `TMPDIR`. It never retries a failed invocation and records
each status before starting the next. The driver records the guest boot ID;
qualification requires distinct IDs and actual SDK capture plus actual codec,
immutable schema-worker and crypto replay in every boot.

The pinned driver uses `XDG_RUNTIME_DIR` for both `vm-state-machine` and
`shared-xchg`. Sharing that directory between manual invocations can copy an
old capture into the public export: `cp -r` nests the new directory under the
existing destination. The VM test rejects an existing shared capture before
copying. Separate runtime directories also avoid interference with other
concurrent test drivers.

## Initial unchanged-pin executions

| Invocation | Outcome |
| --- | --- |
| CLI preflight | No VM: `--output-directory` is not supported; the driver uses `-o` |
| Baseline 1 | Fresh SDK and all ten independent oracles pass; source/SDK/oracle take 30,005/54,305/546 ms. Driver export then fails because manual invocation omitted `out`; codec is not executed |
| Baseline 2 | Fresh SDK, all ten independent oracles, native ten-body audit and contained codec/crypto replay pass; source/SDK/oracle take 14,625/27,702/519 ms |

The baseline manual drivers used the default shared runtime directory.
Their first-level exported capture is stale. Their current captures are
retained from the nested directory and match the summary printed directly
from each guest. This collection defect does not explain the historical SDK
exit-one failures.

## Maintained-runtime handoff

`nix/check-opencode-coding-profile.nix` accepts `maintainedRuntime` and
`qualifiedManifest` together, or neither. Historical fixture checks still use
their original unmodified pin. Actual capture, post-capture native body audit
and runtime identity use the explicitly selected maintained runtime.

The manifest is an immutable JSON file with exactly these fields:

```json
{
  "schema": "teeport.opencode.qualified-runtime.v1",
  "base_revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
  "revision": "0000000000000000000000000000000000000000",
  "source_file_count": 1,
  "source_tree_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "bun_lock_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "runtime_nar_hash": "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}
```

The zero values above describe the shape, not a qualified artifact. The
bounded verifier checks every source entry, exact tree digest, original lock
bytes and Bun package-manager pin. It records the selected identity in the
capture's `execution.json` instead of attributing modified code to the original
runtime. Runtime derivation provenance and qualified-manifest NAR identity
remain the supplying package's obligation. No maintained runtime is claimed
tested by the original-pin investigation.

The historical frozen catalog/credential failure and committed-code repeat
remain unexplained until classified equivalent failure evidence identifies
the actual cause. Successful repeats alone are not a causal explanation.
