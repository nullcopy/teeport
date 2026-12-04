# Stock OpenCode provider

`opencode.json` is a complete configuration for unmodified V2 2.4.3 at
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`. It routes the default, title,
summary and summary-compaction agents to the daemon's `coder` alias.
Only Teeport model-provider selection is allowed by this project policy.
Native plugin directives disable unrelated Ollama, LM Studio and vLLM discovery,
including their periodic background probes.
The daemon must already expose that encrypted route on loopback port 8787.
Token limits are local caps; configure them from the route's usable decoded
budgets. An enabled client alias does not approve upstream evidence.

Copy/merge the configuration into the intended project, then use `/connect`
and `/models`. Add accounts and activate them with `/connect`, or use:

```sh
opencode auth login teeport --method key
opencode auth switch teeport ACCOUNT_LABEL
```

These commands require the operator's interactive terminal and intended
OpenCode profile. No credential or installed setting is needed for the checks.
No API key belongs in the project configuration or Nix store.

`check.ts` decodes the complete file with the pinned V2 `Info` schema using
`onExcessProperty: "error"`. It also rejects `model_reexecution`, which is not
a supported stock field. The Nix coding-profile check runs this offline.

Project policy is not a process sandbox or a substitute for checking ancestor,
global, system, managed and session-specific selections. Higher-authority
policy can override it. Plugins and arbitrary tools can make independent
requests. See `docs/design/opencode.md` for the trusted plaintext boundary,
account storage, source provenance and accepted ambiguous client retry risk.
Teeport never automatically retries inference; every attempt requires encryption.
