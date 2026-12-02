# 0004: One serial profile and one limit registry

Status: design contract; implementation qualification pending.

## Decision

The local API, codec, provider configuration and protocol parser implement one
serial profile:

- Only `max_tokens` selects an explicit output budget.
- `parallel_tool_calls` is absent or false; histories and generated calls are
  serial. OpenCode's fixed body overlay requests this mode.
- Upstream `finish_reason:stop` is necessary for a successful complete wrapper.
  Every length-limited result is rejected, including apparently complete JSON.
- Local successful finish reasons are `stop` for text and `tool_calls` for one
  validated call. Errors release no partial model content.
- Successfully decrypted and validated reasoning from an approved encrypted-reasoning
  route is buffered and returned as `reasoning_content`, separately from the
  tool grammar. This does not authenticate its enclave origin under legacy.
- The [local API limit table](../local-api.md#finite-limits) owns all shared
  configurable resource defaults. Codec-specific ceilings cannot be raised
  without a versioned profile change and qualification.

## Rationale

A client API alias or permissive finish-reason branch must not bypass codec
validation. A single limit registry prevents parsers and admission from using
incompatible memory, byte, or time assumptions.

The strict subset is a compatibility requirement to test, not a claim that
every OpenCode version or tool schema already fits. Qualification must use the
actual built-in tool schemas and client-emitted fields. Unsupported forms are
explicit failures; broadening the supported subset requires updated fixtures,
bounded validation, and independent review.

## Verification

Trace PROTO-03–04, CONF-02–05, TOOL-02–03, API-01/API-03, and OC-01/OC-04.
Test output-limit termination with both complete and incomplete wrappers, the
rejected output-budget alias, parallel flags/history, reasoning replay, and
every shared limit at its boundary. Run the real OpenCode subset gate before
claiming a useful integration.
