![Teeport — two portals connected by an arrow](assets/teeport-banner.jpg)

# Teeport

A local, self-hostable Venice legacy-E2EE relay for OpenCode.

**Status: [design reviewed](docs/design/review.md); the inference service is not
implemented.** The design documents define acceptance criteria; they do not
describe verified production capabilities.

[Phase 2 qualification is blocked](docs/qualification/phase2.md): no route has
established the required authenticated CPU–GPU relationship. Teeport is not
ready to deploy. The pinned OpenCode also has an unresolved
[ambiguous-retry gate](tests/opencode/transport/RETRY-POLICY.md).

Teeport runs beside the OpenCode server, within the same trusted plaintext
boundary. OpenCode supplies a Venice API key with each request. Teeport is
designed to verify required attestation evidence independently, encode the
complete supported agent conversation into encrypted content, and translate
responses into OpenAI-compatible Chat Completions.

**Legacy encryption assumes Venice does not actively tamper with traffic.**
It does not authenticate the complete request, reply recipient, or response
origin. Hardware attestation does not repair these protocol limitations.

## Target MVP

```text
OpenCode server
    │ loopback Chat Completions + caller's Venice key
    ▼
Teeport
    ├── independent evidence verification and admission policy
    ├── encrypted conversation and tool translation
    └── Venice legacy encryption and bounded response processing
    │
    ▼
Venice → approved attested endpoint → documented serving boundary
```

- Enter an existing Venice API key through OpenCode's `/connect`.
- Encrypt supported text history, tool schemas, arguments, results, and reasoning.
- Validate emulated tool calls before returning them to OpenCode.
- Buffer complete upstream generations and return compatible JSON or SSE.
- Deploy through a Nix flake and `services.teeport`, without a stored daemon key.

These are acceptance targets. The first functional gate is an independently
admitted route completing several encrypted tool-call/result rounds.

## Security contract

Required evidence checks must pass before inference. Provider `verified` flags
and catalog capabilities do not confer trust or approve a model route.
Verification reports must identify what the evidence actually covers:
gateway, worker, GPU, boot-time observation, or a stronger binding where proved.
Separate valid CPU/GPU reports do not establish the complete serving path.

The local OpenCode server and Teeport can read plaintext. The remote trust
boundary includes approved workload software, hardware roots, and verification
dependencies. Legacy encryption protects supported fields from passive
inspection by Venice; model/routing metadata, traffic sizes, and timing remain
visible as documented.

A future authenticated protocol is a separate adapter with its own acceptance
requirements. It cannot silently fall back to legacy.

## Design

- [Design contract](docs/design/README.md)
- [Requirements](docs/design/requirements.md) and [architecture](docs/design/architecture.md)
- [Acceptance rubric](docs/design/acceptance.md)
- [Implementation roadmap](docs/design/execution.md)

The MVP targets Rust, OpenCode V2, Venice's documented legacy protocol, and
NixOS deployment. Required evidence failures must stop inference. Supported
model routes require explicit approval; catalog listings do not approve them.

The [acceptance rubric](docs/design/acceptance.md) maps all 52 mandatory
requirements to evidence and independent review. A passing aggregate score
cannot compensate for a failed requirement or an untested useful workflow.

## Contributing

See [Contributing](CONTRIBUTING.md) for requirements and documentation checks.
The workspace contains offline-tested cryptography, stream parsing,
configuration/clock, schema, transcript, acquisition, CPU/boot, local API,
request-pairing and bounded resource components, plus a native NVIDIA appraiser.
Policy validation and diagnostic findings do not provide functional admission.
There is no runnable inference service.

## License

Teeport is licensed under the [GNU Affero General Public License](LICENSE),
version 3 or (at your option) any later version (`AGPL-3.0-or-later`).
