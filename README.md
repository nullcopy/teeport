![Teeport — two portals connected by an arrow](assets/teeport-banner.jpg)

# Teeport

Teeport is a Rust project for a local, self-hostable Venice legacy-E2EE relay
for OpenCode.

**Under development: there is no runnable inference service, no approved model
route, and Teeport is not ready to deploy.** The repository contains
offline-tested components; the design documents specify target behavior, not
implemented service capabilities. See [qualification status](docs/qualification/phase2.md)
for blockers, including the required authenticated CPU–GPU relationship and
OpenCode's [ambiguous-retry gate](tests/opencode/transport/RETRY-POLICY.md).

## Intended behavior

The relay is designed to run beside the OpenCode server, accept the caller's
Venice API key per request, independently verify required attestation evidence,
and translate supported conversations and tool interactions into encrypted
content. Its local interface targets OpenAI-compatible Chat Completions with
buffered JSON or SSE responses. OpenCode integration and NixOS deployment are
acceptance targets, not available deployment instructions.

## Security boundaries

The local OpenCode server and Teeport share a trusted plaintext boundary.
Required evidence checks must pass before inference; provider `verified` flags,
catalog listings, and diagnostic results do not approve a route. Separate valid
CPU/GPU reports do not establish the complete serving path.

**Legacy encryption assumes Venice does not actively tamper with traffic.**
It protects supported fields from passive inspection, but does not authenticate
the complete request, reply recipient, or response origin. Hardware attestation
does not repair these protocol limitations. Model/routing metadata, traffic
sizes, and timing remain visible.

## Documentation

- [Design index](docs/design/README.md): requirements, architecture, and protocol specifications.
- [Threat model](docs/design/threat-model.md) and [attestation policy](docs/design/attestation-policy.md): trust assumptions and admission requirements.
- [Acceptance rubric](docs/design/acceptance.md): required evidence and release gates.
- [Qualification status](docs/qualification/phase2.md): component results and unresolved blockers.
- [Implementation roadmap](docs/design/execution.md): planned milestones and dependencies.
- [Contributing](CONTRIBUTING.md): development constraints and offline documentation checks.

## License

Teeport is licensed under the [GNU Affero General Public License](LICENSE),
version 3 or (at your option) any later version (`AGPL-3.0-or-later`).
