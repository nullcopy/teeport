![Teeport — two portals connected by an arrow](assets/teeport-banner.jpg)

# Teeport

Teeport is a Rust project for a local, self-hostable Venice legacy-E2EE relay
for stock OpenCode.

**The daemon, CLI and isolated CPU/boot worker are implemented**, with scoped
offline evidence and a test-only encrypted socket backend. Five stock OpenCode
VM runs pass against controlled fixtures and encrypted codec replay. A separate
historical expression-based actual SDK-to-daemon fixture VM passes. The restored
named check's unclassified failure and one targeted diagnostic pass remain separate.
A later fresh four-scenario run **fails**: the happy SDK process reaches its
160-second limit after persisting ten requests, six tool rounds and two titles.
Eleven of twelve oracles pass, not the complete check; the timeout cause is
unclassified. Shutdown diagnostics have no qualifying VM result.

Policy resource ceilings, confirmed-cleanup transport and post-exec dump
hardening are implemented with scoped Rust/review passes. Earlier pre-VM Nix
failures and a separate executed module-regression pass do not qualify the
running hardening Nix series.
**Packageable engineering is NOT YET GRADED; deployable-for-use is NOT
ESTABLISHED.** No usable authenticated route or final integrated qualification
is claimed.
**Live model/tool compliance is not run, and no host deployment is reported.**
See [qualification status](docs/qualification/phase2.md) for revision-scoped
offline evidence and the separately graded production-delivery status.
Documentation, component tests, package builds and controlled VM tests do not
approve a live model route.
**Ready-for-use is not established:** a usable approved route and complete
validated public workload/policy/verifier inputs are prerequisites, not assumed
to exist. See the [required inputs](docs/design/operations.md#ready-for-use-prerequisites).

## Interface and operating contract

The initial daemon exposes `teeport serve --config PATH`, offline
`check-config`, scoped `diagnose` and the root-only policy-floor updater.
Its production contract is to run beside the OpenCode server, accept the caller's
Venice API key per request, independently verify required attestation evidence,
and translate supported conversations and tool interactions into encrypted
content. Its local interface targets OpenAI-compatible Chat Completions with
buffered JSON or SSE responses. The
[operations contract](docs/design/operations.md) defines the daemon,
credential-free configuration, Nix package/module and fail-closed recovery.
Examples require independently reviewed public policy inputs; they are not
sample route approvals or permission to deploy.

## Security boundaries

The local OpenCode server and Teeport share a trusted plaintext boundary.
Required evidence checks must pass before inference; provider `verified` flags,
catalog listings, and diagnostic results do not approve a route. Separate valid
CPU/GPU reports do not establish the complete serving path.

Two explicit profiles have different assurance:

- `legacy-confidential-v1` requires authenticated CPU–GPU attachment and
  reviewed confidential serving-path enforcement.
- `legacy-operator-trusted-route-v1` permits exactly those two properties to
  remain unknown, trusting the remote operator for attachment, protected
  CPU–GPU transport and actual gateway/worker routing. It **does not verify a
  complete confidential serving route**. Independent CPU authentication,
  fresh exact-key/challenge binding, approved workload/image/custody provenance,
  GPU authenticity/security-state appraisal, trusted time and revocation remain
  mandatory.

The [operating decision](docs/design/decisions/0006-limited-assurance-operating-contract.md)
separates packageable engineering from a deployable-for-use limited-assurance
MVP, offline qualification, live model/tool compliance and actual deployment.
Missing complete-route proof does not prevent independent daemon/client/package
work or permit fabricated approval. An initialized universally denying daemon
is not a deployable-for-use outcome. Missing reviewed approval material prevents
ready-for-use; unrun paid workflow tests are a separate qualification finding.

**Legacy encryption assumes Venice does not actively tamper with traffic.**
It protects supported fields from passive inspection, but does not authenticate
the complete request, reply recipient, or response origin. Hardware attestation
does not repair these protocol limitations. Model/routing metadata, traffic
sizes, and timing remain visible.
Fresh key-binding quotes do not establish remote key issuance, age, rotation
or forward secrecy; limited-policy key-use horizons restrict local authorization.

**Teeport never retries inference.** Stock OpenCode may automatically reexecute
requests or continuations and incur duplicate cost or repeated activity.
Response hints cannot eliminate this residual risk; there is no end-to-end
exactly-once or deduplication guarantee, and no OpenCode modification is required.

## Documentation

- [Design index](docs/design/README.md): requirements, architecture, and protocol specifications.
- [Threat model](docs/design/threat-model.md) and [attestation policy](docs/design/attestation-policy.md): trust assumptions and admission requirements.
- [Acceptance rubric](docs/design/acceptance.md): required evidence and release gates.
- [Qualification status](docs/qualification/phase2.md): component results and unresolved blockers.
- [GLM enrollment dossier](docs/qualification/glm-enrollment.md): finite external approval inputs; not an approved route.
- [Implementation roadmap](docs/design/execution.md): planned milestones and dependencies.
- [Contributing](CONTRIBUTING.md): development constraints and offline documentation checks.

## License

Teeport is licensed under the [GNU Affero General Public License](LICENSE),
version 3 or (at your option) any later version (`AGPL-3.0-or-later`).
