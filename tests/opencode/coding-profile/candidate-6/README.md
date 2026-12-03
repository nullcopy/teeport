# Native-activation SDK reliability

This harness retains the candidate-3 plan/configuration, candidate-4 original
body/schema and artifact contracts, and candidate-5 independent oracles. It
uses unmodified OpenCode V2 2.4.3 at the original pin unless an explicit
maintained-runtime identity is supplied. Earlier candidates and captures are
unchanged.

The diagnostic SDK reproduces an empty-catalog startup failure before any
credential, case or HTTP request. The corrected harness uses the first actual
planned prompt's native plugin-activation barrier before checking the catalog.
It does not increase a deadline, add a prompt, retry an inference, filter an
original body or change a tool schema.

The diagnosis, source handoff contract, commands and complete outcome ledger
are in [SDK reliability qualification](../../../../docs/qualification/sdk-reliability.md).

`fresh.py` executes a fixed serial boot set with private runtime directories.
It requires a new output directory, records failures without retry, and
requires distinct guest boot IDs plus SDK, independent-oracle and codec/crypto
success. `seal.py` binds original captured bytes to the immutable harness
source used by a driver.

These are offline mocked-native-model workflows and separate encrypted
codec/crypto replay. They do not prove actual encrypted-model compliance,
admission, live useful workflows or deployability.
