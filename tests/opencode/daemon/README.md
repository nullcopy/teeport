# Actual-daemon encrypted fixture client

`sdk.ts` is a reusable actual OpenCode SDK client for the service integration
fixture. It **does not start a fake local Chat Completions server** and does not
replay retained native-tool responses. All ten completion requests must reach the
external Teeport listener on `127.0.0.1:8787`.

The external test orchestrator must:

1. Verify the unmodified pinned SDK runtime with `transport/source.py`.
2. Create fresh private HOME/XDG/project/output directories, mask ambient config,
   provide the pinned Bash as `/run/teeport-bin/bash`, and allow loopback only.
3. Start the actual daemon/orchestration with routes `coding-main` and
   `coding-title`, the immutable schema worker and explicit synthetic fixture
   admission. This must be a test-only constructor or separately packaged test
   launcher, **not** a production verification-disable option.
4. Start an encrypted legacy HTTP fixture server. It must decrypt each actual
   request, validate the protected transcript, choose the next protected
   `{"kind":"call",...}` or `{"kind":"text",...}` result from the preregistered
   `coding-profile/candidate-3/plan.json`, and encrypt it to the supplied reply key.
   Native upstream `tool_calls` are not a substitute.
5. Wait for actual listener readiness, then run the client under the unchanged
   180-second SDK process bound with `OPENCODE_TEST_SOURCE`,
   `OPENCODE_TEST_PROJECT`, `OPENCODE_TEST_OUTPUT`, HOME and XDG paths set.
   Kill the complete process group on timeout and retain failures.
6. Independently assert ten encrypted inference HTTP requests, six validated
   calls, four texts, no plaintext forwarding, and no inference retry by Teeport.
   Compare these counters with the client's ten native sends and six real tool
   rounds. Verify the final files, committed titles and full serial history using
   the shared unchanged request/artifact contracts.

The client uses the same actual tools, schemas, permissions and two-case plan as
the coding VM. Its fetch hook observes but never alters native request bytes.
Redirects fail rather than following another destination. Offline tests exercise
an actual synthetic HTTP 307 and prove no request reaches its target listener;
pre-SDK setup failure exits without raw diagnostics.
The fixture credential is synthetic. SDK logs and exceptions are discarded.
Private synthetic captures are permitted; public results should contain only
counts, fixed classifications, checkpoints and hashes.

This client alone is **not executed integration evidence**. The production
service/fixture launch interface must be supplied by the service implementation.
No authentic hardware serving-path proof or live model compliance is claimed by
synthetic admission. Legacy's active-intermediary compromise remains explicit;
encryption is mandatory and Teeport never retries inference.

`denial.ts` is the companion SDK client for an external fixture that sends
plaintext in an encrypted field, malformed ciphertext, or an encrypted invalid
protected assistant object. Run each scenario with fresh SDK/profile state and
the actual daemon. It requires terminal SDK failure and zero released assistant
text/tools, retaining only fixed counters. An explicit session title suppresses
unrelated title inference. The fixture orchestrator must separately count
inference sends and prove Teeport performs no retry per request; the client
retains up to four stock SDK sends rather than claiming at-most-once client
behavior. The client alone does not prove that a hostile scenario was injected.
