![Teeport — two portals connected by an arrow](assets/teeport-banner.jpg)

# Teeport

A local, self-hostable Venice legacy-E2EE relay for OpenCode.

**Status: design and implementation contract. The inference service is not
implemented.** The design documents define acceptance criteria; they do not
describe verified production capabilities.

Teeport runs beside the OpenCode server, within the same trusted plaintext
boundary. OpenCode supplies a Venice API key with each request. Teeport is
designed to verify required attestation evidence independently, encode the
complete supported agent conversation into encrypted content, and translate
responses into OpenAI-compatible Chat Completions.

**Legacy encryption assumes Venice does not actively tamper with traffic.**
It does not authenticate the complete request, reply recipient, or response
origin. Hardware attestation does not repair these protocol limitations.

## Design

- [Requirements](docs/design/requirements.md)
- [Architecture](docs/design/architecture.md)

The MVP targets Rust, OpenCode V2, Venice's documented legacy protocol, and
NixOS deployment. Required evidence failures must stop inference. Supported
model routes require explicit approval; catalog listings do not approve them.

## Development

The workspace uses [gwt](https://github.com/nullcopy/gwt):

```text
teeport/
  .bare/
  .git
  main/
  <branch>/
```

Run repository commands from `main/` or another branch worktree.

## License

[Apache-2.0](LICENSE).
