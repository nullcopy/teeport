# Teeport

- Keep changes in atomic, logically coherent commits.
- Use pinned, unmodified cryptographic and attestation dependencies.
- Never log credentials, conversation content, decrypted outputs, or upstream error bodies.
- Legacy Venice encryption assumes Venice does not actively tamper with traffic.
- Required attestation checks fail closed before inference; a diagnostic result is not an admission decision.
- Keep protocol handling, attestation verification, policy, and conversation translation separate.
- Comments and documentation describe current behavior without historical backstory.
