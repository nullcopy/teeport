import { writeFileSync } from "node:fs"
import { setupDiagnostic } from "../coding-profile/candidate-6/setup"

type Checkpoint = "sdk-create" | "catalog" | "credential-create" | "session-create" |
  "prompt" | "wait" | "context" | "assertions" | "close" | "completed"

// Only fixed vocabulary, counters and elapsed times cross the diagnostic boundary.
export function denialDiagnostic(output: string, write = (value: unknown) => {
  writeFileSync(`${output}/denial.json`, JSON.stringify(value, null, 2) + "\n")
}) {
  let checkpoint: Checkpoint = "sdk-create", requests = 0, status = "running"
  let failure: { checkpoint: Checkpoint; kind: string } | null = null
  let observation: { assistant_count: number; truncated: boolean;
    assistants: { finish: string; content_parts: number }[] } | null = null
  const setup = setupDiagnostic(() => persist())
  const snapshot = () => ({
    status, checkpoint, failure, observation, native_requests: requests, setup: setup.snapshot(),
    ...(status === "pass" ? {
      released_text: 0, released_tools: 0,
      completion_source: "external-daemon", synthetic_admission: true,
    } : {}),
  })
  const persist = () => { try { write(snapshot()) } catch {} }
  return {
    setup, snapshot, persist,
    at(value: Checkpoint) { checkpoint = value; persist() },
    requested() { requests++; persist(); return requests },
    observe(assistants: any[]) {
      observation = {
        assistant_count: Math.min(assistants.length, 64), truncated: assistants.length > 64,
        assistants: assistants.slice(0, 64).map((message) => ({
          finish: message.finish == null ? "pending"
            : ["error", "stop", "tool_calls", "length"].includes(message.finish) ? message.finish : "other",
          content_parts: Math.min(message.content.length, 64),
        })),
      }
      persist()
    },
    failed(error: unknown) {
      failure ??= { checkpoint,
        kind: error instanceof DOMException && error.name === "TimeoutError" ? "timeout"
          : error instanceof Error && error.message === "fixture-contract" ? "contract" : "unclassified" }
      setup.failed(error)
      status = "failed"
      persist()
    },
    completed() { checkpoint = "completed"; status = "pass"; persist() },
  }
}
