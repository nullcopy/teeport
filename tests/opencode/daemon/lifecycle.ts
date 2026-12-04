import { writeFileSync } from "node:fs"

type Checkpoint = "sdk-import" | "sdk-create" | "sdk-created" | "workflow" |
  "response-drain-before" | "response-drain-after" | "workflow-completed" |
  "final-persist-before" | "final-persist-after" | "sdk-close-before" |
  "sdk-close-after" | "main-returned" | "process-before-exit" | "process-exit"
type Failure = "workflow-error" | "final-persist-error" | "sdk-close-error" | "main-error"

// Metadata-only observation: no timers, cancellation, retries or exit control.
export function lifecycleDiagnostic(output: string, write = (value: unknown) => {
  writeFileSync(`${output}/lifecycle.json`, JSON.stringify(value, null, 2) + "\n")
}) {
  const started = performance.now()
  let checkpoint: Checkpoint = "sdk-import", exitCode: number | null = null
  let failure: { checkpoint: Checkpoint; classification: Failure; kind: string } | null = null
  const failures: Partial<Record<Failure, { checkpoint: Checkpoint; kind: string }>> = {}
  let workflowCompleted = false, sdkClosed = false, returned = false
  const timings: Partial<Record<Checkpoint, number>> = {}
  const counters = {
    native_started: 0, native_headers_received: 0, native_failed: 0, native_pending: 0,
    capture_started: 0, capture_completed: 0, capture_failed: 0, capture_pending: 0,
  }
  const snapshot = () => ({
    checkpoint, elapsed_ms: Math.round(performance.now() - started), timings: { ...timings },
    workflow_completed: workflowCompleted, sdk_closed: sdkClosed, main_returned: returned,
    process_exit_code: exitCode, failure, failures: { ...failures }, counters: { ...counters },
  })
  const persist = () => { try { write(snapshot()) } catch {} }
  const at = (value: Checkpoint) => {
    checkpoint = value
    timings[value] ??= Math.round(performance.now() - started)
    if (value === "workflow-completed") workflowCompleted = true
    if (value === "sdk-close-after") sdkClosed = true
    if (value === "main-returned") returned = true
    persist()
  }
  return {
    snapshot, at,
    failed(classification: Failure, error: unknown) {
      const record = { checkpoint,
        kind: error instanceof DOMException && error.name === "TimeoutError" ? "timeout"
          : error instanceof Error && error.message === "fixture-contract" ? "contract" : "unclassified" }
      failures[classification] ??= record
      failure ??= { ...record, classification }
      persist()
    },
    nativeStarted() { counters.native_started++; counters.native_pending++; persist() },
    nativeSettled(failed: boolean) {
      counters.native_pending--
      failed ? counters.native_failed++ : counters.native_headers_received++
      persist()
    },
    captureStarted() { counters.capture_started++; counters.capture_pending++; persist() },
    captureSettled(failed: boolean) {
      counters.capture_pending--
      failed ? counters.capture_failed++ : counters.capture_completed++
      persist()
    },
    exited(code: number) { exitCode = code; at("process-exit") },
  }
}

export async function finalizeSdk(sdk: { close: () => Promise<void> }, persist: () => void,
  diagnostic: ReturnType<typeof lifecycleDiagnostic>) {
  try {
    diagnostic.at("final-persist-before")
    try {
      persist()
      diagnostic.at("final-persist-after")
    } catch (error) {
      diagnostic.failed("final-persist-error", error)
      throw error
    }
  } finally {
    // Observability must not become a prerequisite for releasing the owned SDK.
    try {
      diagnostic.at("sdk-close-before")
    } finally {
      try {
        await sdk.close()
      } catch (error) {
        diagnostic.failed("sdk-close-error", error)
        throw error
      }
    }
    diagnostic.at("sdk-close-after")
  }
}
