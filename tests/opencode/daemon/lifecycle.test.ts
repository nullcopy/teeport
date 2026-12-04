import { expect, spyOn, test } from "bun:test"
import { finalizeSdk, lifecycleDiagnostic } from "./lifecycle"

test("a stalled close stays observable without declaring shutdown or return successful", async () => {
  let release!: () => void
  const close = new Promise<void>((resolve) => { release = resolve })
  const writes: any[] = []
  const diagnostic = lifecycleDiagnostic("unused", (value) => writes.push(value))
  diagnostic.at("workflow-completed")
  let calls = 0
  const finalization = finalizeSdk({ close: () => { calls++; return close } }, () => {}, diagnostic)
  expect(diagnostic.snapshot()).toMatchObject({
    checkpoint: "sdk-close-before", workflow_completed: true, sdk_closed: false,
    main_returned: false, process_exit_code: null,
  })
  expect(calls).toBe(1)
  expect(writes.some((value) => value.checkpoint === "final-persist-after")).toBe(true)
  release()
  await finalization
  expect(diagnostic.snapshot()).toMatchObject({ checkpoint: "sdk-close-after", sdk_closed: true, main_returned: false })
})

test("close errors reject and preserve a fixed close-stage failure without raw diagnostics", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  const error = Error("PRIVATE_CLOSE_ERROR")
  await expect(finalizeSdk({ close: async () => { throw error } }, () => {}, diagnostic)).rejects.toBe(error)
  diagnostic.failed("main-error", Error("PRIVATE_SECOND_ERROR"))
  expect(diagnostic.snapshot().failure).toEqual({
    checkpoint: "sdk-close-before", classification: "sdk-close-error", kind: "unclassified",
  })
  expect(diagnostic.snapshot().sdk_closed).toBe(false)
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})

test("final-persist errors still close exactly once and propagate the original failure", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  let closed = 0
  const error = Error("PRIVATE_PERSIST_ERROR")
  await expect(finalizeSdk({ close: async () => { closed++ } }, () => { throw error }, diagnostic)).rejects.toBe(error)
  expect(closed).toBe(1)
  expect(diagnostic.snapshot().failure).toEqual({
    checkpoint: "final-persist-before", classification: "final-persist-error", kind: "unclassified",
  })
  expect(diagnostic.snapshot().sdk_closed).toBe(true)
})

test("persist and close errors remain failures with both fixed classifications", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  const persistError = Error("PRIVATE_PERSIST_ERROR"), closeError = Error("PRIVATE_CLOSE_ERROR")
  let closed = 0
  await expect(finalizeSdk({ close: async () => { closed++; throw closeError } },
    () => { throw persistError }, diagnostic)).rejects.toBe(closeError)
  expect(closed).toBe(1)
  expect(diagnostic.snapshot().sdk_closed).toBe(false)
  expect(diagnostic.snapshot().failures).toEqual({
    "final-persist-error": { checkpoint: "final-persist-before", kind: "unclassified" },
    "sdk-close-error": { checkpoint: "sdk-close-before", kind: "unclassified" },
  })
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})

test("failing diagnostic writes cannot skip owned close or suppress persist failure", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => { throw Error("PRIVATE_WRITE_ERROR") })
  const persistError = Error("PRIVATE_PERSIST_ERROR")
  let closed = 0
  await expect(finalizeSdk({ close: async () => { closed++ } },
    () => { throw persistError }, diagnostic)).rejects.toBe(persistError)
  expect(closed).toBe(1)
  expect(diagnostic.snapshot().sdk_closed).toBe(true)
})

test("even a checkpoint callback throwing before close cannot skip the owned close call", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  let closed = 0
  const checkpointError = Error("PRIVATE_CHECKPOINT_ERROR")
  const failing = { ...diagnostic, at: () => { throw checkpointError } }
  await expect(finalizeSdk({ close: async () => { closed++ } }, () => {}, failing)).rejects.toBe(checkpointError)
  expect(closed).toBe(1)
})

test("successful persistence and close each execute exactly once", async () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  let persisted = 0, closed = 0
  await finalizeSdk({ close: async () => { closed++ } }, () => { persisted++ }, diagnostic)
  expect([persisted, closed]).toEqual([1, 1])
  expect(diagnostic.snapshot()).toMatchObject({ sdk_closed: true, failure: null })
})

test("fetch/header and cloned-body lifetimes are separate fixed counters", () => {
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  diagnostic.nativeStarted()
  diagnostic.nativeSettled(false)
  diagnostic.captureStarted()
  expect(diagnostic.snapshot().counters).toMatchObject({ native_pending: 0, capture_pending: 1 })
  diagnostic.captureSettled(false)
  diagnostic.nativeStarted()
  diagnostic.nativeSettled(true)
  expect(diagnostic.snapshot().counters).toEqual({
    native_started: 2, native_headers_received: 1, native_failed: 1, native_pending: 0,
    capture_started: 1, capture_completed: 1, capture_failed: 0, capture_pending: 0,
  })
})

test("diagnostics introduce no timeout window or exit control", async () => {
  const timeout = spyOn(AbortSignal, "timeout")
  try {
    const diagnostic = lifecycleDiagnostic("unused", () => {})
    await finalizeSdk({ close: async () => {} }, () => {}, diagnostic)
    diagnostic.at("main-returned")
    diagnostic.at("process-before-exit")
    diagnostic.exited(0)
    expect(timeout).not.toHaveBeenCalled()
    expect(diagnostic.snapshot()).toMatchObject({
      sdk_closed: true, main_returned: true, process_exit_code: 0, checkpoint: "process-exit",
    })
  } finally { timeout.mockRestore() }
})
