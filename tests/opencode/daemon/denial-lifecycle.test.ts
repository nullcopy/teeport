import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { finalizeSdk, lifecycleDiagnostic } from "./lifecycle"

// Select the actual hostile-client finally body without importing or running the SDK.
const text = readFileSync(new URL("./denial.ts", import.meta.url), "utf8")
const body = text.split("\n  } finally {\n")[1].split("\n  }\n  diagnostic.completed()")[0]
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor
const finalize = new AsyncFunction("sdk", "diagnostic", "lifecycle", "finalizeSdk", body)
const failureBody = text.split("}).catch((error) => {\n")[1].split("\n})")[0]
const rejectToExit = new Function("error", "lifecycle", "diagnostic", "process", failureBody)

test("post-create diagnostic checkpoints are inside both clients' owned cleanup boundary", () => {
  for (const client of ["sdk.ts", "denial.ts"]) {
    expect(readFileSync(new URL(`./${client}`, import.meta.url), "utf8")).toContain(
      '  try {\n    lifecycle.at("sdk-created")',
    )
  }
})

test("hostile-client close checkpoint failure still closes exactly once and remains failure", async () => {
  let closed = 0
  const lifecycle = lifecycleDiagnostic("unused", () => {})
  const error = Error("PRIVATE_CHECKPOINT_FAILURE")
  const diagnostic = { at: () => { throw error }, failed: () => {} }, process = { exitCode: 0 }
  let failure: unknown
  await finalize({ close: async () => { closed++ } }, diagnostic, lifecycle, finalizeSdk).catch((error: unknown) => {
    failure = error
    rejectToExit(error, lifecycle, diagnostic, process)
  })
  expect(failure).toBe(error)
  expect(closed).toBe(1)
  expect(process.exitCode).toBe(1)
  expect(lifecycle.snapshot()).toMatchObject({ sdk_closed: true, main_returned: false })
  expect(lifecycle.snapshot().failure?.classification).toBe("final-persist-error")
})

test("hostile-client lifecycle write failure cannot bypass owned close or hide its failure", async () => {
  let closed = 0
  const lifecycle = lifecycleDiagnostic("unused", () => { throw Error("PRIVATE_WRITE_FAILURE") })
  const error = Error("PRIVATE_CLOSE_FAILURE")
  const diagnostic = { at: () => {}, failed: () => {} }, process = { exitCode: 0 }
  let failure: unknown
  await finalize({ close: async () => { closed++; throw error } }, diagnostic, lifecycle, finalizeSdk)
    .catch((error: unknown) => {
      failure = error
      rejectToExit(error, lifecycle, diagnostic, process)
    })
  expect(failure).toBe(error)
  expect(closed).toBe(1)
  expect(process.exitCode).toBe(1)
  expect(lifecycle.snapshot().sdk_closed).toBe(false)
  expect(lifecycle.snapshot().failure?.classification).toBe("sdk-close-error")
})

test("hostile-client success closes once and preserves fixed shutdown markers", async () => {
  let closed = 0
  const lifecycle = lifecycleDiagnostic("unused", () => {})
  await finalize({ close: async () => { closed++ } }, { at: () => {} }, lifecycle, finalizeSdk)
  expect(closed).toBe(1)
  expect(lifecycle.snapshot()).toMatchObject({ checkpoint: "sdk-close-after", sdk_closed: true, failure: null })
})
