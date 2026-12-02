import { expect, test, spyOn } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { DiagnosticMetadata, diagnosticFile } from "./diagnostic_metadata"
import vocabulary from "./diagnostic-vocabulary.json"

const CANARY = "PRIVATE_METADATA_CANARY"
function fixture(phase = "serial") {
  let latest: any
  const diagnostic = new DiagnosticMetadata(() => phase, (value) => {
    expect(JSON.stringify(value)).not.toContain(CANARY)
    latest = value
  })
  return { diagnostic, latest: () => latest }
}

test("checkpoint begins before work and records elapsed completion", async () => {
  const { diagnostic, latest } = fixture()
  await diagnostic.step("prompt", async () => {
    expect(latest().checkpoints[0].state).toBe("running")
    expect(latest().checkpoints[0].elapsed_ms).toBeNull()
  })
  expect(latest().checkpoints[0].state).toBe("completed")
  expect(latest().checkpoints[0].elapsed_ms).toBeGreaterThanOrEqual(0)
})

test("only branded harness errors expose an ensure code", async () => {
  const { diagnostic, latest } = fixture()
  try {
    await diagnostic.step("title-barrier", async () => { throw diagnostic.error("title-completion-deadline") })
  } catch (error) { diagnostic.failed(error) }
  expect(latest().failure.ensure_code).toBe("title-completion-deadline")
  expect(latest().checkpoints[0].state).toBe("failed")
  for (const error of [new Error("title-completion-deadline"), diagnostic.error(CANARY),
    Object.assign(new Error(CANARY), { name: CANARY })]) {
    const other = fixture()
    other.diagnostic.failed(error)
    expect(other.latest().failure.ensure_code).toBe("not-harness-ensure")
  }
  diagnostic.failed(new Error(CANARY))
  expect(latest().failure.ensure_code).toBe("title-completion-deadline")
})

test("unknown enum values and bad counts never become operational strings", () => {
  const { diagnostic, latest } = fixture(CANARY)
  diagnostic.begin(CANARY)
  const token = diagnostic.request(CANARY, CANARY, 129, performance.now())
  expect(latest().requests[0]).toMatchObject({
    phase: "unknown_phase", model_enum: "unknown_model", toolresult_count: null,
    response_status: "pending", response_elapsed_ms: null,
  })
  diagnostic.responded(token, CANARY)
  expect(latest().requests[0].response_status).toBe("pending")
  diagnostic.responded(token, 500)
  expect(latest().requests[0].response_status).toBe("pending")
  diagnostic.identify(token, CANARY, -1)
  expect(latest().requests[0].toolresult_count).toBeNull()
  diagnostic.responded(token, 503)
  expect(latest().requests[0].response_status).toBe(503)
  expect(latest().model_counts).toEqual({ unknown_model: 1 })
})

test("structured read denials expose only fixture enums and tool-state totals", () => {
  const { diagnostic, latest } = fixture()
  diagnostic.tools([{ content: [
    { type: "tool", name: "read", state: { status: "completed", content: [CANARY] } },
    { type: "tool", name: "read", state: { status: "running", input: { path: CANARY } } },
    { type: "tool", name: "read", state: { status: "error", input: { path: "fixture-2.txt" },
      error: { type: "permission.rejected", message: CANARY } } },
    { type: "tool", name: "read", state: { status: "error", input: { path: CANARY },
      error: { type: CANARY, message: CANARY } } },
  ] }])
  expect(latest().tool_state.counts).toEqual({ completed: 1, error: 2, running: 1, streaming: 0, unknown_state: 0 })
  expect(latest().tool_state.denied_fixture_reads).toEqual({ "fixture-1": 0, "fixture-2": 1, "fixture-3": 0 })
})

test("diagnostic collections are capped without throwing into the fixture", () => {
  const { diagnostic, latest } = fixture()
  for (let n = 0; n < 514; n++) diagnostic.begin("wait")
  for (let n = 0; n < 130; n++) diagnostic.request("serial", "fixture-main", 0, performance.now())
  expect(latest().checkpoints.length).toBe(512)
  expect(latest().requests.length).toBe(128)
  expect(latest().truncated).toBe(true)
  diagnostic.tools(new Array(129).fill({}))
  expect(latest().tool_state).toEqual({ status: "entry_limit" })
})

test("failure context is read-only, bounded, and rejects without a payload", async () => {
  const { diagnostic, latest } = fixture()
  await diagnostic.failureContext(async signal => {
    expect(signal).toBeInstanceOf(AbortSignal)
    return []
  })
  expect(latest().tool_state.status).toBe("ok")
  await diagnostic.failureContext(async () => { throw new Error(CANARY) })
  expect(latest().tool_state.status).toBe("unavailable")
  const timer = spyOn(globalThis, "setTimeout")
  // Replace only the diagnostic race timer; no SDK or real three-second wait.
  timer.mockImplementation(((callback: () => void) => {
    queueMicrotask(callback)
    return 0
  }) as any)
  try { await diagnostic.failureContext(() => new Promise(() => {})) }
  finally { timer.mockRestore() }
  expect(latest().tool_state.status).toBe("timeout")
  const clock = spyOn(performance, "now").mockReturnValue(performance.now() + 180001)
  let invoked = false
  try { await diagnostic.failureContext(async () => { invoked = true; return [] }) }
  finally { clock.mockRestore() }
  expect(invoked).toBe(false)
  expect(latest().tool_state.status).toBe("budget_exhausted")
})

test("sidecar is written separately and SDK source parses without executing it", () => {
  const directory = mkdtempSync("/tmp/opencode/teeport-metadata-unit-")
  try {
    const diagnostic = new DiagnosticMetadata(() => "serial", diagnosticFile(directory + "/sdk-diagnostics.json"))
    diagnostic.check("main-request-verification", () => {})
    expect(JSON.parse(readFileSync(directory + "/sdk-diagnostics.json", "utf8")).version).toBe(1)
    const transpiler = new Bun.Transpiler({ loader: "ts" })
    expect(transpiler.transformSync(readFileSync(new URL("./sdk.ts", import.meta.url), "utf8")).length).toBeGreaterThan(0)
  } finally { rmSync(directory, { recursive: true }) }
})

test("SDK checkpoint and ensure literals use the closed vocabulary", () => {
  const text = readFileSync(new URL("./sdk.ts", import.meta.url), "utf8")
  const checkpoints = Array.from(text.matchAll(/(?:step|diagnostic\.(?:check|begin))\("([^"]+)"/g), match => match[1])
  for (const checkpoint of checkpoints) expect(vocabulary.checkpoints).toContain(checkpoint)
  for (const required of ["sdk-import", "sdk-create", "catalog", "prompt", "wait", "title-barrier",
    "context", "main-request-verification", "interrupt", "sdk-close"]) expect(checkpoints).toContain(required)
  const codes = [
    ...Array.from(text.matchAll(/ensure\([\s\S]*?,\s*"([a-z-]+)"\)/g), match => match[1]),
    ...Array.from(text.matchAll(/diagnostic\.error\("([a-z-]+)"\)/g), match => match[1]),
  ]
  expect(codes.length).toBeGreaterThanOrEqual(10)
  for (const code of codes) expect(vocabulary.ensure_codes).toContain(code)
})
