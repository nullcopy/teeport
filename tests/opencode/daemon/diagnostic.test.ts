import { expect, test } from "bun:test"
import { denialDiagnostic } from "./diagnostic"

test("failure metadata survives close and excludes raw errors and SDK content", () => {
  const writes: any[] = []
  const diagnostic = denialDiagnostic("unused", (value) => writes.push(value))
  diagnostic.setup.at("location-get")
  diagnostic.setup.at("catalog-list")
  diagnostic.setup.at("catalog-check")
  diagnostic.setup.at("ready")
  diagnostic.requested()
  diagnostic.at("wait")
  diagnostic.failed(new DOMException("PRIVATE_ERROR_CANARY", "TimeoutError"))
  diagnostic.at("close")
  diagnostic.failed(Error("PRIVATE_ERROR_CANARY"))
  const result = diagnostic.snapshot()
  expect(result.status).toBe("failed")
  expect(result.native_requests).toBe(1)
  expect(result.failure).toEqual({ checkpoint: "wait", kind: "timeout" })
  expect(result.setup.checkpoint).toBe("ready")
  expect(result.setup.catalogCalls).toBe(1)
  expect(result.setup.failure?.kind).toBe("timeout")
  expect(JSON.stringify(writes)).not.toContain("PRIVATE_ERROR_CANARY")
  expect(result).not.toHaveProperty("released_text")
})

test("contract and unclassified diagnostics use fixed labels", () => {
  for (const [error, kind] of [[Error("fixture-contract"), "contract"],
    [Error("PRIVATE_ERROR_CANARY"), "unclassified"]] as const) {
    const diagnostic = denialDiagnostic("unused", () => {})
    diagnostic.at("catalog")
    diagnostic.failed(error)
    expect(diagnostic.snapshot().failure).toEqual({ checkpoint: "catalog", kind })
  }
})

test("progress persists before failures and before completion assertions", () => {
  const writes: any[] = []
  const diagnostic = denialDiagnostic("unused", (value) => writes.push(value))
  diagnostic.at("sdk-create")
  diagnostic.setup.at("location-get")
  diagnostic.setup.at("credential-create")
  diagnostic.requested()
  diagnostic.at("assertions")
  diagnostic.observe([{ finish: undefined, content: [] },
    { finish: "PRIVATE_FINISH_CANARY", content: [{ text: "PRIVATE_CONTENT_CANARY" }] }])
  expect(diagnostic.snapshot().observation).toEqual({
    assistant_count: 2, truncated: false,
    assistants: [{ finish: "pending", content_parts: 0 }, { finish: "other", content_parts: 1 }],
  })
  expect(JSON.stringify(writes)).not.toContain("PRIVATE_")
  expect(writes.at(-1).checkpoint).toBe("assertions")
  expect(writes.at(-1).status).toBe("running")
  diagnostic.completed()
  expect(diagnostic.snapshot()).toMatchObject({
    status: "pass", checkpoint: "completed", failure: null, native_requests: 1,
    released_text: 0, released_tools: 0, synthetic_admission: true,
  })
})
