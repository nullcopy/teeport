import { expect, test } from "bun:test"
import { setupDiagnostic } from "./setup"

test("catalog cancellation has a closed classification independent of wrapped exception text", () => {
  const diagnostic = setupDiagnostic()
  diagnostic.at("catalog-list")
  diagnostic.catalogResult(0)
  diagnostic.at("catalog-list")
  diagnostic.catalogAborted(true)
  diagnostic.failed(new Error("TEEPORT_PRIVATE_ERROR_BODY"))
  diagnostic.at("close")
  diagnostic.failed(new Error("another error"))
  const record = diagnostic.snapshot()
  expect(record.failure?.checkpoint).toBe("catalog-list")
  expect(record.failure?.kind).toBe("catalog-signal-aborted")
  expect(record.catalogCalls).toBe(2)
  expect(record.catalogCompleted).toBe(1)
  expect(record.catalogModels).toBe(0)
  expect(JSON.stringify(record)).not.toContain("TEEPORT")
})

test("explicit catalog expiration and unrelated failures remain distinct", () => {
  const diagnostic = setupDiagnostic()
  diagnostic.at("catalog-check")
  diagnostic.failed(new Error("catalog-deadline"))
  expect(diagnostic.snapshot().failure?.kind).toBe("catalog-deadline")
  const other = setupDiagnostic()
  other.failed({ message: "catalog-deadline", name: "TimeoutError" })
  expect(other.snapshot().failure?.kind).toBe("unclassified")
})
