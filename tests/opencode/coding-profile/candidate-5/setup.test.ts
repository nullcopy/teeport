import { expect, test } from "bun:test"
import { setupDiagnostic } from "./setup"

test("failure checkpoint is latched before cleanup and unknown content is excluded", () => {
  const diagnostic = setupDiagnostic()
  diagnostic.at("catalog-list")
  diagnostic.failed(new Error("TEEPORT_PRIVATE_ERROR_BODY"))
  diagnostic.at("ready")
  diagnostic.failed(new Error("another error"))
  const record = diagnostic.snapshot()
  expect(record.checkpoint).toBe("ready")
  expect(record.failure?.checkpoint).toBe("catalog-list")
  expect(record.failure?.kind).toBe("unclassified")
  expect(Number.isInteger(record.failure?.elapsed_ms)).toBe(true)
  expect(JSON.stringify(record)).not.toContain("TEEPORT")
})

test("only a native timeout gets the timeout classification", () => {
  const diagnostic = setupDiagnostic()
  diagnostic.at("credential-create")
  diagnostic.failed(new DOMException("TEEPORT_PRIVATE_CREDENTIAL", "TimeoutError"))
  expect(diagnostic.snapshot().failure?.kind).toBe("timeout")
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("TEEPORT")
  const fake = setupDiagnostic()
  fake.failed({ name: "TimeoutError", message: "TEEPORT_PRIVATE" })
  expect(fake.snapshot().failure?.kind).toBe("unclassified")
})
