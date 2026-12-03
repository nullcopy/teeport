import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { validateCapture } from "./audit"

const load = (file: string) => JSON.parse(readFileSync(new URL("../candidate-5/fixtures/" + file, import.meta.url), "utf8"))

test("the native decoder receives all ten complete original bodies without filtering", () => {
  const requests = load("requests.json"), cases = load("cases.json")
  const decoded: any[] = []
  const report = validateCapture(requests, cases, (body) => decoded.push(body))
  expect(decoded).toEqual(requests.map((request: any) => JSON.parse(request.body_utf8)))
  expect(report).toEqual({ status: "pass", native_original_bodies: 10,
    completed_tool_rounds: 6, sdk_sessions: 0, http_sends: 0 })
  expect(() => validateCapture(requests.slice(0, -1), cases, () => {})).toThrow()
  const changed = structuredClone(requests)
  changed[0].body = { ...changed[0].body, ignored_unknown_field: "synthetic" }
  expect(() => validateCapture(changed, cases, () => {})).toThrow()
  const invalid = structuredClone(requests)
  invalid[0].body_utf8 = JSON.stringify({ ...invalid[0].body, ignored_unknown_field: "synthetic" })
  invalid[0].body = JSON.parse(invalid[0].body_utf8)
  expect(() => validateCapture(invalid, cases, () => {})).toThrow()
})
