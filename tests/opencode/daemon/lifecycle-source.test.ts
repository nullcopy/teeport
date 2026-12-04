import { expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import audit from "./evidence/lifecycle-triage.json"

test("shutdown ownership triage refers to unchanged pinned SDK and baseline harness bytes", () => {
  const root = process.env.OPENCODE_TEST_SOURCE!
  const source: Record<string, string> = {}
  for (const [name, record] of Object.entries(audit.source)) {
    const bytes = readFileSync(`${root}/${name}`)
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(record.sha256)
    source[name] = bytes.toString("utf8")
  }
  const owned = source["packages/sdk/src/internal/fetch.ts"]
  expect(owned.indexOf("await Promise.allSettled(requests.values())")).toBeLessThan(owned.indexOf("await dispose()"))
  expect(source["packages/sdk/src/internal/host.ts"]).toContain("OwnedFetch.make(served, runtime.dispose)")
  expect(source["packages/sdk/src/internal/promise.ts"]).toContain("close: host.close")
  expect(source["packages/client/src/promise/generated/client.ts"]).toContain("text = await response.text()")
  expect(source["packages/core/src/session/runner/llm.ts"]).toContain("FiberMap.run(titles, sessionID, title.generate(sessionID)")
  const baseline = readFileSync(audit.baseline_harness.source)
  expect(createHash("sha256").update(baseline).digest("hex")).toBe(audit.baseline_harness.sha256)
  const text = baseline.toString("utf8")
  expect(text.indexOf("await Promise.all(responseReads)")).toBeLessThan(text.indexOf('\n    status = "completed"'))
  expect(text).toContain("} finally {\n    persist()\n    await sdk.close()")
})
