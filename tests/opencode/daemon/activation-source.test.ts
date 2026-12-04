import { expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { readFileSync } from "node:fs"
import audit from "./evidence/readiness-contract-audit.json"

test("readiness contract is grounded in the exact unchanged pinned SDK source", () => {
  const root = process.env.OPENCODE_TEST_SOURCE!
  const source: Record<string, string> = {}
  for (const [name, record] of Object.entries(audit.source)) {
    const bytes = readFileSync(`${root}/${name}`)
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(record.sha256)
    source[name] = bytes.toString("utf8")
  }
  const prepare = source["packages/core/src/session/prompt.ts"]
  expect(prepare.indexOf("yield* Plugin.awaitActivation")).toBeLessThan(prepare.indexOf('hooks.trigger("session", "prompt"'))
  const prompt = source["packages/core/src/session/session.ts"]
    .split('const prompt = Effect.fn("Session.prompt")')[1].split("const shell =")[0]
  expect(prompt.indexOf("restore(SessionPrompt.prepare")).toBeLessThan(prompt.indexOf("admission.admit("))
  expect(prompt.indexOf("admission.admit(")).toBeLessThan(prompt.indexOf("execution.wake(sessionID)"))
  expect(source["packages/core/src/plugin.ts"]).toContain("awaitActivation: ready.await")
  expect(source["packages/core/src/plugin/supervisor.ts"]).toContain(
    "let release: Effect.Effect<void> | undefined = yield* registry.hold()",
  )
  expect(source["packages/server/src/handlers/model.ts"]).not.toContain("awaitActivation")
})
