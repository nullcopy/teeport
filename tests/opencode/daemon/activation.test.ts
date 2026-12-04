import { expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import plan from "../coding-profile/candidate-3/plan.json"

for (const client of ["sdk.ts", "denial.ts"]) {
  test(`${client} seeds credentials and uses its first planned prompt before the catalog assertion`, async () => {
    const directory = mkdtempSync(join(tmpdir(), "teeport-planned-activation-"))
    const trace = join(directory, "trace.json")
    const expected = client === "sdk.ts" ? plan.cases[0].prompt : "TEEPORT_SYNTHETIC_DENIAL_CANARY"
    try {
      mkdirSync(join(directory, "packages/sdk/src"), { recursive: true })
      writeFileSync(join(directory, "packages/sdk/src/index.ts"), `
        import { writeFileSync } from "node:fs"
        const steps = []
        let credential = false, prompted = false
        const record = (value) => {
          steps.push(value)
          writeFileSync(${JSON.stringify(trace)}, JSON.stringify(steps))
        }
        export const OpenCode = { create: async (options) => {
          if (typeof options.fetch !== "function") throw Error("missing-guard")
          record("guard-installed")
          return {
            location: { get: async () => record("location") },
            credential: { create: async () => { credential = true; record("credential") } },
            sessions: {
              create: async () => { record("session"); return { id: "synthetic" } },
              prompt: async (input) => {
                if (!credential || input.text !== ${JSON.stringify(expected)}) throw Error("wrong-prompt")
                prompted = true
                record("planned-prompt")
              },
            },
            model: { list: async () => {
              if (!prompted) throw Error("early-catalog")
              record("catalog")
              return { data: [{ providerID: "teeport" }] }
            } },
            experimental: { session: { wait: async () => {
              record("wait"); throw Error("PRIVATE_STOP_BEFORE_MODEL_WORK")
            } } },
            close: async () => record("close"),
          }
        } }
      `)
      const child = Bun.spawn({
        cmd: [process.execPath, new URL(`./${client}`, import.meta.url).pathname],
        env: {
          OPENCODE_TEST_PROJECT: directory, OPENCODE_TEST_OUTPUT: directory,
          OPENCODE_TEST_SOURCE: directory, XDG_DATA_HOME: directory, XDG_CONFIG_HOME: directory,
        }, stdout: "pipe", stderr: "pipe",
      })
      const [code, stdout, stderr] = await Promise.all([
        child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
      ])
      expect(code).toBe(1)
      expect(stdout).toBe("")
      expect(stderr).toBe("")
      expect(JSON.parse(readFileSync(trace, "utf8"))).toEqual([
        "guard-installed", "location", "credential", "session", "planned-prompt", "catalog", "wait", "close",
      ])
      const summary = readFileSync(join(directory, client === "sdk.ts" ? "summary.json" : "denial.json"), "utf8")
      expect(summary).not.toContain("PRIVATE_STOP")
      expect(JSON.parse(summary).setup).toMatchObject({
        catalogCalls: 1, catalog: { result: "ready", budget_ms: 10000 },
      })
      expect(JSON.parse(readFileSync(join(directory, "lifecycle.json"), "utf8"))).toMatchObject({
        sdk_closed: true, main_returned: false, process_exit_code: 1,
      })
    } finally { rmSync(directory, { recursive: true }) }
  })
}
