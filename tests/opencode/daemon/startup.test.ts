import { expect, test } from "bun:test"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

test("invalid pre-SDK setup has only a fixed nonzero exit and no raw diagnostics", async () => {
  const child = Bun.spawn({
    cmd: [process.execPath, new URL("./sdk.ts", import.meta.url).pathname],
    env: { OPENCODE_TEST_PROJECT: "/", OPENCODE_TEST_OUTPUT: "/unavailable-synthetic-output" },
    stdout: "pipe", stderr: "pipe",
  })
  const [code, stdout, stderr] = await Promise.all([
    child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
  ])
  expect(code).toBe(1)
  expect(stdout).toBe("")
  expect(stderr).toBe("")
})

test("denial client persists sanitized import/setup failures without raw diagnostics", async () => {
  const directory = mkdtempSync(join(tmpdir(), "teeport-denial-diagnostic-"))
  try {
    mkdirSync(join(directory, "packages/sdk/src"), { recursive: true })
    writeFileSync(join(directory, "packages/sdk/src/index.ts"), `
      export const OpenCode = { create: async () => ({
        location: { get: async () => { throw new DOMException("PRIVATE_SDK_CANARY", "TimeoutError") } },
        close: async () => {},
      }) }
    `)
    const child = Bun.spawn({
      cmd: [process.execPath, new URL("./denial.ts", import.meta.url).pathname],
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
    const wire = readFileSync(join(directory, "denial.json"), "utf8")
    expect(wire).not.toContain("PRIVATE_SDK_CANARY")
    expect(JSON.parse(wire)).toMatchObject({
      status: "failed", native_requests: 0,
      failure: { checkpoint: "catalog", kind: "timeout" },
      setup: { checkpoint: "location-get", catalogCalls: 0,
        failure: { checkpoint: "location-get", kind: "timeout" } },
    })
  } finally { rmSync(directory, { recursive: true }) }
})
