import { expect, test } from "bun:test"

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
