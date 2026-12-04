import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"
import { config, disabledDiscovery } from "./config"
import { config as original } from "../candidate-3/config"

test("native profile only disables the three unrelated periodic discovery plugins", () => {
  const expected = structuredClone(original)
  expected.plugins.push(...disabledDiscovery)
  expect(config).toEqual(expected)
  expect(original.plugins.some((id: string) => disabledDiscovery.includes(id))).toBe(false)
  expect(disabledDiscovery).toEqual([
    "-opencode.provider.ollama", "-opencode.provider.lmstudio", "-opencode.provider.vllm",
  ])
})

test("disabled IDs name the exact pinned builtins and their periodic discovery implementation", () => {
  const source = process.env.OPENCODE_TEST_SOURCE!
  for (const name of ["ollama", "lmstudio", "vllm"]) {
    const text = readFileSync(`${source}/packages/core/src/plugin/provider/${name}.ts`, "utf8")
    expect(text).toContain(`id: "opencode.provider.${name}"`)
  }
  const local = readFileSync(`${source}/packages/core/src/plugin/provider/local.ts`, "utf8")
  expect(local).toContain('interval: Duration.Input = "30 seconds"')
  expect(local).toContain("Effect.repeat(Schedule.spaced(interval))")
})
