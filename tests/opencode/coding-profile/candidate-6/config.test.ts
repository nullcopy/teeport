import { expect, test } from "bun:test"
import { config, profile } from "./config"
import { config as original } from "../candidate-3/config"

test("only three unused stock discovery plugins are disabled; permissions and models are unchanged", () => {
  expect(profile.disable_discovery).toEqual([
    "opencode.provider.lmstudio", "opencode.provider.ollama", "opencode.provider.vllm",
  ])
  expect(config).toEqual({ ...original,
    plugins: [...original.plugins, ...profile.disable_discovery.map((id: string) => "-" + id)] })
  expect(original.plugins).not.toContain("-opencode.provider.lmstudio")
  expect(profile.expected_nonfixture_attempts).toBe(0)
  expect(profile.budgets_seconds).toEqual({
    source_verification: 120, sdk: 180, oracle: 10, parent_outer: 320,
  })
})
