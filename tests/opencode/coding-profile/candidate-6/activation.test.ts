import { expect, test } from "bun:test"
import { promptWithCatalogCheck } from "./activation"

test("catalog validation waits on actual native prompt activation, not early listing", async () => {
  const gate = Promise.withResolvers<void>()
  let activated = false, listCalls = 0, prompts = 0
  const sdk = {
    sessions: { async prompt(input: any) {
      expect(input).toEqual({ sessionID: "synthetic-session", text: "synthetic-prompt" })
      prompts++
      await gate.promise
      activated = true
    } },
    model: { async list(input: any, options: any) {
      listCalls++
      expect(activated).toBe(true)
      expect(input).toEqual({ location: { directory: "/synthetic-project" } })
      expect(options.signal.aborted).toBe(false)
      return { data: [{ providerID: "teeport" }] }
    } },
  }
  const checkpoints: string[] = []
  const diagnostic = {
    at: (value: string) => checkpoints.push(value),
    catalogResult: (count: number) => expect(count).toBe(1),
  }
  const result = promptWithCatalogCheck(sdk,
    { sessionID: "synthetic-session", text: "synthetic-prompt" }, "/synthetic-project", diagnostic)
  expect(prompts).toBe(1)
  expect(listCalls).toBe(0)
  expect(checkpoints).toEqual(["prompt-activation"])
  gate.resolve()
  await result
  expect(listCalls).toBe(1)
  expect(checkpoints).toEqual(["prompt-activation", "catalog-list", "catalog-check", "ready"])
})

test("a missing configured provider still fails instead of accepting an empty catalog", async () => {
  const sdk = {
    sessions: { async prompt() {} },
    model: { async list() { return { data: [] } } },
  }
  const diagnostic = { at() {}, catalogResult() {} }
  await expect(promptWithCatalogCheck(sdk, {}, "/synthetic-project", diagnostic))
    .rejects.toThrow("catalog-provider-missing")
})
