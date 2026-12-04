import { expect, test } from "bun:test"
import { readFileSync } from "node:fs"

// Execute only the actual finalizer body with stubs; no SDK or listener starts.
const text = readFileSync(new URL("./sdk.ts", import.meta.url), "utf8")
const body = text.split("\n  } finally {\n")[1].split("\n  }\n}\nmain()")[0]
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor
const finalize = new AsyncFunction("persist", "sdk", "server", body)

test("candidate-6 final persistence failure still closes SDK and stops the fixture exactly once", async () => {
  let closed = 0, stopped = 0
  const error = Error("synthetic-persist-failure")
  await expect(finalize(() => { throw error }, { close: async () => { closed++ } },
    { stop: (force: boolean) => { expect(force).toBe(true); stopped++ } })).rejects.toBe(error)
  expect([closed, stopped]).toEqual([1, 1])
})

test("candidate-6 close failure still stops the fixture and rejects", async () => {
  let stopped = 0
  const error = Error("synthetic-close-failure")
  await expect(finalize(() => {}, { close: async () => { throw error } },
    { stop: () => { stopped++ } })).rejects.toBe(error)
  expect(stopped).toBe(1)
})

test("candidate-6 simultaneous persist and close failures still stop the fixture and reject", async () => {
  let closed = 0, stopped = 0
  const closeError = Error("synthetic-close-failure")
  await expect(finalize(() => { throw Error("synthetic-persist-failure") },
    { close: async () => { closed++; throw closeError } },
    { stop: () => { stopped++ } })).rejects.toBe(closeError)
  expect([closed, stopped]).toEqual([1, 1])
})

test("candidate-6 success and absent SDK preserve fixture cleanup", async () => {
  let persisted = 0, closed = 0, stopped = 0
  await finalize(() => { persisted++ }, { close: async () => { closed++ } }, { stop: () => { stopped++ } })
  expect([persisted, closed, stopped]).toEqual([1, 1, 1])
  await finalize(() => {}, undefined, { stop: () => { stopped++ } })
  expect(stopped).toBe(2)
})
