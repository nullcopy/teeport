import { expect, spyOn, test } from "bun:test"
import { catalogReady, locationReady, promptWithCatalogCheck, setupDiagnostic } from "./setup"

test("location boot precedes and does not consume the catalog observation budget", async () => {
  let time = 0
  const clock = spyOn(performance, "now").mockImplementation(() => time)
  const steps: string[] = []
  const diagnostic = setupDiagnostic()
  const sdk = {
    location: { get: async () => { steps.push("location"); time += 12000 } },
    model: { list: async (_: unknown, options: any) => {
      steps.push("catalog")
      expect(options.signal.aborted).toBe(false)
      return { data: [{ providerID: "teeport" }] }
    } },
  }
  try {
    await locationReady(sdk, "/synthetic", diagnostic)
    await catalogReady(sdk, "/synthetic", diagnostic)
    expect(steps).toEqual(["location", "catalog"])
    expect(diagnostic.snapshot().catalogCalls).toBe(1)
    expect(diagnostic.snapshot().timings["location-get"]).toBeDefined()
    expect(diagnostic.snapshot().timings["catalog-list"]).toBe(12000)
    expect(diagnostic.snapshot().catalog).toEqual({ result: "ready", elapsed_ms: 0, budget_ms: 10000 })
  } finally { clock.mockRestore() }
})

test("boot failure is not hidden by polling or a second boot", async () => {
  let reads = 0, boots = 0
  const diagnostic = setupDiagnostic()
  const sdk = {
    location: { get: async () => { boots++; throw Error("PRIVATE_BODY"); } },
    model: { list: async () => { reads++; return { data: [] } } },
  }
  try { await locationReady(sdk, "/synthetic", diagnostic) } catch (error) { diagnostic.failed(error) }
  expect(boots).toBe(1)
  expect(reads).toBe(0)
  expect(diagnostic.snapshot().failure?.checkpoint).toBe("location-get")
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})

for (const elapsed of [9999, 10000, 10001]) {
  test(`catalog success at ${elapsed} ms is accepted only inside the ten-second bound`, async () => {
    let time = 0, reads = 0
    const clock = spyOn(performance, "now").mockImplementation(() => time)
    const diagnostic = setupDiagnostic()
    const sdk = { model: { list: async () => {
      reads++
      time = elapsed
      return { data: [{ providerID: "teeport" }] }
    } } }
    try {
      const result = catalogReady(sdk, "/synthetic", diagnostic)
      if (elapsed < 10000) await result
      else await expect(result).rejects.toMatchObject({ name: "TimeoutError" })
      expect(reads).toBe(1)
      expect(diagnostic.snapshot().catalog).toEqual({
        result: elapsed < 10000 ? "ready" : "late", elapsed_ms: elapsed, budget_ms: 10000,
      })
    } finally { clock.mockRestore() }
  })
}

test("slow diagnostic persistence cannot turn a late catalog response into success", async () => {
  let time = 0, writes = 0
  const clock = spyOn(performance, "now").mockImplementation(() => time)
  const diagnostic = setupDiagnostic(() => { if (++writes === 3) time = 10001 })
  try {
    await expect(catalogReady({ model: { list: async () => ({
      data: [{ providerID: "teeport" }],
    }) } }, "/synthetic", diagnostic)).rejects.toMatchObject({ name: "TimeoutError" })
    expect(diagnostic.snapshot().catalog?.result).toBe("late")
  } finally { clock.mockRestore() }
})

test("one already-planned prompt awaits activation before catalog observation", async () => {
  const steps: string[] = []
  let release!: () => void
  const activation = new Promise<void>((resolve) => { release = resolve })
  const diagnostic = setupDiagnostic()
  const input = { sessionID: "synthetic", text: "already-planned" }
  const sdk = {
    sessions: { prompt: async (value: unknown) => {
      expect(value).toBe(input)
      steps.push("prompt")
      await activation
      steps.push("activated")
    } },
    model: { list: async () => {
      steps.push("catalog")
      return { data: [{ providerID: "teeport" }] }
    } },
  }
  const result = promptWithCatalogCheck(sdk, input, "/synthetic", diagnostic)
  expect(steps).toEqual(["prompt"])
  expect(diagnostic.snapshot().checkpoint).toBe("prompt-activation")
  expect(diagnostic.snapshot().catalogCalls).toBe(0)
  release()
  await result
  expect(steps).toEqual(["prompt", "activated", "catalog"])
  expect(diagnostic.snapshot().checkpoint).toBe("ready")
  expect(diagnostic.snapshot().catalogCalls).toBe(1)
})

test("activation is inside the existing SDK stage but outside the catalog observation budget", async () => {
  let time = 0
  const clock = spyOn(performance, "now").mockImplementation(() => time)
  const diagnostic = setupDiagnostic()
  try {
    await promptWithCatalogCheck({
      sessions: { prompt: async () => { time += 12000 } },
      model: { list: async () => { time += 20; return { data: [{ providerID: "teeport" }] } } },
    }, { sessionID: "synthetic", text: "planned" }, "/synthetic", diagnostic)
    expect(diagnostic.snapshot().catalog).toEqual({ result: "ready", elapsed_ms: 20, budget_ms: 10000 })
    expect(diagnostic.snapshot().timings["catalog-list"]).toBe(12000)
  } finally { clock.mockRestore() }
})

test("post-prompt catalog work consumes the original thirty-second wait window without resetting it", async () => {
  let time = 0
  const clock = spyOn(performance, "now").mockImplementation(() => time)
  const waitSignal = new AbortController().signal, catalogSignal = new AbortController().signal
  const windows: { ms: number; started: number }[] = []
  const timeout = spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    windows.push({ ms, started: time })
    return ms === 30000 ? waitSignal : catalogSignal
  })
  try {
    const result = await promptWithCatalogCheck({
      sessions: { prompt: async () => { time = 12000 } },
      model: { list: async () => { time += 4000; return { data: [{ providerID: "teeport" }] } } },
    }, { sessionID: "synthetic", text: "planned" }, "/synthetic", setupDiagnostic())
    expect(result).toBe(waitSignal)
    expect(windows).toEqual([{ ms: 30000, started: 12000 }, { ms: 10000, started: 12000 }])
    expect(time).toBe(16000)
  } finally { timeout.mockRestore(); clock.mockRestore() }
})

test("blocked activation failure prevents catalog reads and is not retried", async () => {
  let reject!: (error: unknown) => void
  const blocked = new Promise<void>((_, fail) => { reject = fail })
  let prompts = 0, reads = 0
  const diagnostic = setupDiagnostic()
  const result = promptWithCatalogCheck({
    sessions: { prompt: () => { prompts++; return blocked } },
    model: { list: async () => { reads++; return { data: [] } } },
  }, { sessionID: "synthetic", text: "planned" }, "/synthetic", diagnostic)
  expect(reads).toBe(0)
  reject(new DOMException("PRIVATE_ACTIVATION", "TimeoutError"))
  try { await result } catch (error) { diagnostic.failed(error) }
  expect(prompts).toBe(1)
  expect(reads).toBe(0)
  expect(diagnostic.snapshot().failure).toMatchObject({ checkpoint: "prompt-activation", kind: "timeout" })
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})

test("empty post-activation catalog fails once without polling or another prompt", async () => {
  let prompts = 0, reads = 0
  const diagnostic = setupDiagnostic()
  await expect(promptWithCatalogCheck({
    sessions: { prompt: async () => { prompts++ } },
    model: { list: async () => { reads++; return { data: [] } } },
  }, { sessionID: "synthetic", text: "planned" }, "/synthetic", diagnostic)).rejects.toThrow("fixture-contract")
  expect(prompts).toBe(1)
  expect(reads).toBe(1)
  expect(diagnostic.snapshot().catalog?.result).toBe("missing")
})

test("catalog read failure stays terminal and its raw error is not persisted", async () => {
  let reads = 0
  const diagnostic = setupDiagnostic()
  try {
    await catalogReady({ model: { list: async () => {
      reads++
      throw Error("PRIVATE_CATALOG_FAILURE")
    } } }, "/synthetic", diagnostic)
    throw Error("unexpected-success")
  } catch (error) { diagnostic.failed(error) }
  expect(reads).toBe(1)
  expect(diagnostic.snapshot().catalog?.result).toBe("failed")
  expect(diagnostic.snapshot().failure).toMatchObject({ checkpoint: "catalog-list", kind: "unclassified" })
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})

test("ignored SDK cancellation cannot leave catalog observation waiting forever", async () => {
  const controller = new AbortController()
  const timeout = spyOn(AbortSignal, "timeout").mockImplementation((ms) => {
    expect(ms).toBe(10000)
    return controller.signal
  })
  let reads = 0
  const diagnostic = setupDiagnostic()
  try {
    const result = catalogReady({ model: { list: () => {
      reads++
      return new Promise(() => {})
    } } }, "/synthetic", diagnostic)
    controller.abort(new DOMException("synthetic-deadline", "TimeoutError"))
    await expect(result).rejects.toMatchObject({ name: "TimeoutError" })
    expect(reads).toBe(1)
    expect(diagnostic.snapshot().checkpoint).toBe("catalog-list")
    expect(diagnostic.snapshot().catalog?.result).toBe("late")
  } finally { timeout.mockRestore() }
})
