import { expect, spyOn, test } from "bun:test"
import { catalogReady, setupDiagnostic } from "./setup"

test("location boot precedes the unchanged ten-second catalog activation window", async () => {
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
    await catalogReady(sdk, "/synthetic", diagnostic)
    expect(steps).toEqual(["location", "catalog"])
    expect(diagnostic.snapshot().catalogCalls).toBe(1)
    expect(diagnostic.snapshot().timings["location-get"]).toBeDefined()
    expect(diagnostic.snapshot().timings["catalog-list"]).toBe(12000)
    expect(10000 - performance.now()).toBeLessThan(0)
  } finally { clock.mockRestore() }
})

test("boot failure is not hidden by polling or a second boot", async () => {
  let reads = 0, boots = 0
  const diagnostic = setupDiagnostic()
  const sdk = {
    location: { get: async () => { boots++; throw Error("PRIVATE_BODY"); } },
    model: { list: async () => { reads++; return { data: [] } } },
  }
  try { await catalogReady(sdk, "/synthetic", diagnostic) } catch (error) { diagnostic.failed(error) }
  expect(boots).toBe(1)
  expect(reads).toBe(0)
  expect(diagnostic.snapshot().failure?.checkpoint).toBe("location-get")
  expect(JSON.stringify(diagnostic.snapshot())).not.toContain("PRIVATE")
})
