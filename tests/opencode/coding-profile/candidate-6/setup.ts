type Checkpoint = "sdk-create" | "location-get" | "catalog-list" | "catalog-check" | "credential-create" | "ready"

// Diagnostics contain only fixed vocabulary, bounded counters and elapsed times.
export function setupDiagnostic(changed: () => void = () => {}) {
  let checkpoint: Checkpoint = "sdk-create"
  let failure: { checkpoint: Checkpoint; kind: string; elapsed_ms: number } | undefined
  const started = performance.now()
  const timings: Partial<Record<Checkpoint, number>> = {}
  let catalogCalls = 0
  return {
    at(value: Checkpoint) {
      checkpoint = value
      timings[value] ??= Math.round(performance.now() - started)
      if (value === "catalog-list") catalogCalls++
      changed()
    },
    failed(error: unknown) {
      failure ??= {
        checkpoint,
        kind: error instanceof DOMException && error.name === "TimeoutError" ? "timeout"
          : error instanceof Error && error.message === "fixture-contract" ? "contract" : "unclassified",
        elapsed_ms: Math.round(performance.now() - started),
      }
    },
    snapshot: () => ({ checkpoint, failure: failure ?? null, timings: { ...timings }, catalogCalls }),
  }
}

export async function catalogReady(sdk: any, project: string, diagnostic: ReturnType<typeof setupDiagnostic>) {
  // Location middleware lazily builds the host and Location graph. Boot is not
  // catalog activation and must not consume the activation observation window.
  diagnostic.at("location-get")
  await sdk.location.get({ location: { directory: project } })
  const deadline = performance.now() + 10000
  while (true) {
    diagnostic.at("catalog-list")
    const available = await sdk.model.list({ location: { directory: project } },
      { signal: AbortSignal.timeout(Math.max(1, Math.ceil(deadline - performance.now()))) })
    diagnostic.at("catalog-check")
    if (available.data.some((m: any) => m.providerID === "teeport")) return
    if (performance.now() >= deadline) throw Error("fixture-contract")
    await Bun.sleep(20)
  }
}
