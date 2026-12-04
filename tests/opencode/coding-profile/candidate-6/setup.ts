type Checkpoint = "sdk-create" | "location-get" | "prompt-activation" | "catalog-list" |
  "catalog-check" | "credential-create" | "ready"
type CatalogResult = "ready" | "missing" | "late" | "failed"

// Diagnostics contain only fixed vocabulary, bounded counters and elapsed times.
export function setupDiagnostic(changed: () => void = () => {}) {
  let checkpoint: Checkpoint = "sdk-create"
  let failure: { checkpoint: Checkpoint; kind: string; elapsed_ms: number } | undefined
  const started = performance.now()
  const timings: Partial<Record<Checkpoint, number>> = {}
  let catalogCalls = 0
  let catalog: { result: CatalogResult; elapsed_ms: number; budget_ms: number } | null = null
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
    catalogObserved(result: CatalogResult, elapsed: number) {
      catalog = { result, elapsed_ms: Math.round(elapsed), budget_ms: 10000 }
      changed()
    },
    snapshot: () => ({ checkpoint, failure: failure ?? null, timings: { ...timings }, catalogCalls, catalog }),
  }
}

export async function locationReady(sdk: any, project: string, diagnostic: ReturnType<typeof setupDiagnostic>) {
  // Graph construction consumes the enclosing SDK stage, not the catalog budget.
  diagnostic.at("location-get")
  await sdk.location.get({ location: { directory: project } })
}

export async function catalogReady(sdk: any, project: string, diagnostic: ReturnType<typeof setupDiagnostic>) {
  const started = performance.now()
  const signal = AbortSignal.timeout(10000)
  let abort = () => {}
  const interrupted = new Promise<never>((_, reject) => {
    abort = () => reject(signal.reason)
    signal.addEventListener("abort", abort, { once: true })
    if (signal.aborted) abort()
  })
  let observed = false
  const requireTimely = () => {
    if (signal.aborted || performance.now() - started >= 10000) {
      observed = true
      diagnostic.catalogObserved("late", performance.now() - started)
      throw new DOMException("catalog-observation-deadline", "TimeoutError")
    }
  }
  try {
    diagnostic.at("catalog-list")
    requireTimely()
    const available = await Promise.race([
      sdk.model.list({ location: { directory: project } }, { signal }), interrupted,
    ])
    diagnostic.at("catalog-check")
    // In-process work can ignore cancellation or block its timer. Never accept
    // a late successful response merely because it contains the provider.
    requireTimely()
    const ready = available.data.some((model: any) => model.providerID === "teeport")
    observed = true
    diagnostic.catalogObserved(ready ? "ready" : "missing", performance.now() - started)
    requireTimely()
    if (!ready) throw Error("fixture-contract")
  } catch (error) {
    if (!observed) diagnostic.catalogObserved(
      signal.aborted || performance.now() - started >= 10000 ? "late" : "failed",
      performance.now() - started,
    )
    throw error
  } finally {
    signal.removeEventListener("abort", abort)
  }
}

export async function promptWithCatalogCheck(sdk: any, input: any, project: string,
  diagnostic: ReturnType<typeof setupDiagnostic>) {
  // The existing planned prompt awaits SessionPrompt.prepare's native activation
  // barrier. Catalog observation is an assertion afterward, not a boot poll.
  diagnostic.at("prompt-activation")
  await sdk.sessions.prompt(input)
  // The post-prompt catalog assertion consumes, rather than resets, the
  // existing session-wait window.
  const waitSignal = AbortSignal.timeout(30000)
  await catalogReady(sdk, project, diagnostic)
  diagnostic.at("ready")
  return waitSignal
}
