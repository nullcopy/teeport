// Only fixed checkpoints and error categories cross the diagnostic boundary.
export function setupDiagnostic() {
  let checkpoint = "sdk-create"
  let failure: { checkpoint: string; kind: string; elapsed_ms: number } | undefined
  const started = performance.now()
  const timings: Partial<Record<"sdk-create" | "catalog-list" | "catalog-check" | "credential-create" | "ready", number>> = {}
  let catalogCalls = 0
  return {
    at(value: "sdk-create" | "catalog-list" | "catalog-check" | "credential-create" | "ready") {
      checkpoint = value
      timings[value] ??= Math.round(performance.now() - started)
      if (value === "catalog-list") catalogCalls++
    },
    failed(error: unknown) {
      failure ??= {
        checkpoint,
        kind: error instanceof DOMException && error.name === "TimeoutError" ? "timeout"
          : error instanceof Error && error.message === "fixture-contract" ? "contract"
          : "unclassified",
        elapsed_ms: Math.round(performance.now() - started),
      }
    },
    snapshot: () => ({ checkpoint, failure: failure ?? null, timings: { ...timings }, catalogCalls }),
  }
}
