// The diagnostic contains fixed states, booleans and numeric aggregates only.
export function setupDiagnostic() {
  const started = performance.now()
  let checkpoint = "sdk-create"
  let failure: { checkpoint: string; kind: string; elapsed_ms: number } | null = null
  const timings: Record<string, number> = {}
  let catalogCalls = 0, catalogCompleted = 0, catalogModels = 0
  let catalogLastStarted = 0, catalogLastCompleted = 0, catalogSignalAborted = false
  return {
    at(value: "sdk-create" | "catalog-list" | "catalog-check" | "credential-create" | "prompt-activation" | "native-audit" | "ready" | "close") {
      checkpoint = value
      const elapsed = Math.round(performance.now() - started)
      timings[value] ??= elapsed
      if (value === "catalog-list") {
        catalogCalls++
        catalogLastStarted = elapsed
      }
    },
    catalogResult(models: number) {
      catalogCompleted++
      catalogModels = models
      catalogLastCompleted = Math.round(performance.now() - started)
    },
    catalogAborted(value: boolean) { catalogSignalAborted ||= value },
    failed(error: unknown) {
      failure ??= {
        checkpoint,
        kind: catalogSignalAborted ? "catalog-signal-aborted"
          : error instanceof Error && error.message === "catalog-deadline" ? "catalog-deadline"
          : error instanceof Error && error.message === "catalog-provider-missing" ? "catalog-provider-missing"
          : error instanceof DOMException && error.name === "TimeoutError" ? "timeout"
          : error instanceof Error && error.message === "fixture-contract" ? "contract"
          : "unclassified",
        elapsed_ms: Math.round(performance.now() - started),
      }
    },
    snapshot: () => ({
      checkpoint, failure, timings: { ...timings }, catalogCalls, catalogCompleted, catalogModels,
      catalogLastStarted, catalogLastCompleted, catalogSignalAborted,
    }),
  }
}
