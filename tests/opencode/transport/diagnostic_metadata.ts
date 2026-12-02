import { renameSync, writeFileSync } from "node:fs"
import vocabulary from "./diagnostic-vocabulary.json"

const bounded = (value: number, maximum: number) =>
  Number.isFinite(value) && value >= 0 && value <= maximum ? Math.floor(value) : null
const choose = (value: unknown, allowed: readonly unknown[], fallback: string) =>
  allowed.includes(value) ? value as string : fallback

/** Contains only closed enums and bounded numbers, never SDK error/context objects. */
export class DiagnosticMetadata {
  private origin = performance.now()
  private branded = new WeakMap<object, string>()
  private checkpoints: any[] = []
  private requests: any[] = []
  private failure: any = { ensure_code: "not-harness-ensure", error_kind: "unknown" }
  private failureRecorded = false
  private toolState: any = { status: "not_attempted" }
  private truncated = false
  private persisted = new Set<string>()

  constructor(private phase: () => string, private save: (value: unknown) => void) {}

  snapshot() {
    const model_counts: Record<string, number> = {}
    for (const request of this.requests) model_counts[request.model_enum] = (model_counts[request.model_enum] ?? 0) + 1
    // A fresh plain object prevents callers from obtaining private SDK objects.
    return JSON.parse(JSON.stringify({ version: 1, truncated: this.truncated,
      failure: this.failure, checkpoints: this.checkpoints, requests: this.requests,
      model_counts, tool_state: this.toolState }))
  }

  persist(boundary: "failure" | "failure-context" | "end") {
    if (!["failure", "failure-context", "end"].includes(boundary)) return
    if (boundary !== "end" && !this.failureRecorded) return
    if (this.persisted.has(boundary)) return
    this.persisted.add(boundary)
    this.save(this.snapshot())
  }

  begin(checkpoint: string) {
    const started = performance.now()
    if (!vocabulary.checkpoints.includes(checkpoint)) return undefined
    if (this.checkpoints.length >= 512) { this.truncated = true; return undefined }
    const record = { checkpoint, phase: choose(this.phase(), vocabulary.phases, "unknown_phase"),
      state: "running", start_ms: bounded(started - this.origin, 180000), elapsed_ms: null as number | null }
    this.checkpoints.push(record)
    return { record, started }
  }

  end(token: ReturnType<DiagnosticMetadata["begin"]>, failed = false) {
    const ended = performance.now()
    if (!token) return
    token.record.state = failed ? "failed" : "completed"
    token.record.elapsed_ms = bounded(ended - token.started, 180000)
  }

  async step<T>(checkpoint: string, operation: () => Promise<T>): Promise<T> {
    const token = this.begin(checkpoint)
    try { const value = await operation(); this.end(token); return value }
    catch (error) { this.end(token, true); throw error }
  }

  check<T>(checkpoint: string, operation: () => T): T {
    const token = this.begin(checkpoint)
    try { const value = operation(); this.end(token); return value }
    catch (error) { this.end(token, true); throw error }
  }

  error(code: string) {
    const error = new Error(code)
    if (vocabulary.ensure_codes.includes(code)) this.branded.set(error, code)
    return error
  }

  errorKind(error: any) {
    try { return choose(error?.name, vocabulary.error_kinds, "unknown") }
    catch { return "unknown" }
  }
  phaseName() { return choose(this.phase(), vocabulary.phases, "unknown_phase") }

  failed(error: unknown) {
    if (this.failureRecorded) return
    this.failureRecorded = true
    this.failure = { ensure_code: typeof error === "object" && error !== null
      ? this.branded.get(error) ?? "not-harness-ensure" : "not-harness-ensure",
      error_kind: this.errorKind(error) }
  }

  request(phase: string, model: unknown, toolResults: number, started: number) {
    if (this.requests.length >= 128) { this.truncated = true; return undefined }
    const record = { model_enum: choose(model, vocabulary.models, "unknown_model"),
      phase: choose(phase, vocabulary.phases, "unknown_phase"),
      toolresult_count: bounded(toolResults, 128), request_start_ms: bounded(started - this.origin, 180000),
      response_status: "pending" as string | number, response_elapsed_ms: null as number | null }
    this.requests.push(record)
    return { record, started }
  }

  identify(token: ReturnType<DiagnosticMetadata["request"]>, model: unknown, toolResults: number) {
    if (!token) return
    token.record.model_enum = choose(model, vocabulary.models, "unknown_model")
    token.record.toolresult_count = bounded(toolResults, 128)
  }

  responded(token: ReturnType<DiagnosticMetadata["request"]>, status: unknown) {
    const ended = performance.now()
    if (!token || !vocabulary.response_statuses.includes(status as number)) return
    token.record.response_status = status as number
    token.record.response_elapsed_ms = bounded(ended - token.started, 180000)
  }

  tools(context: any) {
    if (!Array.isArray(context)) { this.toolStatus("unavailable"); return }
    if (context.length > 128) { this.toolStatus("entry_limit"); return }
    const counts = { completed: 0, error: 0, running: 0, streaming: 0, unknown_state: 0 }
    const denials = { "fixture-1": 0, "fixture-2": 0, "fixture-3": 0 }
    let visited = 0
    for (const message of context) {
      if (!Array.isArray(message?.content)) continue
      for (const part of message.content) {
        if (++visited > 128) { this.toolStatus("entry_limit"); return }
        if (part?.type !== "tool") continue
        const status = choose(part.state?.status, ["completed", "error", "running", "streaming"], "unknown_state")
        counts[status as keyof typeof counts]++
        if (part.name === "read" && part.state?.status === "error" && part.state?.error?.type === "permission.rejected") {
          for (const n of [1, 2, 3] as const) {
            if (part.state?.input?.path === `fixture-${n}.txt`) denials[`fixture-${n}`]++
          }
        }
      }
    }
    this.toolState = { status: "ok", counts, denied_fixture_reads: denials }
  }

  toolStatus(status: string) {
    this.toolState = { status: choose(status,
      ["not_attempted", "timeout", "unavailable", "entry_limit", "budget_exhausted"], "unavailable") }
  }

  async failureContext(read: (signal: AbortSignal) => Promise<unknown>) {
    const remaining = 180000 - (performance.now() - this.origin)
    if (remaining < 1) { this.toolStatus("budget_exhausted"); return }
    const budget = Math.floor(Math.min(3000, remaining))
    const token = this.begin("failure-context")
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const result = await Promise.race([
        read(AbortSignal.timeout(budget)).then(value => ({ status: "ok", value }),
          () => ({ status: "unavailable" })),
        new Promise<{ status: string }>(resolve => { timer = setTimeout(() => resolve({ status: "timeout" }), budget) }),
      ])
      if (result.status === "ok" && "value" in result) this.tools(result.value)
      else this.toolStatus(result.status)
    } catch { this.toolStatus("unavailable") }
    finally { if (timer) clearTimeout(timer); this.end(token) }
  }
}

export function diagnosticFile(path: string) {
  return (value: unknown) => {
    // Telemetry failure never changes the tested protocol or error predicate.
    try { writeFileSync(path + ".tmp", JSON.stringify(value) + "\n"); renameSync(path + ".tmp", path) } catch {}
  }
}
