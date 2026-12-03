import { pathToFileURL } from "node:url"
import { writeFileSync } from "node:fs"

// Only aggregate metadata leaves this synthetic, network-isolated fixture.
const source = process.env.OPENCODE_TEST_SOURCE!
const output = process.env.OPENCODE_TEST_OUTPUT!
const project = process.env.OPENCODE_TEST_PROJECT!
const candidate = process.env.OPENCODE_REEXECUTION_CANDIDATE === "1"
let OpenCode: any
try {
  ;({ OpenCode } = await import(pathToFileURL(source + "/packages/sdk/src/index.ts").href))
} catch (error) {
  writeFileSync(output + "/startup.json", JSON.stringify({ import_failed: true,
    kind: error instanceof SyntaxError ? "syntax" : error instanceof TypeError ? "type" : "other",
    readonly: String(error).includes("read-only"), native: String(error).includes(".so"),
    resolution: String(error).includes("resolve") }))
  process.exit(1)
}
const faults = ["header-timeout", "body-timeout", "disconnect", "incomplete-stream", "replay-failure"] as const
const paths = ["session", "buffered", "manual", "automatic", "background", "title"] as const
type Row = { path: string, fault: string, dispatches: number, failed: boolean }
const rows: Row[] = []
const intentional: { dispatches: number, identical_body: boolean }[] = []
let active: Row | undefined
let lastBody: string | undefined
let seeding = false
let backgroundFailed = false
let denied = 0
let failure: string | null = null
const ensure = (condition: unknown, code: string) => { if (!condition) throw new Error(code) }
const chunk = (model: string, delta: unknown, finish: string | null = null) =>
  `data: ${JSON.stringify({ id: "synthetic", object: "chat.completion.chunk", created: 1, model,
    choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`
const success = (model: string) => chunk(model, { role: "assistant", content: "Synthetic title" }) +
  chunk(model, {}, "stop") + `data: ${JSON.stringify({ id: "synthetic", object: "chat.completion.chunk",
    created: 1, model, choices: [], usage: { prompt_tokens: seeding ? 30000 : 100,
      completion_tokens: 10, total_tokens: seeding ? 30010 : 110 } })}\n\ndata: [DONE]\n\n`
const failingBody = (kind: string, model: string) => new ReadableStream<Uint8Array>({
  start(controller) {
    const partial = kind === "incomplete-stream" ? chunk(model, { role: "assistant", content: "Synthetic partial" }) : ": open\n\n"
    controller.enqueue(new TextEncoder().encode(partial))
    if (kind === "incomplete-stream") controller.close()
    else if (kind === "disconnect" || kind === "replay-failure")
      setTimeout(() => controller.error(new Error("synthetic-stream-failure")), 10)
  },
})
const server = Bun.serve({
  hostname: "127.0.0.1", port: 0,
  async fetch(request) {
    const body = await request.json() as any
    if (active?.path === "buffered") lastBody = JSON.stringify(body)
    ensure(new URL(request.url).pathname === "/v1/chat/completions", "unexpected-path")
    const row = active
    const targeted = row && (row.path === "title" ? body.model === "title" :
      ["manual", "automatic", "background"].includes(row.path) ? body.model === "compaction" : body.model === "main")
    if (targeted) {
      row.dispatches++
      ensure(row.dispatches <= 3, "dispatch-cap")
      if (row.dispatches > 1) return Response.json({ error: { message: "synthetic-stop", type: "server_error" } },
        { status: 503, headers: { "x-should-retry": "false" } })
      if (row.fault === "header-timeout") await Bun.sleep(1500)
      if (["body-timeout", "disconnect", "incomplete-stream"].includes(row.fault))
        return new Response(failingBody(row.fault, body.model),
          { headers: { "content-type": "text/event-stream", "x-should-retry": "false" } })
    }
    // Title fallback uses the primary model; count it in the SAME logical operation.
    if (row?.path === "title" && body.model === "main" &&
      JSON.stringify(body.messages).includes("Reply with only the title.")) row.dispatches++
    return new Response(success(body.model), { headers: { "content-type": "text/event-stream" } })
  },
})
const origin = `http://127.0.0.1:${server.port}`
const deadline = () => AbortSignal.timeout(30000)
async function waitUntil(check: () => boolean, code: string) {
  const end = performance.now() + 30000
  while (!check()) {
    ensure(performance.now() < end, code)
    await Bun.sleep(10)
  }
}
let exitCode = 0
try {
  for (const path of paths) {
    for (const fault of faults) {
      active = undefined
      backgroundFailed = false
      const row: Row = { path, fault, dispatches: 0, failed: false }
      rows.push(row)
      const config = {
        ...(candidate ? { model_reexecution: "never" } : {}),
        model: "teeport/main", warming: false,
        permissions: [{ action: "*", resource: "*", effect: "deny" }],
        policies: [{ action: "provider.use", resource: "*", effect: "deny" },
          { action: "provider.use", resource: "teeport", effect: "allow" }],
        agents: Object.fromEntries(["build", "plan", "general", "explore", "title", "compaction", "summary"].map((name) =>
          [name, { model: "teeport/" + (name === "title" ? "title" : name === "compaction" ? "compaction" : "main") }])),
        compaction: { auto: path === "automatic" || path === "background",
          background: path === "background", keep: { tokens: 2048 }, buffer: "25%" },
        experimental: { full_codemode: false, codemode_agents: false, home_memory: false, sqlite_fts: false },
        providers: { teeport: {
          package: "@opencode/ai/providers/openai-compatible",
          settings: { baseURL: origin + "/v1", encoding: "none", headerTimeout: 1000, chunkTimeout: 1000,
            timeout: 5000, compaction: { type: "summary" } },
          compatibility: { maxTokensField: "max_tokens", requireFinishReason: true, streamUsage: true },
          body: { parallel_tool_calls: false },
          models: Object.fromEntries(["main", "title", "compaction"].map((id) => [id, {
            modelID: id, capabilities: { tools: false, reasoning: { supported: false }, freeform: [],
              input: ["text"], output: ["text"] }, limit: { context: 32768, input: 24576, output: 4096 },
          }])),
        } },
      }
      const sdk = await OpenCode.create({
        app: { name: "teeport-reexecution", version: "2.4.3", channel: "release" },
        database: { path: `${process.env.XDG_DATA_HOME}/${path}-${fault}.sqlite` },
        config: { directory: process.env.XDG_CONFIG_HOME, global: false, system: false,
          project: false, claude: false, content: JSON.stringify(config) },
        instructions: { claude: false }, models: { fetch: false, snapshot: false },
        fs: { filewatcher: false, fff: false },
        log: { emit(entry: any) {
          if (entry.message === "background compaction failed") backgroundFailed = true
        } },
        fetch: async (input: any, init: any) => {
          const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url)
          if (url.origin !== origin) { denied++; throw new Error("outside-fixture") }
          const body = await new Request(input, init).clone().json() as any
          const target = active && (active.path === "title" ? body.model === "title" :
            ["manual", "automatic", "background"].includes(active.path) ? body.model === "compaction" : body.model === "main")
          const replay = target && active?.fault === "replay-failure" && active.dispatches === 0
          const response = await globalThis.fetch(input, init)
          if (replay && active?.dispatches === 1) {
            // A complete validated fixture result exists locally before replay fails.
            await response.arrayBuffer()
            return new Response(failingBody("replay-failure", "main"),
              { headers: { "content-type": "text/event-stream", "x-should-retry": "false" } })
          }
          return response
        },
      })
      try {
        async function ready() {
          for (let n = 0; n < 100; n++) {
            const models = await sdk.model.list({ location: { directory: project } }, { signal: deadline() })
            if (models.data.some((m: any) => m.providerID === "teeport")) return
            await Bun.sleep(20)
          }
          throw new Error("catalog-deadline")
        }
        await ready()
        await sdk.credential.create({ integrationID: "teeport", label: "Synthetic",
          value: { type: "key", key: "TEEPORT_SYNTHETIC_ONLY" } }, { signal: deadline() })
        const session = await sdk.sessions.create({ location: { directory: project },
          ...(path === "title" ? {} : { title: "Synthetic named session" }) }, { signal: deadline() })
        const prompt = async (text: string) => {
          await sdk.sessions.prompt({ sessionID: session.id, text }, { signal: deadline() })
          await sdk.experimental.session.wait({ sessionID: session.id }, { signal: deadline() })
        }
        if (["manual", "automatic"].includes(path)) {
          seeding = path === "automatic"
          await prompt("Synthetic seed")
          seeding = false
        }
        active = row
        if (path === "buffered") {
          try {
            await sdk.sessions.generate({ sessionID: session.id, prompt: "Synthetic generation" },
              { signal: deadline() })
          } catch { row.failed = true }
          if (fault === "disconnect") {
            const original = lastBody
            for (let n = 0; n < 2; n++) {
              const next: Row = { path, fault, dispatches: 0, failed: false }
              active = next
              try {
                await sdk.sessions.generate({ sessionID: session.id, prompt: "Synthetic generation" },
                  { signal: deadline() })
              } catch { next.failed = true }
              intentional.push({ dispatches: next.dispatches, identical_body: original === lastBody })
              ensure(next.dispatches === (candidate ? 1 : 2) && original === lastBody, "identical-new-request")
            }
            active = row
          }
        } else if (path === "manual") {
          await sdk.sessions.compact({ sessionID: session.id }, { signal: deadline() })
          await sdk.experimental.session.wait({ sessionID: session.id }, { signal: deadline() })
        } else {
          seeding = path === "background"
          await prompt("Synthetic generation")
          seeding = false
          if (path === "background") {
            await waitUntil(() => backgroundFailed, "background-terminal-deadline")
            row.failed = true
          }
          if (path === "title") {
            await waitUntil(() => row.dispatches > 0, "title-dispatch-deadline")
            // Title tasks have no public join. Preserve an explicit observation window,
            // rather than treating session.wait or immediate host close as a title join.
            await Bun.sleep(5000)
            row.failed = (await sdk.sessions.get({ sessionID: session.id }, { signal: deadline() })).title !== "Synthetic title"
          }
        }
        const context = await sdk.sessions.context({ sessionID: session.id }, { signal: deadline() })
        row.failed ||= context.some((m: any) => m.error || (m.type === "compaction" && m.status === "failed"))
        ensure(row.dispatches > 0, "path-not-exercised")
        if (candidate) ensure(row.dispatches === 1, "automatic-redispatch")
      } finally {
        active = undefined
        seeding = false
        await sdk.close()
      }
    }
  }
} catch (error) {
  const codes = ["unexpected-path", "dispatch-cap", "background-terminal-deadline", "title-dispatch-deadline",
    "path-not-exercised", "automatic-redispatch", "identical-new-request", "catalog-deadline"]
  failure = error instanceof Error && codes.includes(error.message) ? error.message : "sdk-operation"
  exitCode = 1
} finally {
  server.stop(true)
  writeFileSync(output + "/reexecution.json", JSON.stringify({
    schema: "teeport.opencode.reexecution.v1", candidate, release_qualified: false,
    completed: rows.length === paths.length * faults.length && exitCode === 0,
    title_observation_ms: 5000, denied_destinations: denied, rows, intentional, failure,
  }, null, 2) + "\n")
}
process.exitCode = exitCode
