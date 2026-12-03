import { pathToFileURL } from "node:url"
import { writeFileSync } from "node:fs"

// Only aggregate metadata leaves this synthetic, network-isolated fixture.
const source = process.env.OPENCODE_TEST_SOURCE!
const output = process.env.OPENCODE_TEST_OUTPUT!
const project = process.env.OPENCODE_TEST_PROJECT!
const candidate = true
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
const paths = ["session", "buffered", "manual", "automatic", "background", "title", "summary", "stateless"] as const
const cases = [
  ...paths.flatMap((path) => faults.map((fault) => ({ path: String(path), fault: String(fault) }))),
  { path: "session", fault: "output-limit" },
  { path: "session", fault: "context-overflow" },
  { path: "buffered-choice", fault: "tool-choice-rejected" },
  ...["manual", "automatic", "background"].map((path) => ({ path, fault: "context-overflow" })),
  { path: "tools", fault: "success" },
]
type Row = { path: string, fault: string, dispatches: number, failed: boolean }
const rows: Row[] = []
const intentional: { dispatches: number, identical_body: boolean }[] = []
type CredentialRow = { name: string, dispatches: number, matched: boolean, failed: boolean }
const credentials: CredentialRow[] = []
const toolContinuation = { completed: false, step_dispatches: [] as number[], tool_results: 0 }
const credentialRequests = new Map<string, {
  row: CredentialRow, expected: string | null, started?: () => void, release?: Promise<void>,
}>()
let active: Row | undefined
let lastBody: string | undefined
let seeding = false
let backgroundFailed = false
let titleSettled = false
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
    ensure(new URL(request.url).pathname === "/v1/chat/completions", "unexpected-path")
    const credentialRequest = [...credentialRequests].find(([name]) =>
      JSON.stringify(body.messages).includes("TEEPORT_CREDENTIAL_" + name))?.[1]
    if (credentialRequest) {
      const { row, expected } = credentialRequest
      row.dispatches++
      row.matched = request.headers.get("authorization") === expected
      ensure(row.dispatches === 1 && row.matched, "credential-propagation")
      credentialRequest.started?.()
      await credentialRequest.release
      if (row.name === "missing" || row.name === "invalid")
        return Response.json({ error: { message: "synthetic-authorization", type: "authentication_error" } },
          { status: 401, headers: { "x-should-retry": "false" } })
      return new Response(success(body.model), { headers: { "content-type": "text/event-stream" } })
    }
    ensure(request.headers.get("authorization") === "Bearer TEEPORT_SYNTHETIC_ONLY", "credential-propagation")
    if (active?.path === "tools") {
      const step = body.messages.filter((message: any) => message.role === "tool").length
      toolContinuation.step_dispatches[step] = (toolContinuation.step_dispatches[step] ?? 0) + 1
      active.dispatches++
      ensure(step <= 3 && toolContinuation.step_dispatches[step] === 1, "tool-continuation")
      if (step < 3) {
        ensure(body.tools.some((tool: any) => tool.function?.name === "read"), "tool-continuation")
        return new Response(chunk(body.model, { role: "assistant", tool_calls: [{
          index: 0, id: "synthetic-read-" + step, type: "function",
          function: { name: "read", arguments: JSON.stringify({ path: project + "/synthetic.txt" }) },
        }] }) + chunk(body.model, {}, "tool_calls") + "data: [DONE]\n\n",
          { headers: { "content-type": "text/event-stream" } })
      }
      return new Response(success(body.model), { headers: { "content-type": "text/event-stream" } })
    }
    if (active?.path === "buffered") lastBody = JSON.stringify(body)
    const row = active
    const targeted = row && (row.path === "title" ? body.model === "title" :
      ["manual", "automatic", "background"].includes(row.path) ? body.model === "compaction" : body.model === "main")
    if (row?.path === "session" && body.model === "compaction") {
      row.dispatches++
      return Response.json({ error: { message: "synthetic-stop", type: "server_error" } }, { status: 503 })
    }
    if (targeted) {
      row.dispatches++
      ensure(row.dispatches <= 3, "dispatch-cap")
      if (row.dispatches > 1) return Response.json({ error: { message: "synthetic-stop", type: "server_error" } },
        { status: 503, headers: { "x-should-retry": "false" } })
      if (row.fault === "header-timeout") await Bun.sleep(1500)
      if (row.fault === "context-overflow")
        return Response.json({ error: { message: "Synthetic context overflow", code: "context_length_exceeded" } },
          { status: 400 })
      if (row.fault === "tool-choice-rejected")
        return Response.json({ error: { message: "Synthetic tool_choice rejection", param: "tool_choice" } },
          { status: 400 })
      if (row.fault === "output-limit")
        return new Response(chunk(body.model, { role: "assistant", content: "Synthetic partial" }) +
          chunk(body.model, {}, "length") + "data: [DONE]\n\n",
          { headers: { "content-type": "text/event-stream" } })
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
  for (const { path, fault } of cases) {
      active = undefined
      backgroundFailed = false
      titleSettled = false
      const row: Row = { path, fault, dispatches: 0, failed: false }
      if (path !== "tools") rows.push(row)
      const config = {
        ...(candidate ? { model_reexecution: "never" } : {}),
        model: "teeport/main", warming: false,
        permissions: [{ action: "*", resource: "*", effect: "deny" },
          ...(path === "tools" ? [{ action: "read", resource: "synthetic.txt", effect: "allow" }] : [])],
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
            modelID: id, capabilities: { tools: path === "buffered-choice" || path === "tools", reasoning: { supported: false }, freeform: [],
              input: ["text"], output: ["text"] }, limit: { context: 32768, input: 24576, output: 4096 },
          }])),
        } },
      }
      const sdk = await OpenCode.create({
        app: { name: "teeport-reexecution", version: "2.4.3-teeport.1", channel: "teeport" },
        database: { path: `${process.env.XDG_DATA_HOME}/${path}-${fault}.sqlite` },
        config: { directory: process.env.XDG_CONFIG_HOME, global: false, system: false,
          project: false, claude: false, content: JSON.stringify(config) },
        instructions: { claude: false }, models: { fetch: false, snapshot: false },
        fs: { filewatcher: false, fff: false },
        log: { emit(entry: any) {
          if (entry.message === "background compaction failed") backgroundFailed = true
          if (entry.message === "title generation settled") titleSettled = true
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
        async function ready(directory = project) {
          for (let n = 0; n < 100; n++) {
            const models = await sdk.model.list({ location: { directory } }, { signal: deadline() })
            if (models.data.some((m: any) => m.providerID === "teeport")) return
            await Bun.sleep(20)
          }
          throw new Error("catalog-deadline")
        }
        await ready()
        if (path === "tools") writeFileSync(project + "/synthetic.txt", "Synthetic tool result\n")
        if (path === "stateless") await ready(process.env.XDG_CONFIG_HOME!)
        const credentialA = await sdk.credential.create({ integrationID: "teeport", label: "Synthetic",
          value: { type: "key", key: "TEEPORT_SYNTHETIC_ONLY" } }, { signal: deadline() })
        const session = await sdk.sessions.create({ location: { directory: project },
          ...(path === "summary" ? { agent: "summary" } : {}),
          ...(path === "title" ? {} : { title: "Synthetic named session" }) }, { signal: deadline() })
        const prompt = async (text: string) => {
          await sdk.sessions.prompt({ sessionID: session.id, text }, { signal: deadline() })
          await sdk.experimental.session.wait({ sessionID: session.id }, { signal: deadline() })
        }
        if (["manual", "automatic"].includes(path) || (path === "session" && fault === "context-overflow")) {
          seeding = path === "automatic"
          await prompt("Synthetic seed")
          seeding = false
        }
        active = row
        if (path === "stateless") {
          try {
            await sdk.experimental.generate.text({ model: { providerID: "teeport", id: "main" }, prompt: "Synthetic generation" },
              { signal: deadline() })
          } catch { row.failed = true }
        } else if (path === "buffered" || path === "buffered-choice") {
          try {
            await sdk.sessions.generate({ sessionID: session.id, prompt: "Synthetic generation",
              ...(path === "buffered-choice" ? { output: { type: "object", properties: { answer: { type: "string" } } } } : {}) },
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
            active = undefined
            const checkCredential = async (name: string, expected: string | null,
              hold?: { started: () => void, release: Promise<void> }) => {
              const check: CredentialRow = { name, dispatches: 0, matched: false, failed: false }
              credentials.push(check)
              credentialRequests.set(name, { row: check, expected, ...hold })
              try {
                await sdk.sessions.generate({ sessionID: session.id, prompt: "TEEPORT_CREDENTIAL_" + name },
                  { signal: deadline() })
              } catch { check.failed = true }
              ensure(check.dispatches === 1 && check.matched &&
                check.failed === ["missing", "invalid"].includes(name), "credential-propagation")
            }
            await checkCredential("account-a", "Bearer TEEPORT_SYNTHETIC_ONLY")
            const credentialB = await sdk.credential.create({ integrationID: "teeport", label: "Synthetic B",
              value: { type: "key", key: "TEEPORT_SYNTHETIC_B" } }, { signal: deadline() })
            await checkCredential("account-b", "Bearer TEEPORT_SYNTHETIC_B")
            await sdk.credential.activate({ credentialID: credentialA.id }, { signal: deadline() })
            await checkCredential("switch-a", "Bearer TEEPORT_SYNTHETIC_ONLY")
            let started!: () => void
            let release!: () => void
            const arrived = new Promise<void>((resolve) => { started = resolve })
            const held = new Promise<void>((resolve) => { release = resolve })
            const pending = checkCredential("concurrent-a", "Bearer TEEPORT_SYNTHETIC_ONLY", { started, release: held })
            await Promise.race([arrived, pending.then(() => { throw new Error("credential-propagation") })])
            try {
              await sdk.credential.activate({ credentialID: credentialB.id }, { signal: deadline() })
              await checkCredential("concurrent-b", "Bearer TEEPORT_SYNTHETIC_B")
            } finally { release() }
            await pending
            const invalid = await sdk.credential.create({ integrationID: "teeport", label: "Synthetic invalid",
              value: { type: "key", key: "TEEPORT_SYNTHETIC_INVALID" } }, { signal: deadline() })
            await checkCredential("invalid", "Bearer TEEPORT_SYNTHETIC_INVALID")
            for (const credential of [credentialA, credentialB, invalid])
              await sdk.credential.remove({ credentialID: credential.id }, { signal: deadline() })
            await checkCredential("missing", null)
            credentialRequests.clear()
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
            // The maintained runtime emits this only after the entire task, including
            // fallback decisions and durable title settlement, has terminated.
            await waitUntil(() => titleSettled, "title-terminal-deadline")
            row.failed = (await sdk.sessions.get({ sessionID: session.id }, { signal: deadline() })).title !== "Synthetic title"
          }
        }
        const context = await sdk.sessions.context({ sessionID: session.id }, { signal: deadline() })
        row.failed ||= context.some((m: any) => m.error || (m.type === "compaction" && m.status === "failed"))
        ensure(row.dispatches > 0, "path-not-exercised")
        if (path === "tools") {
          toolContinuation.tool_results = context.flatMap((message: any) => message.content ?? [])
            .filter((part: any) => part.type === "tool" && part.state.status === "completed").length
          toolContinuation.completed = !row.failed && row.dispatches === 4 && toolContinuation.tool_results === 3
          ensure(toolContinuation.completed, "tool-continuation")
        } else if (candidate) ensure(row.dispatches === 1, "automatic-redispatch")
      } finally {
        active = undefined
        seeding = false
        await sdk.close()
      }
  }
} catch (error) {
  const codes = ["unexpected-path", "dispatch-cap", "background-terminal-deadline", "title-dispatch-deadline", "title-terminal-deadline",
    "path-not-exercised", "automatic-redispatch", "identical-new-request", "catalog-deadline", "credential-propagation",
    "tool-continuation"]
  failure = error instanceof Error && codes.includes(error.message) ? error.message : "sdk-operation"
  exitCode = 1
} finally {
  server.stop(true)
  writeFileSync(output + "/reexecution.json", JSON.stringify({
    schema: "teeport.opencode.packaged-reexecution.v1", candidate, release_qualified: false,
    completed: rows.length === cases.length - 1 && exitCode === 0,
    title_barrier: "task-terminal", denied_destinations: denied, rows, intentional, credentials,
    tool_continuation: toolContinuation, failure,
  }, null, 2) + "\n")
}
process.exitCode = exitCode
