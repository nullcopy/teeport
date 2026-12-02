import { pathToFileURL } from "node:url"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { isDeepStrictEqual } from "node:util"

// The model is a controlled fixture. No tool executor or schema is replaced.
const ensure = (value: unknown) => { if (!value) throw Error("fixture-contract") }
const plan = JSON.parse(readFileSync(new URL("./plan.json", import.meta.url), "utf8"))
const config = JSON.parse(readFileSync(new URL("./configuration.json", import.meta.url), "utf8"))
const originalSchemas = JSON.parse(readFileSync(new URL("../schemas.json", import.meta.url), "utf8"))
const output = process.env.OPENCODE_TEST_OUTPUT!
const project = process.env.OPENCODE_TEST_PROJECT!
const requests: any[] = []
const responses: any[] = []
const cases: Record<string, any> = {}
let phase = "startup"
let deniedOrigins = 0
let deniedSensitiveRequests = 0
const deniedDestinations: string[] = []
let status = "running"
const persist = () => {
  writeFileSync(output + "/requests.json", JSON.stringify(requests, null, 2) + "\n")
  writeFileSync(output + "/responses.json", JSON.stringify(responses, null, 2) + "\n")
  writeFileSync(output + "/cases.json", JSON.stringify(cases, null, 2) + "\n")
  writeFileSync(output + "/summary.json", JSON.stringify({
    status, phase, requests: requests.length, deniedOrigins, deniedSensitiveRequests, deniedDestinations,
  }, null, 2) + "\n")
}

async function main() {
  const source = process.env.OPENCODE_TEST_SOURCE!
  const { OpenCode } = await import(pathToFileURL(source + "/packages/sdk/src/index.ts").href)
  for (const item of plan.cases) for (const [path, content] of Object.entries(item.initial_files)) {
    mkdirSync(project + "/" + path.slice(0, path.lastIndexOf("/")), { recursive: true })
    writeFileSync(project + "/" + path, content as string)
  }
  writeFileSync(output + "/configuration.json", JSON.stringify(config, null, 2) + "\n")
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 8787, maxRequestBodySize: 2097152,
    async fetch(request) {
      const body_utf8 = await request.text()
      const captured: any = { phase, method: request.method, path: new URL(request.url).pathname,
        headers: Object.fromEntries(request.headers), body_utf8 }
      requests.push(captured)
      persist()
      let response: Response
      try {
        const body = JSON.parse(body_utf8)
        captured.body = body
        ensure(requests.length <= plan.post_cap)
        ensure(captured.method === "POST" && captured.path === "/v1/chat/completions")
        const item = plan.cases.find((c: any) => c.id === phase)
        ensure(item)
        const title = body.model === "coding-title"
        ensure(title || body.model === "coding-main")
        if (!title) {
          const tools = body.tools ?? []
          ensure(isDeepStrictEqual(tools.map((t: any) => t.function.name).sort(), [...plan.tools].sort()))
          for (const tool of tools) {
            ensure(tool.type === "function")
            ensure(isDeepStrictEqual(tool.function.parameters, originalSchemas[tool.function.name]))
          }
        }
        const count = body.messages.filter((m: any) => m.role === "tool").length
        const round = !title && count < 3 ? item.rounds[count] : undefined
        const caseIndex = plan.cases.indexOf(item)
        const callID = "call_tp_" + (caseIndex * 3 + count + 1).toString(16).padStart(32, "0")
        const delta = round ? { role: "assistant", tool_calls: [{
          index: 0, id: callID, type: "function",
          function: { name: round.name, arguments: JSON.stringify(round.arguments) },
        }] } : { role: "assistant", content: title ? item.title : item.final }
        const chunk = (delta: any, finish: string | null = null) => ({
          id: "chatcmpl-synthetic-coding", object: "chat.completion.chunk", created: 1, model: body.model,
          choices: [{ index: 0, delta, finish_reason: finish }],
        })
        const wire = [chunk(delta), chunk({}, round ? "tool_calls" : "stop"), {
          id: "chatcmpl-synthetic-coding", object: "chat.completion.chunk", created: 1, model: body.model,
          choices: [], usage: { prompt_tokens: 100, completion_tokens: 10, total_tokens: 110 },
        }].map((v) => `data: ${JSON.stringify(v)}\n\n`).join("") + "data: [DONE]\n\n"
        responses.push({ phase, status: 200, headers: { "content-type": "text/event-stream" }, wire })
        response = new Response(wire, { headers: { "content-type": "text/event-stream" } })
      } catch {
        captured.fixture_rejected = true
        const wire = JSON.stringify({ error: { message: "synthetic_profile_rejected", type: "invalid_request_error" } })
        responses.push({ phase, status: 400, headers: { "content-type": "application/json" }, wire })
        response = new Response(wire, { status: 400, headers: {
          "content-type": "application/json", "x-should-retry": "false",
        } })
      }
      persist()
      return response
    },
  })
  const address = "http://127.0.0.1:8787"
  let sdk: any
  try {
  sdk = await OpenCode.create({
    app: { name: "teeport-synthetic-coding", version: "2.4.3", channel: "release" },
    database: { path: process.env.XDG_DATA_HOME + "/coding.sqlite" },
    config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
    instructions: { claude: false },
    models: { fetch: false, snapshot: false },
    fs: { filewatcher: false, fff: false },
    log: { emit: () => {} },
    fetch: async (input: any, init: any) => {
      const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url)
      if (url.origin !== address) {
        deniedOrigins++
        deniedDestinations.push(url.origin + url.pathname)
        const attempted = new Request(input, init)
        if (attempted.headers.has("authorization") || (await attempted.text()).includes("TEEPORT_"))
          deniedSensitiveRequests++
        persist()
        throw Error("outside-fixture")
      }
      return globalThis.fetch(input, init)
    },
  })
    phase = "catalog"
    const catalogDeadline = performance.now() + 10000
    while (true) {
      const available = await sdk.model.list({ location: { directory: project } })
      if (available.data.some((m: any) => m.providerID === "teeport")) break
      ensure(performance.now() < catalogDeadline)
      await Bun.sleep(20)
    }
    await sdk.credential.create({ integrationID: "teeport", label: "Synthetic coding fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_CODING_KEY" } })
    for (const item of plan.cases) {
      phase = item.id
      const session = await sdk.sessions.create({ location: { directory: project } })
      cases[item.id] = { sessionID: session.id, status: "running" }
      try {
        await sdk.sessions.prompt({ sessionID: session.id, text: item.prompt })
        await sdk.experimental.session.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(30000) })
        // Session idle is not title completion. Observe the actual committed title.
        const deadline = performance.now() + 30000
        while (true) {
          const remaining = Math.ceil(deadline - performance.now())
          ensure(remaining > 0)
          const current = await sdk.sessions.get({ sessionID: session.id }, { signal: AbortSignal.timeout(remaining) })
          if (current.title === item.title) {
            cases[item.id].title = current.title
            break
          }
          await Bun.sleep(Math.min(10, remaining))
        }
        cases[item.id].messages = await sdk.sessions.context({ sessionID: session.id })
        cases[item.id].files = {}
        for (const path of Object.keys({ ...item.initial_files, ...item.expected_files }))
          cases[item.id].files[path] = readFileSync(project + "/" + path, "utf8")
        cases[item.id].status = "completed"
      } catch {
        cases[item.id].status = "failed"
        await sdk.sessions.interrupt({ sessionID: session.id }, { signal: AbortSignal.timeout(3000) }).catch(() => {})
        cases[item.id].messages = await sdk.sessions.context({ sessionID: session.id }).catch(() => [])
      }
      persist()
      ensure(cases[item.id].status === "completed")
    }
    status = "completed"
  } finally {
    persist()
    try { if (sdk) await sdk.close() } finally { server.stop(true) }
  }
}

main().catch(() => {
  status = "failed"
  persist()
  console.log("TEEPORT_CODING:sdk-failed")
  process.exitCode = 1
})
