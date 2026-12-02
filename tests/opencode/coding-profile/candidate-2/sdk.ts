import { pathToFileURL } from "node:url"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { isDeepStrictEqual } from "node:util"

const ensure = (value: unknown) => { if (!value) throw Error("fixture-contract") }
const load = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))
const plan = load("./plan.json")
const profile = load("./profile.json")
const config = load(profile.base_configuration)
// Supported native module selection before SDK creation, not tool/body filtering.
config.plugins.push("-" + profile.disable_builtin)
const originalSchemas = load("../../schemas.json")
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
  for (const [name, value] of Object.entries({ requests, responses, cases, summary: {
    status, phase, requests: requests.length, deniedOrigins, deniedSensitiveRequests, deniedDestinations,
  } })) writeFileSync(`${output}/${name}.json`, JSON.stringify(value, null, 2) + "\n")
}

async function main() {
  const { OpenCode } = await import(pathToFileURL(process.env.OPENCODE_TEST_SOURCE! + "/packages/sdk/src/index.ts").href)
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
        const allowed = ["model", "messages", "tools", "tool_choice", "parallel_tool_calls", "stream",
          "stream_options", "max_tokens", "temperature", "top_p", "n"]
        ensure(Object.keys(body).every((key) => allowed.includes(key)))
        ensure(body.stream === true && body.parallel_tool_calls === false)
        ensure(isDeepStrictEqual(body.stream_options, { include_usage: true }))
        const item = plan.cases.find((c: any) => c.id === phase)
        ensure(item)
        const title = body.model === "coding-title"
        ensure(title || body.model === "coding-main")
        const sameKind = requests.filter((r) => r.phase === phase && r.body?.model === body.model)
        ensure(sameKind.length <= (title ? 1 : 4))
        if (!title) {
          const tools = body.tools ?? []
          ensure(isDeepStrictEqual(tools.map((t: any) => t.function.name).sort(), [...profile.expected_tools].sort()))
          for (const tool of tools) {
            ensure(tool.type === "function")
            ensure(isDeepStrictEqual(tool.function.parameters, originalSchemas[tool.function.name]))
          }
        } else ensure(!body.tools?.length)
        const results = body.messages.filter((m: any) => m.role === "tool")
        const count = results.length
        if (!title) {
          ensure(count === sameKind.length - 1 && count <= 3)
          for (let n = 0; n < count; n++) ensure(results[n].content.includes(item.rounds[n].result_canary))
        }
        const round = !title && count < 3 ? item.rounds[count] : undefined
        const callID = "call_tp_" + (plan.cases.indexOf(item) * 3 + count + 1).toString(16).padStart(32, "0")
        const delta = round ? { role: "assistant", tool_calls: [{
          index: 0, id: callID, type: "function",
          function: { name: round.name, arguments: JSON.stringify(round.arguments) },
        }] } : { role: "assistant", content: title ? item.title : item.final }
        const chunk = (delta: any, finish: string | null = null) => ({
          id: "chatcmpl-synthetic-coding-2", object: "chat.completion.chunk", created: 1, model: body.model,
          choices: [{ index: 0, delta, finish_reason: finish }],
        })
        const wire = [chunk(delta), chunk({}, round ? "tool_calls" : "stop"), {
          id: "chatcmpl-synthetic-coding-2", object: "chat.completion.chunk", created: 1, model: body.model,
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
  let sdk: any
  try {
    sdk = await OpenCode.create({
      app: { name: "teeport-synthetic-coding-2", version: "2.4.3", channel: "release" },
      database: { path: process.env.XDG_DATA_HOME + "/coding.sqlite" },
      config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
      instructions: { claude: false },
      models: { fetch: false, snapshot: false },
      fs: { filewatcher: false, fff: false },
      log: { emit: () => {} },
      fetch: async (input: any, init: any) => {
        const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url)
        if (url.origin !== "http://127.0.0.1:8787") {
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
      const available = await sdk.model.list({ location: { directory: project } },
        { signal: AbortSignal.timeout(Math.max(1, Math.ceil(catalogDeadline - performance.now()))) })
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
        const deadline = performance.now() + 30000
        while (true) {
          const remaining = Math.ceil(deadline - performance.now())
          ensure(remaining > 0)
          const current = await sdk.sessions.get({ sessionID: session.id }, { signal: AbortSignal.timeout(remaining) })
          if (current.title === item.title) { cases[item.id].title = current.title; break }
          await Bun.sleep(Math.min(10, remaining))
        }
        const current = cases[item.id]
        current.messages = await sdk.sessions.context({ sessionID: session.id })
        current.files = {}
        for (const path of Object.keys({ ...item.initial_files, ...item.expected_files }))
          current.files[path] = readFileSync(project + "/" + path, "utf8")
        const assistants = current.messages.filter((m: any) => m.type === "assistant")
        ensure(assistants.length === 4 && assistants.at(-1).finish === "stop")
        const tools = assistants.flatMap((m: any) => m.content.filter((p: any) => p.type === "tool"))
        ensure(tools.length === 3)
        for (let n = 0; n < 3; n++) {
          ensure(tools[n].name === item.rounds[n].name && tools[n].state.status === "completed")
          ensure(isDeepStrictEqual(tools[n].state.input, item.rounds[n].arguments))
        }
        ensure(tools[2].state.metadata.exit === 0)
        ensure(isDeepStrictEqual(current.files, { ...item.initial_files, ...item.expected_files }))
        ensure(requests.filter((r) => r.phase === phase).length === 5)
        current.status = "completed"
      } catch {
        cases[item.id].status = "failed"
        await sdk.sessions.interrupt({ sessionID: session.id }, { signal: AbortSignal.timeout(3000) }).catch(() => {})
        cases[item.id].messages = await sdk.sessions.context({ sessionID: session.id }).catch(() => [])
      }
      persist()
    }
    ensure(plan.cases.every((item: any) => cases[item.id].status === "completed"))
    ensure(requests.length === plan.expected_posts && !requests.some((r) => r.fixture_rejected))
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
