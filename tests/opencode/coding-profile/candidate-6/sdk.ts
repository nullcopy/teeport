import { pathToFileURL } from "node:url"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { config, plan } from "../candidate-3/config"
import { caseContract, ensure, httpContract, load, trafficContract } from "../candidate-4/contract"
import { setupDiagnostic } from "./setup"
import { promptWithCatalogCheck } from "./activation"
import { executionBudget } from "./budget"
import { nativeAudit } from "./audit"

const profile = load("../candidate-5/profile.json")
const budget = executionBudget(profile.budgets_seconds.sdk * 1000)
const output = process.env.OPENCODE_TEST_OUTPUT!, project = process.env.OPENCODE_TEST_PROJECT!
const requests: any[] = [], responses: any[] = []
const cases: Record<string, any> = {}
let phase = "startup", status = "running", deniedOrigins = 0, deniedSensitiveRequests = 0
const deniedDestinations: string[] = []
const diagnostic = setupDiagnostic()
const persist = () => {
  for (const [name, value] of Object.entries({ requests, responses, cases, summary: {
    status, phase, requests: requests.length, deniedOrigins, deniedSensitiveRequests, deniedDestinations,
    setup: diagnostic.snapshot(),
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
        captured.body = JSON.parse(body_utf8)
        const body = httpContract(captured)
        ensure(requests.length <= profile.post_cap)
        const item = plan.cases.find((c: any) => c.id === phase)
        ensure(item)
        const title = body.model === "coding-title"
        const sameKind = requests.filter((r) => r.phase === phase && r.body?.model === body.model)
        ensure(sameKind.length <= (title ? 1 : 4))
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
          id: "chatcmpl-synthetic-coding-5", object: "chat.completion.chunk", created: 1, model: body.model,
          choices: [{ index: 0, delta, finish_reason: finish }],
        })
        const wire = [chunk(delta), chunk({}, round ? "tool_calls" : "stop"), {
          id: "chatcmpl-synthetic-coding-5", object: "chat.completion.chunk", created: 1, model: body.model,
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
  let sdk: any, closed = false
  try {
    diagnostic.at("sdk-create")
    sdk = await OpenCode.create({
      app: { name: "teeport-synthetic-coding-5", version: "2.4.3", channel: "release" },
      database: { path: process.env.XDG_DATA_HOME + "/coding.sqlite" },
      config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
      instructions: { claude: false }, models: { fetch: false, snapshot: false },
      fs: { filewatcher: false, fff: false }, log: { emit: () => {} },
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
    phase = "credential"
    diagnostic.at("credential-create")
    await sdk.credential.create({ integrationID: "teeport", label: "Synthetic coding fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_CODING_KEY" } })
    for (const item of plan.cases) {
      phase = item.id
      const session = await sdk.sessions.create({ location: { directory: project } })
      cases[item.id] = { sessionID: session.id, status: "running" }
      const timings: Record<string, number> = {}
      let checkpoint = "prompt", activeSignal: AbortSignal | undefined
      const at = (value: string) => { checkpoint = value; timings[value] ??= budget.elapsed() }
      try {
        at("prompt")
        const prompt = { sessionID: session.id, text: item.prompt }
        if (item === plan.cases[0]) await promptWithCatalogCheck(sdk, prompt, project, diagnostic, budget)
        else await sdk.sessions.prompt(prompt, { signal: budget.signal() })
        at("session-wait")
        activeSignal = budget.signal()
        await sdk.experimental.session.wait({ sessionID: session.id }, { signal: activeSignal })
        at("title")
        while (true) {
          activeSignal = budget.signal()
          const current = await sdk.sessions.get({ sessionID: session.id }, { signal: activeSignal })
          if (current.title === item.title) { cases[item.id].title = current.title; break }
          await Bun.sleep(Math.min(10, budget.remaining()))
        }
        at("context")
        const current = cases[item.id]
        current.messages = await sdk.sessions.context({ sessionID: session.id }, { signal: budget.signal() })
        at("files")
        current.files = {}
        for (const path of Object.keys({ ...item.initial_files, ...item.expected_files }))
          current.files[path] = readFileSync(project + "/" + path, "utf8")
        at("contract")
        caseContract(item, current)
        ensure(requests.filter((r) => r.phase === phase).length === 5)
        current.status = "completed"
      } catch {
        cases[item.id].status = "failed"
        cases[item.id].failure = { checkpoint, signal_aborted: activeSignal?.aborted ?? false,
          elapsed_ms: budget.elapsed() }
        await sdk.sessions.interrupt({ sessionID: session.id }, { signal: AbortSignal.timeout(3000) }).catch(() => {})
        cases[item.id].messages = await sdk.sessions.context({ sessionID: session.id },
          { signal: AbortSignal.timeout(3000) }).catch(() => [])
      }
      cases[item.id].timings = timings
      persist()
    }
    ensure(plan.cases.every((item: any) => cases[item.id].status === "completed"))
    trafficContract(requests, plan)
    await sdk.close()
    closed = true
    globalThis.fetch = async () => { throw Error("offline-no-http") }
    diagnostic.at("native-audit")
    budget.remaining()
    const auditStarted = budget.elapsed()
    const audit = await nativeAudit(process.env.OPENCODE_TEST_SOURCE!, requests, cases)
    budget.remaining()
    writeFileSync(output + "/native-audit.json", JSON.stringify({ ...audit,
      elapsed_ms: budget.elapsed() - auditStarted }, null, 2) + "\n")
    diagnostic.at("ready")
    status = "completed"
  } catch (error) {
    diagnostic.failed(error)
    throw error
  } finally {
    persist()
    diagnostic.at("close")
    try { if (sdk && !closed) await sdk.close() } finally { server.stop(true) }
  }
}
main().catch(() => { status = "failed"; persist(); console.log("TEEPORT_CODING:sdk-failed"); process.exitCode = 1 })
