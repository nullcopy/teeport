import { pathToFileURL } from "node:url"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { plan } from "../coding-profile/candidate-3/config"
import { config } from "./config"
import { caseContract, ensure, requestContract, trafficContract } from "../coding-profile/candidate-4/contract"
import { locationReady, promptWithCatalogCheck, setupDiagnostic } from "../coding-profile/candidate-6/setup"
import { fetchToOrigin } from "./fetch"
import { finalizeSdk, lifecycleDiagnostic } from "./lifecycle"

// This client opens no HTTP listener and supplies no completion responses.
// Its only model destination is the actual daemon's loopback listener.
const address = "http://127.0.0.1:8787"
const project = process.env.OPENCODE_TEST_PROJECT!, output = process.env.OPENCODE_TEST_OUTPUT!
const requests: any[] = [], responses: any[] = [], responseReads: Promise<void>[] = []
const cases: Record<string, any> = {}
const lifecycle = lifecycleDiagnostic(output)
process.once("beforeExit", () => lifecycle.at("process-before-exit"))
process.once("exit", (code) => lifecycle.exited(code))
const diagnostic = setupDiagnostic(() => persist())
let phase = "startup", status = "running", deniedOrigins = 0, deniedSensitiveRequests = 0
let responseReadFailed = false
const deniedDestinations: string[] = []
const persist = () => {
  for (const [name, value] of Object.entries({ requests, responses, cases, configuration: config, summary: {
    status, phase, requests: requests.length, deniedOrigins, deniedSensitiveRequests, deniedDestinations,
    setup: diagnostic.snapshot(),
    completion_source: "external-daemon", sdk_fixture_server: false,
  } })) writeFileSync(`${output}/${name}.json`, JSON.stringify(value, null, 2) + "\n")
}

async function main() {
  ensure(output && project && project !== "/" && process.env.OPENCODE_TEST_SOURCE)
  for (const item of plan.cases) for (const [path, content] of Object.entries(item.initial_files)) {
    mkdirSync(project + "/" + path.slice(0, path.lastIndexOf("/")), { recursive: true })
    writeFileSync(project + "/" + path, content as string)
  }
  lifecycle.at("sdk-import")
  const { OpenCode } = await import(pathToFileURL(process.env.OPENCODE_TEST_SOURCE! + "/packages/sdk/src/index.ts").href)
  lifecycle.at("sdk-create")
  const sdk = await OpenCode.create({
    app: { name: "teeport-encrypted-fixture-client", version: "2.4.3", channel: "release" },
    database: { path: process.env.XDG_DATA_HOME + "/daemon-client.sqlite" },
    config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
    instructions: { claude: false }, models: { fetch: false, snapshot: false },
    fs: { filewatcher: false, fff: false }, log: { emit: () => {} },
    fetch: async (input: any, init: any) => {
      const request = new Request(input, init)
      const url = new URL(request.url)
      if (url.origin !== address) {
        deniedOrigins++
        deniedDestinations.push(url.origin + url.pathname)
        if (request.headers.has("authorization") || (await request.clone().text()).includes("TEEPORT_"))
          deniedSensitiveRequests++
        throw Error("outside-daemon")
      }
      ensure(request.method === "POST" && url.pathname === "/v1/chat/completions")
      const body_utf8 = await request.clone().text()
      const body = requestContract(body_utf8)
      ensure(request.headers.get("authorization") === "Bearer TEEPORT_SYNTHETIC_CODING_KEY")
      const index = requests.length
      requests.push({ phase, method: request.method, path: url.pathname, headers: Object.fromEntries(request.headers),
        body_utf8, body })
      persist()
      ensure(requests.length <= 10)
      // Preserve the native request and actual daemon response byte streams.
      lifecycle.nativeStarted()
      let response: Response
      try {
        response = await fetchToOrigin(request, undefined, address, () => { deniedOrigins++ })
        lifecycle.nativeSettled(false)
      } catch (error) {
        lifecycle.nativeSettled(true)
        throw error
      }
      const captured: any = { request_index: index, status: response.status, headers: Object.fromEntries(response.headers) }
      responses.push(captured)
      lifecycle.captureStarted()
      responseReads.push(response.clone().text().then((wire) => { captured.wire = wire; persist() })
        .then(() => { lifecycle.captureSettled(false) },
          () => { responseReadFailed = true; lifecycle.captureSettled(true) }))
      return response
    },
  })
  try {
    lifecycle.at("sdk-created")
    lifecycle.at("workflow")
    phase = "catalog"
    await locationReady(sdk, project, diagnostic)
    diagnostic.at("credential-create")
    await sdk.credential.create({ integrationID: "teeport", label: "Synthetic encrypted fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_CODING_KEY" } })
    for (const item of plan.cases) {
      phase = item.id
      const session = await sdk.sessions.create({ location: { directory: project } })
      const current = cases[item.id] = { sessionID: session.id, status: "running" } as any
      const input = { sessionID: session.id, text: item.prompt }
      let waitSignal: AbortSignal
      if (item === plan.cases[0]) waitSignal = await promptWithCatalogCheck(sdk, input, project, diagnostic)
      else {
        await sdk.sessions.prompt(input)
        waitSignal = AbortSignal.timeout(30000)
      }
      await sdk.experimental.session.wait({ sessionID: session.id }, { signal: waitSignal })
      const deadline = performance.now() + 30000
      while (true) {
        const remaining = Math.ceil(deadline - performance.now())
        ensure(remaining > 0)
        const info = await sdk.sessions.get({ sessionID: session.id }, { signal: AbortSignal.timeout(remaining) })
        if (info.title === item.title) { current.title = info.title; break }
        await Bun.sleep(Math.min(10, remaining))
      }
      current.messages = await sdk.sessions.context({ sessionID: session.id })
      current.files = {}
      for (const path of Object.keys({ ...item.initial_files, ...item.expected_files }))
        current.files[path] = readFileSync(project + "/" + path, "utf8")
      caseContract(item, current)
      current.status = "completed"
      persist()
    }
    trafficContract(requests, plan)
    lifecycle.at("response-drain-before")
    await Promise.all(responseReads)
    lifecycle.at("response-drain-after")
    ensure(!responseReadFailed)
    status = "completed"
    lifecycle.at("workflow-completed")
  } catch (error) {
    lifecycle.failed("workflow-error", error)
    diagnostic.failed(error)
    throw error
  } finally {
    await finalizeSdk(sdk, persist, lifecycle)
  }
}
main().then(() => { lifecycle.at("main-returned") }).catch((error) => {
  status = "failed"
  lifecycle.failed("main-error", error)
  // Output setup/import failures must not turn into unhandled diagnostics.
  try { persist() } catch {}
  process.exitCode = 1
})
