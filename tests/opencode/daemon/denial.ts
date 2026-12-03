import { pathToFileURL } from "node:url"
import { writeFileSync } from "node:fs"
import { config } from "../coding-profile/candidate-3/config"
import { ensure, requestContract } from "../coding-profile/candidate-4/contract"
import { catalogReady, setupDiagnostic } from "../coding-profile/candidate-6/setup"
import { fetchToOrigin } from "./fetch"

// The external encrypted upstream fixture selects its hostile response. This
// client neither supplies a completion nor changes the daemon's verification.
const diagnostic = setupDiagnostic()
let requests = 0
const run = async () => {
  const project = process.env.OPENCODE_TEST_PROJECT!
  ensure(project && project !== "/" && process.env.OPENCODE_TEST_OUTPUT)
  const { OpenCode } = await import(pathToFileURL(process.env.OPENCODE_TEST_SOURCE! + "/packages/sdk/src/index.ts").href)
  const sdk = await OpenCode.create({
    app: { name: "teeport-encrypted-denial-client", version: "2.4.3", channel: "release" },
    database: { path: process.env.XDG_DATA_HOME + "/denial-client.sqlite" },
    config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
    instructions: { claude: false }, models: { fetch: false, snapshot: false },
    fs: { filewatcher: false, fff: false }, log: { emit: () => {} },
    fetch: async (input: any, init: any) => {
      const request = new Request(input, init)
      const url = new URL(request.url)
      ensure(url.origin === "http://127.0.0.1:8787" && request.method === "POST"
        && url.pathname === "/v1/chat/completions")
      requestContract(await request.clone().text())
      requests++
      ensure(requests <= 4)
      return fetchToOrigin(request, undefined, url.origin, () => {})
    },
  })
  try {
    await catalogReady(sdk, project, diagnostic)
    await sdk.credential.create({ integrationID: "teeport", label: "Synthetic hostile fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_CODING_KEY" } })
    // An explicit title avoids starting an unrelated title generation.
    const session = await sdk.sessions.create({ location: { directory: project }, title: "Synthetic denial" })
    await sdk.sessions.prompt({ sessionID: session.id, text: "TEEPORT_SYNTHETIC_DENIAL_CANARY" })
    await sdk.experimental.session.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(30000) })
    const messages = await sdk.sessions.context({ sessionID: session.id })
    const assistants = messages.filter((message: any) => message.type === "assistant")
    ensure(assistants.length > 0 && requests > 0)
    ensure(assistants.every((message: any) => message.finish === "error" && message.content.length === 0))
    return { status: "pass", native_requests: requests, released_text: 0, released_tools: 0,
      completion_source: "external-daemon", synthetic_admission: true }
  } finally { await sdk.close() }
}
run().then((report) => {
  writeFileSync(process.env.OPENCODE_TEST_OUTPUT! + "/denial.json", JSON.stringify(report, null, 2) + "\n")
}).catch(() => {
  try {
    writeFileSync(process.env.OPENCODE_TEST_OUTPUT! + "/denial.json", JSON.stringify({
      status: "failed", native_requests: requests,
    }) + "\n")
  } catch {}
  process.exitCode = 1
})
