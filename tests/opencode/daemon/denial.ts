import { pathToFileURL } from "node:url"
import { config } from "./config"
import { ensure, requestContract } from "../coding-profile/candidate-4/contract"
import { locationReady, promptWithCatalogCheck } from "../coding-profile/candidate-6/setup"
import { fetchToOrigin } from "./fetch"
import { denialDiagnostic } from "./diagnostic"
import { finalizeSdk, lifecycleDiagnostic } from "./lifecycle"

// The external encrypted upstream fixture selects its hostile response. This
// client neither supplies a completion nor changes the daemon's verification.
const diagnostic = denialDiagnostic(process.env.OPENCODE_TEST_OUTPUT!)
const lifecycle = lifecycleDiagnostic(process.env.OPENCODE_TEST_OUTPUT!)
process.once("beforeExit", () => lifecycle.at("process-before-exit"))
process.once("exit", (code) => lifecycle.exited(code))
diagnostic.persist()
const run = async () => {
  const project = process.env.OPENCODE_TEST_PROJECT!
  ensure(project && project !== "/" && process.env.OPENCODE_TEST_OUTPUT)
  lifecycle.at("sdk-import")
  const { OpenCode } = await import(pathToFileURL(process.env.OPENCODE_TEST_SOURCE! + "/packages/sdk/src/index.ts").href)
  lifecycle.at("sdk-create")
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
      ensure(diagnostic.requested() <= 4)
      lifecycle.nativeStarted()
      try {
        const response = await fetchToOrigin(request, undefined, url.origin, () => {})
        lifecycle.nativeSettled(false)
        return response
      } catch (error) {
        lifecycle.nativeSettled(true)
        throw error
      }
    },
  })
  try {
    lifecycle.at("sdk-created")
    lifecycle.at("workflow")
    diagnostic.at("catalog")
    await locationReady(sdk, project, diagnostic.setup)
    diagnostic.at("credential-create")
    diagnostic.setup.at("credential-create")
    await sdk.credential.create({ integrationID: "teeport", label: "Synthetic hostile fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_CODING_KEY" } })
    // An explicit title avoids starting an unrelated title generation.
    diagnostic.at("session-create")
    const session = await sdk.sessions.create({ location: { directory: project }, title: "Synthetic denial" })
    diagnostic.at("prompt")
    const waitSignal = await promptWithCatalogCheck(sdk, {
      sessionID: session.id, text: "TEEPORT_SYNTHETIC_DENIAL_CANARY",
    }, project, diagnostic.setup)
    diagnostic.at("wait")
    await sdk.experimental.session.wait({ sessionID: session.id }, { signal: waitSignal })
    diagnostic.at("context")
    const messages = await sdk.sessions.context({ sessionID: session.id })
    diagnostic.at("assertions")
    const assistants = messages.filter((message: any) => message.type === "assistant")
    diagnostic.observe(assistants)
    ensure(assistants.length > 0 && diagnostic.snapshot().native_requests > 0)
    ensure(assistants.every((message: any) => message.finish === "error" && message.content.length === 0))
    lifecycle.at("workflow-completed")
  } catch (error) {
    lifecycle.failed("workflow-error", error)
    diagnostic.failed(error)
    throw error
  } finally {
    await finalizeSdk(sdk, () => diagnostic.at("close"), lifecycle)
  }
  diagnostic.completed()
}
run().then(() => { lifecycle.at("main-returned") }).catch((error) => {
  lifecycle.failed("main-error", error)
  diagnostic.failed(error)
  process.exitCode = 1
})
