import { pathToFileURL } from "node:url"
import { readFileSync, writeFileSync } from "node:fs"
import { DiagnosticMetadata, diagnosticFile } from "./diagnostic_metadata"

let phase = "startup"
const currentPhase = () => phase
const diagnostic = new DiagnosticMetadata(currentPhase,
  diagnosticFile(process.env.OPENCODE_TEST_OUTPUT! + "/sdk-diagnostics.json"))
const step = <T>(checkpoint: string, operation: () => Promise<T>) => diagnostic.step(checkpoint, operation)
const ensure = (value: unknown, code: string) => { if (!value) throw diagnostic.error(code) }

async function main() {
  const source = process.env.OPENCODE_TEST_SOURCE!
  const { OpenCode } = await step("sdk-import", () => import(pathToFileURL(source + "/packages/sdk/src/index.ts").href))
  const fixtureSetup = diagnostic.begin("fixture-setup")
  const project = process.env.OPENCODE_TEST_PROJECT!
  const output = process.env.OPENCODE_TEST_OUTPUT!
  for (let n = 1; n <= 3; n++) writeFileSync(`${project}/fixture-${n}.txt`, `TEEPORT_RESULT_CANARY_${n}\n`)
  const requests: any[] = []
  const responses: any[] = []
  const checks: Record<string, unknown> = {}
  const titleScheduling = process.env.OPENCODE_TEST_TITLE_SCHEDULING
  const titleGates = new Map<string, { entered: boolean, wait: Promise<void>, release: () => void }>()
  const holdTitle = (sessionID: string) => {
    let release!: () => void
    const wait = new Promise<void>((resolve) => { release = resolve })
    titleGates.set(sessionID, { entered: false, wait, release })
  }
  const releaseTitle = (sessionID: string) => titleGates.get(sessionID)?.release()
  let deniedOrigins = 0
  let deniedSensitiveRequests = 0
  const deniedDestinations: string[] = []
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 8787,
    async fetch(request) {
      const arrived = performance.now()
      const phase = currentPhase()
      const trace = diagnostic.request(phase, undefined, NaN, arrived)
      const recordError = async (response: Response) => {
        responses.push({ phase, status: response.status, headers: Object.fromEntries(response.headers),
          wire: await response.clone().text() })
        diagnostic.responded(trace, response.status)
        return response
      }
      const body_utf8 = await request.text()
      const body = JSON.parse(body_utf8)
      const captured = { phase, method: request.method, path: new URL(request.url).pathname,
        headers: Object.fromEntries(request.headers), body, body_utf8 }
      requests.push(captured)
      diagnostic.identify(trace, body.model,
        Array.isArray(body.messages) ? body.messages.filter((m: any) => m?.role === "tool").length : NaN)
      ensure(requests.length <= 128, "request-cap")
      ensure(captured.path === "/v1/chat/completions", "unexpected-path")
      ensure(captured.method === "POST", "unexpected-method")
      if (phase === "header-timeout") await Bun.sleep(1500)
      if (phase === "invalid-credential" || phase === "missing-credential") {
        return recordError(Response.json({ error: { message: "synthetic_authentication_failure", type: "authentication_error" } },
          { status: 401 }))
      }
      if (phase === "unretryable") {
        return recordError(Response.json({ error: { message: "synthetic_dispatch_outcome_unknown", type: "invalid_request_error" } },
          { status: 400 }))
      }
      if (phase === "ambiguous-noretry") {
        return recordError(Response.json({ error: { message: "synthetic_dispatch_outcome_unknown", type: "server_error" } },
          { status: 503, headers: { "x-should-retry": "false" } }))
      }
      if (phase === "retry-once" && requests.filter((r) => r.phase === phase).length === 1) {
        return recordError(Response.json({ error: { message: "synthetic_unavailable", type: "server_error" } }, { status: 503 }))
      }
      if (phase === "cancel" || phase === "chunk-timeout") {
        responses.push({ phase, status: 200, headers: { "content-type": "text/event-stream" },
          wire: ": fixture-open\n\n", incomplete: true })
        const response = new Response(new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(": fixture-open\n\n"))
            request.signal.addEventListener("abort", () => { try { controller.close() } catch {} })
          },
        }), { headers: { "content-type": "text/event-stream" } })
        diagnostic.responded(trace, response.status)
        return response
      }
      const count = body.messages.filter((m: any) => m.role === "tool").length
      const next = count + 1
      const tools = (body.model === "fixture-main" && phase === "serial" && next <= 3) ||
        phase === "choice-required" || phase === "choice-named"
      const malformed = phase === "invalid-tool-input" && !body.messages.some((m: any) =>
        m.role === "tool" && m.tool_call_id === "call_tp_invalid")
      const chunk = (delta: any, finish: string | null = null) => ({
        id: "chatcmpl-fixture", object: "chat.completion.chunk", created: 1, model: body.model,
        choices: [{ index: 0, delta, finish_reason: finish }],
      })
      const delta = malformed ? { role: "assistant", tool_calls: [{
        index: 0, id: "call_tp_invalid", type: "function",
        function: { name: "read", arguments: '{"path":1}' },
      }] } : tools ? { role: "assistant", tool_calls: [{
        index: 0, id: `call_tp_${next.toString(16).padStart(32, "0")}`, type: "function",
        function: { name: "read", arguments: JSON.stringify({ path: `fixture-${next}.txt` }) },
      }] } : { role: "assistant", content: body.model === "fixture-title" ? "Synthetic title" :
        body.model === "fixture-compaction" ? [
          "## Goal", "Synthetic fixture task.", "## Constraints & Preferences", "Synthetic fixture only.",
          "## Progress", "### Done", "- Read three fixtures.", "### In Progress", "- Nothing.",
          "### Blocked", "- Nothing.", "## Key Decisions", "- No inference.",
          "## Next Steps", "1. Return a synthetic answer.", "## Critical Context", "Synthetic fixture.",
        ].join("\n") : "TEEPORT_FINAL_CANARY π",
        ...(phase === "reasoning" ? { reasoning_content: "TEEPORT_REASONING_CANARY" } : {}) }
      const events = [chunk(delta), chunk({}, tools || malformed ? "tool_calls" : phase === "length" ? "length" : "stop"),
        { id: "chatcmpl-fixture", object: "chat.completion.chunk", created: 1, model: body.model, choices: [],
          usage: { prompt_tokens: phase === "auto-seed" ? 30000 : 100, completion_tokens: 10,
            total_tokens: phase === "auto-seed" ? 30010 : 110 } }]
      const wire = events.map((event) => `data: ${JSON.stringify(event)}\n\n`).join("") +
        (phase === "missing-done" ? "" : "data: [DONE]\n\n")
      responses.push({ phase, status: 200, headers: { "content-type": "text/event-stream" }, wire })
      const encoded = new TextEncoder().encode(wire)
      const response = new Response(new ReadableStream({
        start(controller) {
          // Emit byte-sized pieces; the HTTP transport may coalesce them.
          for (let i = 0; i < encoded.length; i++) controller.enqueue(encoded.slice(i, i + 1))
          controller.close()
        },
      }), { headers: { "content-type": "text/event-stream" } })
      diagnostic.responded(trace, response.status)
      return response
    },
  })
  const address = `http://127.0.0.1:${server.port}`
  const models = Object.fromEntries(["main", "title", "compaction", "summary", "timeout"].map((name) => [
    "fixture-" + name, { modelID: "fixture-" + name, capabilities: { tools: name === "main",
      reasoning: { supported: false },
      freeform: [], input: ["text"], output: ["text"] }, limit: { context: 32768, input: 24576, output: 4096 } },
  ]))
  const config = {
    $schema: "https://opencode.ai/config.json",
    model: "teeport/fixture-main", warming: false,
    permissions: [{ action: "*", resource: "*", effect: "deny" },
      ...[1, 2, 3].map((n) => ({ action: "read", resource: `fixture-${n}.txt`, effect: "allow" }))],
    policies: [{ action: "provider.use", resource: "*", effect: "deny" },
      { action: "provider.use", resource: "teeport", effect: "allow" }],
    agents: Object.fromEntries(["build", "plan", "general", "explore", "title", "compaction", "summary"].map((name) =>
      [name, { model: "teeport/fixture-" + (["title", "compaction", "summary"].includes(name) ? name : "main") }])),
    compaction: { auto: false, background: false, keep: { tokens: 2048 }, buffer: "25%" },
    experimental: { full_codemode: false, codemode_agents: false, home_memory: false, sqlite_fts: false },
    providers: { teeport: {
      name: "Teeport offline fixture", package: "@opencode/ai/providers/openai-compatible",
      settings: { baseURL: address + "/v1", encoding: "none", headerTimeout: 1000, chunkTimeout: 1000, timeout: 5000,
        compaction: { type: "summary" } },
      compatibility: { maxTokensField: "max_tokens", reasoningField: "reasoning_content", requireReasoning: false,
        streamUsage: true, requireFinishReason: true, supportsPromptCacheKey: false },
      body: { parallel_tool_calls: false },
      models,
    } },
  }
  writeFileSync(output + "/configuration.json", JSON.stringify(config, null, 2) + "\n")
  diagnostic.end(fixtureSetup)
  const options = {
    app: { name: "teeport-offline", version: "2.4.3", channel: "release" },
    database: { path: process.env.XDG_DATA_HOME + "/fixture.sqlite" },
    config: { directory: process.env.XDG_CONFIG_HOME, project: false, claude: false, content: JSON.stringify(config) },
    instructions: { claude: false },
    models: { fetch: false, snapshot: false },
    fs: { filewatcher: false, fff: false },
    log: { emit: () => {} },
    ...(titleScheduling ? { plugins: [{
      id: "teeport-title-scheduling-regression",
      async setup(ctx: any) {
        await ctx.session.hook("title", async (event: any) => {
          const gate = titleGates.get(event.sessionID)
          if (gate) {
            gate.entered = true
            await gate.wait
          }
        })
      },
    }] } : {}),
    fetch: async (input: any, init: any) => {
      const url = new URL(typeof input === "string" || input instanceof URL ? input : input.url)
      if (url.origin !== address) {
        deniedOrigins++
        deniedDestinations.push(url.origin + url.pathname)
        const attempted = new Request(input, init)
        if (attempted.headers.has("authorization") || (await attempted.text()).includes("TEEPORT_"))
          deniedSensitiveRequests++
        throw diagnostic.error("outside-loopback-fixture")
      }
      return globalThis.fetch(input, init)
    },
  }
  let sdk = await step("sdk-create", () => OpenCode.create(options))
  const waitForSession = (host: any, sessionID: string, milliseconds: number) => {
    const signal = AbortSignal.timeout(milliseconds)
    return step("wait", () => host.experimental.session.wait({ sessionID }, { signal }))
  }
  let readFailureContext: ((signal: AbortSignal) => Promise<unknown>) | undefined
  let failureContextAttempted = false
  const captureFailure = async (error: unknown) => {
    diagnostic.failed(error)
    diagnostic.persist("failure")
    if (readFailureContext && !failureContextAttempted) {
      failureContextAttempted = true
      await diagnostic.failureContext(readFailureContext)
      diagnostic.persist("failure-context")
    }
  }
  const titleBarrier = (sessionID: string) => {
    const deadline = performance.now() + 30000
    return step("title-barrier", async () => {
      while (true) {
        const remaining = Math.ceil(deadline - performance.now())
        ensure(remaining > 0, "title-completion-deadline")
        const session = await sdk.sessions.get({ sessionID }, { signal: AbortSignal.timeout(remaining) })
        if (session.title === "Synthetic title") return
        await Bun.sleep(Math.min(10, remaining))
      }
    })
  }
  const checkHeldTitle = (sessionID: string) => step("held-title-check", async () => {
    ensure(titleGates.get(sessionID)?.entered, "title-hook-not-entered")
    const current = await sdk.sessions.get({ sessionID }, { signal: AbortSignal.timeout(3000) })
    ensure(current.title !== "Synthetic title", "title-was-not-held")
  })
  const catalogReady = () => step("catalog", async () => {
    for (let n = 0; n < 100; n++) {
      const available = await sdk.model.list({ location: { directory: project } })
      if (available.data.some((m: any) => m.providerID === "teeport")) return
      ensure(n < 99, "catalog-unavailable")
      await Bun.sleep(20)
    }
  })
  try {
    phase = "catalog"
    await catalogReady()
    phase = "credentials"
    const credentialA = await step("credential-create", () => sdk.credential.create({ integrationID: "teeport", label: "Fixture A",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_BEARER_A" } }))
    const session = await step("session-create", () => sdk.sessions.create({ location: { directory: project } }))
    readFailureContext = (signal) => sdk.sessions.context({ sessionID: session.id }, { signal })
    ensure(session.id.startsWith("ses"), "session")
    const prompt = async (text: string) => {
      await step("prompt", () => sdk.sessions.prompt({ sessionID: session.id, text }))
      await waitForSession(sdk, session.id, 30000)
    }
    phase = "serial"
    if (titleScheduling) holdTitle(session.id)
    await prompt("TEEPORT_PROMPT_CANARY: read the three synthetic fixture files.")
    if (titleScheduling) await checkHeldTitle(session.id)
    if (titleScheduling !== "unbarriered") {
      releaseTitle(session.id)
      await titleBarrier(session.id)
    }
    checks.serial = await step("context", () => sdk.sessions.context({ sessionID: session.id }))
    diagnostic.check("main-request-verification", () =>
      ensure(requests.some((r) => r.body.model === "fixture-main"), "missing-main-request"))
    phase = "reasoning"
    if (titleScheduling === "unbarriered") {
      releaseTitle(session.id)
      await titleBarrier(session.id)
    }
    await prompt("TEEPORT_REASONING_PROMPT_CANARY")
    phase = "reasoning-replay"
    await prompt("TEEPORT_REPLAY_PROMPT_CANARY")
    phase = "account-b"
    const credentialB = await step("credential-create", () => sdk.credential.create({ integrationID: "teeport", label: "Fixture B",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_BEARER_B" } }))
    await prompt("TEEPORT_ACCOUNT_B_CANARY")
    phase = "account-a-again"
    await step("credential-activate", () => sdk.credential.activate({ credentialID: credentialA.id }))
    await prompt("TEEPORT_ACCOUNT_A_CANARY")
    phase = "profile-isolation"
    const isolated = await step("profile-create", () => OpenCode.create({ ...options,
      database: { path: process.env.XDG_DATA_HOME + "/separate-profile.sqlite" } }))
    try {
      checks.separateProfileCredentials = (await step("credential-list", () => isolated.credential.list())).length
      ensure(checks.separateProfileCredentials === 0, "cross-profile-credentials")
    } finally {
      await step("sdk-close", () => isolated.close())
    }
    phase = "profile-restart"
    await step("sdk-close", () => sdk.close())
    sdk = await step("sdk-create", () => OpenCode.create(options))
    await catalogReady()
    const stored = await step("credential-list", () => sdk.credential.list())
    checks.persistedSyntheticCredentials = stored.length
    ensure(stored.length === 2 && stored.some((c: any) => c.id === credentialA.id && c.active), "credential-persistence")
    await prompt("TEEPORT_RESTART_CANARY")
    phase = "compaction"
    await step("compact", () => sdk.sessions.compact({ sessionID: session.id }))
    await waitForSession(sdk, session.id, 30000)
    phase = "post-compaction"
    await prompt("TEEPORT_POST_COMPACTION_CANARY")
    phase = "auto-profile"
    const autoConfig = { ...config, compaction: { ...config.compaction, auto: true } }
    writeFileSync(output + "/automatic-configuration.json", JSON.stringify(autoConfig, null, 2) + "\n")
    const autoSdk = await step("profile-create", () => OpenCode.create({ ...options,
      database: { path: process.env.XDG_DATA_HOME + "/automatic-profile.sqlite" },
      config: { ...options.config, content: JSON.stringify(autoConfig) } }))
    try {
      await step("auto-catalog", async () => {
        for (let n = 0; n < 100; n++) {
          const available = await autoSdk.model.list({ location: { directory: project } })
          if (available.data.some((m: any) => m.providerID === "teeport")) break
          ensure(n < 99, "automatic-catalog-unavailable")
          await Bun.sleep(20)
        }
      })
      await step("credential-create", () => autoSdk.credential.create({ integrationID: "teeport", label: "Automatic fixture",
        value: { type: "key", key: "TEEPORT_SYNTHETIC_AUTO" } }))
      const automatic = await step("session-create", () => autoSdk.sessions.create({ location: { directory: project }, title: "Automatic fixture" }))
      readFailureContext = (signal) => autoSdk.sessions.context({ sessionID: automatic.id }, { signal })
      phase = "auto-seed"
      await step("prompt", () => autoSdk.sessions.prompt({ sessionID: automatic.id, text: "TEEPORT_AUTO_SEED_CANARY" }))
      await waitForSession(autoSdk, automatic.id, 3000)
      phase = "auto-compaction"
      await step("prompt", () => autoSdk.sessions.prompt({ sessionID: automatic.id, text: "TEEPORT_AUTO_NEXT_CANARY" }))
      await waitForSession(autoSdk, automatic.id, 3000)
      checks.automatic = await step("context", () => autoSdk.sessions.context({ sessionID: automatic.id }))
    } catch (error) {
      await captureFailure(error)
      throw error
    } finally {
      await step("sdk-close", () => autoSdk.close())
      readFailureContext = (signal) => sdk.sessions.context({ sessionID: session.id }, { signal })
    }
    for (const variant of ["missing-done", "length", "invalid-tool-input", "retry-once", "unretryable", "ambiguous-noretry"]) {
      phase = variant
      await prompt("TEEPORT_VARIANT_CANARY_" + variant)
      checks[variant] = await step("context", () => sdk.sessions.context({ sessionID: session.id }))
    }
    phase = "cancel"
    await step("prompt", () => sdk.sessions.prompt({ sessionID: session.id, text: "TEEPORT_CANCEL_CANARY" }))
    await step("cancel-observation", async () => {
      for (let n = 0; n < 100 && !requests.some((r) => r.phase === phase); n++) await Bun.sleep(10)
    })
    await step("interrupt", () => sdk.sessions.interrupt({ sessionID: session.id }))
    await waitForSession(sdk, session.id, 3000)
    checks.cancel = await step("context", () => sdk.sessions.context({ sessionID: session.id }))
    phase = "summary-agent"
    const summarySession = await step("session-create", () => sdk.sessions.create({ location: { directory: project }, agent: "summary" }))
    readFailureContext = (signal) => sdk.sessions.context({ sessionID: summarySession.id }, { signal })
    if (titleScheduling === "barrier") holdTitle(summarySession.id)
    await step("prompt", () => sdk.sessions.prompt({ sessionID: summarySession.id, text: "TEEPORT_SUMMARY_CANARY" }))
    await waitForSession(sdk, summarySession.id, 3000)
    if (titleScheduling === "barrier") await checkHeldTitle(summarySession.id)
    releaseTitle(summarySession.id)
    await titleBarrier(summarySession.id)
    for (const variant of ["header-timeout", "chunk-timeout"]) {
      phase = variant
      const timeoutSession = await step("session-create", () => sdk.sessions.create({ location: { directory: project }, title: "Synthetic timeout",
        model: { providerID: "teeport", id: "fixture-timeout" } }))
      readFailureContext = (signal) => sdk.sessions.context({ sessionID: timeoutSession.id }, { signal })
      const started = performance.now()
      await step("prompt", () => sdk.sessions.prompt({ sessionID: timeoutSession.id, text: "TEEPORT_TIMEOUT_CANARY" }))
      await waitForSession(sdk, timeoutSession.id, 30000)
      checks[variant] = await step("context", () => sdk.sessions.context({ sessionID: timeoutSession.id }))
      checks[variant + "-elapsed-ms"] = Math.ceil(performance.now() - started)
    }
    phase = "invalid-credential"
    readFailureContext = (signal) => sdk.sessions.context({ sessionID: session.id }, { signal })
    const invalid = await step("credential-create", () => sdk.credential.create({ integrationID: "teeport", label: "Invalid fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_INVALID" } }))
    await prompt("TEEPORT_INVALID_CREDENTIAL_CANARY")
    phase = "missing-credential"
    for (const credential of [credentialA, credentialB, invalid])
      await step("credential-remove", () => sdk.credential.remove({ credentialID: credential.id }))
    const beforeMissing = requests.length
    await prompt("TEEPORT_MISSING_CREDENTIAL_CANARY")
    checks.missingCredentialSends = requests.length - beforeMissing
    phase = "direct-choices"
    const directSetup = diagnostic.begin("direct-setup")
    const aiModule = await step("direct-import", () => import(pathToFileURL(source + "/packages/ai/src/index.ts").href))
    const { route } = await step("direct-import", () => import(pathToFileURL(source + "/packages/ai/src/protocols/openai-compatible-chat.ts").href))
    const { bearer } = await step("direct-import", () => import(pathToFileURL(source + "/packages/ai/src/route/auth.ts").href))
    const client = aiModule.make()
    const directModel = route.with({ provider: "teeport", endpoint: { baseURL: address + "/v1" },
      auth: bearer("TEEPORT_SYNTHETIC_DIRECT") }).model({
        id: "fixture-direct", compatibility: { maxTokensField: "max_tokens", requireFinishReason: true },
      })
    const originalReadSchema = JSON.parse(readFileSync(
      new URL("../schemas.json", import.meta.url), "utf8")).read
    const tool = aiModule.tool({ name: "read", description: "Synthetic read fixture", input: originalReadSchema,
      execute: async () => { throw diagnostic.error("direct-tools-must-not-execute") } })
    diagnostic.end(directSetup)
    try {
      for (const choice of ["auto", "none", "required", { type: "tool", name: "read" }]) {
        phase = "choice-" + (typeof choice === "string" ? choice : "named")
        await step("direct-stream", async () => { for await (const event of client.stream({ model: directModel, prompt: "TEEPORT_CHOICE_CANARY",
          tools: [tool], toolChoice: choice, maxTokens: 64, providerOptions: { parallelToolCalls: false } })) {
          ensure(event.type !== "tool-result", "direct-tool-executed")
        } })
      }
      const badCases = [
        ["bad-max-alias", route.with({ provider: "teeport", endpoint: { baseURL: address + "/v1" },
          auth: bearer("TEEPORT_SYNTHETIC_DIRECT") }).model({ id: "fixture-direct" }), {}],
        ["bad-reasoning", directModel, { providerOptions: { parallelToolCalls: false, reasoningEffort: "low" } }],
        ["bad-parallel", directModel, { providerOptions: { parallelToolCalls: true } }],
        ["bad-stop", directModel, { stop: ["TEEPORT_STOP_CANARY"] }],
      ] as const
      for (const [name, model, overrides] of badCases) {
        phase = name
        await step("direct-stream", async () => { for await (const _event of client.stream({ model, prompt: "TEEPORT_NEGATIVE_CANARY",
          tools: [tool], maxTokens: 64, providerOptions: { parallelToolCalls: false }, ...overrides })) {} })
      }
      phase = "bad-pattern"
      const originalSubagent = JSON.parse(readFileSync(new URL("../schemas.json", import.meta.url), "utf8")).subagent
      const incompatible = aiModule.tool({ name: "subagent", description: "Excluded source schema",
        input: originalSubagent, execute: async () => { throw diagnostic.error("subagent-must-not-execute") } })
      await step("direct-stream", async () => { for await (const _event of client.stream({ model: directModel, prompt: "TEEPORT_SCHEMA_NEGATIVE_CANARY",
        tools: [incompatible], maxTokens: 64, providerOptions: { parallelToolCalls: false } })) {} })
      phase = "retry-policy"
      const { Effect } = await step("direct-import", () => import(pathToFileURL(source + "/packages/core/node_modules/effect/dist/index.js").href))
      const retryModule = await step("direct-import", () => import(pathToFileURL(source + "/packages/core/src/model-retry.ts").href))
      const errors = await step("direct-import", () => import(pathToFileURL(source + "/packages/ai/src/schema/errors.ts").href))
      checks.retryPolicy = await step("retry-policy", () => client.run(Effect.gen(function* () {
        const decide = yield* retryModule.policy
        const cause = new errors.AIError({ reason: new errors.ProviderInternalError({
          message: "synthetic_retry_policy", retryAfterMs: Number.MAX_SAFE_INTEGER,
        }) })
        const decisions = []
        for (let n = 0; n < 11; n++) {
          const decision = yield* decide({ cause, retry: cause.isRetryable })
          decisions.push(decision ?? null)
        }
        return decisions
      })))
    } finally {
      await step("client-dispose", () => client.dispose())
    }
    diagnostic.check("capture-write", () => writeFileSync(output + "/messages.json", JSON.stringify(checks, null, 2) + "\n"))
    console.log("TEEPORT_TEST:sdk-request-captured")
  } catch (error) {
    await captureFailure(error)
    throw error
  } finally {
    await step("sdk-close", () => sdk.close())
    server.stop(true)
    diagnostic.check("capture-write", () => {
      writeFileSync(output + "/requests.json", JSON.stringify(requests, null, 2) + "\n")
      writeFileSync(output + "/responses.json", JSON.stringify(responses, null, 2) + "\n")
      writeFileSync(output + "/summary.json", JSON.stringify({ phase, requests: requests.length, deniedOrigins,
        deniedSensitiveRequests, deniedDestinations }, null, 2) + "\n")
    })
    diagnostic.persist("end")
  }
}

main().catch((error) => {
  diagnostic.failed(error)
  diagnostic.persist("failure")
  let known = "sdk-failed"
  try { if (error?.code === "ERR_MODULE_NOT_FOUND") known = "dependency-missing" } catch {}
  console.log("TEEPORT_TEST:" + known + ":" + diagnostic.phaseName() + ":" + diagnostic.errorKind(error))
  process.exitCode = 1
})
