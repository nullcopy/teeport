import { pathToFileURL } from "node:url"
import { readFileSync, writeFileSync } from "node:fs"

const ensure = (value: unknown, code: string) => { if (!value) throw new Error(code) }
let phase = "startup"
const currentPhase = () => phase

async function main() {
  const source = process.env.OPENCODE_TEST_SOURCE!
  const { OpenCode } = await import(pathToFileURL(source + "/packages/sdk/src/index.ts").href)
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
      const phase = currentPhase()
      const recordError = async (response: Response) => {
        responses.push({ phase, status: response.status, headers: Object.fromEntries(response.headers),
          wire: await response.clone().text() })
        return response
      }
      const body_utf8 = await request.text()
      const body = JSON.parse(body_utf8)
      const captured = { phase, method: request.method, path: new URL(request.url).pathname,
        headers: Object.fromEntries(request.headers), body, body_utf8 }
      requests.push(captured)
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
        return new Response(new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(": fixture-open\n\n"))
            request.signal.addEventListener("abort", () => { try { controller.close() } catch {} })
          },
        }), { headers: { "content-type": "text/event-stream" } })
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
      return new Response(new ReadableStream({
        start(controller) {
          // Emit byte-sized pieces; the HTTP transport may coalesce them.
          for (let i = 0; i < encoded.length; i++) controller.enqueue(encoded.slice(i, i + 1))
          controller.close()
        },
      }), { headers: { "content-type": "text/event-stream" } })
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
        throw Error("outside-loopback-fixture")
      }
      return globalThis.fetch(input, init)
    },
  }
  let sdk = await OpenCode.create(options)
  const titleBarrier = async (sessionID: string) => {
    const deadline = performance.now() + 30000
    while (true) {
      const remaining = Math.ceil(deadline - performance.now())
      ensure(remaining > 0, "title-completion-deadline")
      const session = await sdk.sessions.get({ sessionID }, { signal: AbortSignal.timeout(remaining) })
      if (session.title === "Synthetic title") return
      await Bun.sleep(Math.min(10, remaining))
    }
  }
  const checkHeldTitle = async (sessionID: string) => {
    ensure(titleGates.get(sessionID)?.entered, "title-hook-not-entered")
    const current = await sdk.sessions.get({ sessionID }, { signal: AbortSignal.timeout(3000) })
    ensure(current.title !== "Synthetic title", "title-was-not-held")
  }
  const catalogReady = async () => {
    for (let n = 0; n < 100; n++) {
      const available = await sdk.model.list({ location: { directory: project } })
      if (available.data.some((m: any) => m.providerID === "teeport")) return
      ensure(n < 99, "catalog-unavailable")
      await Bun.sleep(20)
    }
  }
  try {
    phase = "catalog"
    await catalogReady()
    phase = "credentials"
    const credentialA = await sdk.credential.create({ integrationID: "teeport", label: "Fixture A",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_BEARER_A" } })
    const session = await sdk.sessions.create({ location: { directory: project } })
    ensure(session.id.startsWith("ses"), "session")
    const prompt = async (text: string) => {
      await sdk.sessions.prompt({ sessionID: session.id, text })
      await sdk.experimental.session.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(30000) })
    }
    phase = "serial"
    if (titleScheduling) holdTitle(session.id)
    await prompt("TEEPORT_PROMPT_CANARY: read the three synthetic fixture files.")
    if (titleScheduling) await checkHeldTitle(session.id)
    if (titleScheduling !== "unbarriered") {
      releaseTitle(session.id)
      await titleBarrier(session.id)
    }
    checks.serial = await sdk.sessions.context({ sessionID: session.id })
    ensure(requests.some((r) => r.body.model === "fixture-main"), "missing-main-request")
    phase = "reasoning"
    if (titleScheduling === "unbarriered") {
      releaseTitle(session.id)
      await titleBarrier(session.id)
    }
    await prompt("TEEPORT_REASONING_PROMPT_CANARY")
    phase = "reasoning-replay"
    await prompt("TEEPORT_REPLAY_PROMPT_CANARY")
    phase = "account-b"
    const credentialB = await sdk.credential.create({ integrationID: "teeport", label: "Fixture B",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_BEARER_B" } })
    await prompt("TEEPORT_ACCOUNT_B_CANARY")
    phase = "account-a-again"
    await sdk.credential.activate({ credentialID: credentialA.id })
    await prompt("TEEPORT_ACCOUNT_A_CANARY")
    phase = "profile-isolation"
    const isolated = await OpenCode.create({ ...options,
      database: { path: process.env.XDG_DATA_HOME + "/separate-profile.sqlite" } })
    try {
      checks.separateProfileCredentials = (await isolated.credential.list()).length
      ensure(checks.separateProfileCredentials === 0, "cross-profile-credentials")
    } finally {
      await isolated.close()
    }
    phase = "profile-restart"
    await sdk.close()
    sdk = await OpenCode.create(options)
    await catalogReady()
    const stored = await sdk.credential.list()
    checks.persistedSyntheticCredentials = stored.length
    ensure(stored.length === 2 && stored.some((c: any) => c.id === credentialA.id && c.active), "credential-persistence")
    await prompt("TEEPORT_RESTART_CANARY")
    phase = "compaction"
    await sdk.sessions.compact({ sessionID: session.id })
    await sdk.experimental.session.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(30000) })
    phase = "post-compaction"
    await prompt("TEEPORT_POST_COMPACTION_CANARY")
    phase = "auto-profile"
    const autoConfig = { ...config, compaction: { ...config.compaction, auto: true } }
    writeFileSync(output + "/automatic-configuration.json", JSON.stringify(autoConfig, null, 2) + "\n")
    const autoSdk = await OpenCode.create({ ...options,
      database: { path: process.env.XDG_DATA_HOME + "/automatic-profile.sqlite" },
      config: { ...options.config, content: JSON.stringify(autoConfig) } })
    try {
      for (let n = 0; n < 100; n++) {
        const available = await autoSdk.model.list({ location: { directory: project } })
        if (available.data.some((m: any) => m.providerID === "teeport")) break
        ensure(n < 99, "automatic-catalog-unavailable")
        await Bun.sleep(20)
      }
      await autoSdk.credential.create({ integrationID: "teeport", label: "Automatic fixture",
        value: { type: "key", key: "TEEPORT_SYNTHETIC_AUTO" } })
      const automatic = await autoSdk.sessions.create({ location: { directory: project }, title: "Automatic fixture" })
      phase = "auto-seed"
      await autoSdk.sessions.prompt({ sessionID: automatic.id, text: "TEEPORT_AUTO_SEED_CANARY" })
      await autoSdk.experimental.session.wait({ sessionID: automatic.id }, { signal: AbortSignal.timeout(3000) })
      phase = "auto-compaction"
      await autoSdk.sessions.prompt({ sessionID: automatic.id, text: "TEEPORT_AUTO_NEXT_CANARY" })
      await autoSdk.experimental.session.wait({ sessionID: automatic.id }, { signal: AbortSignal.timeout(3000) })
      checks.automatic = await autoSdk.sessions.context({ sessionID: automatic.id })
    } finally {
      await autoSdk.close()
    }
    for (const variant of ["missing-done", "length", "invalid-tool-input", "retry-once", "unretryable", "ambiguous-noretry"]) {
      phase = variant
      await prompt("TEEPORT_VARIANT_CANARY_" + variant)
      checks[variant] = await sdk.sessions.context({ sessionID: session.id })
    }
    phase = "cancel"
    await sdk.sessions.prompt({ sessionID: session.id, text: "TEEPORT_CANCEL_CANARY" })
    for (let n = 0; n < 100 && !requests.some((r) => r.phase === phase); n++) await Bun.sleep(10)
    await sdk.sessions.interrupt({ sessionID: session.id })
    await sdk.experimental.session.wait({ sessionID: session.id }, { signal: AbortSignal.timeout(3000) })
    checks.cancel = await sdk.sessions.context({ sessionID: session.id })
    phase = "summary-agent"
    const summarySession = await sdk.sessions.create({ location: { directory: project }, agent: "summary" })
    if (titleScheduling === "barrier") holdTitle(summarySession.id)
    await sdk.sessions.prompt({ sessionID: summarySession.id, text: "TEEPORT_SUMMARY_CANARY" })
    await sdk.experimental.session.wait({ sessionID: summarySession.id }, { signal: AbortSignal.timeout(3000) })
    if (titleScheduling === "barrier") await checkHeldTitle(summarySession.id)
    releaseTitle(summarySession.id)
    await titleBarrier(summarySession.id)
    for (const variant of ["header-timeout", "chunk-timeout"]) {
      phase = variant
      const timeoutSession = await sdk.sessions.create({ location: { directory: project }, title: "Synthetic timeout",
        model: { providerID: "teeport", id: "fixture-timeout" } })
      const started = performance.now()
      await sdk.sessions.prompt({ sessionID: timeoutSession.id, text: "TEEPORT_TIMEOUT_CANARY" })
      await sdk.experimental.session.wait({ sessionID: timeoutSession.id }, { signal: AbortSignal.timeout(30000) })
      checks[variant] = await sdk.sessions.context({ sessionID: timeoutSession.id })
      checks[variant + "-elapsed-ms"] = Math.ceil(performance.now() - started)
    }
    phase = "invalid-credential"
    const invalid = await sdk.credential.create({ integrationID: "teeport", label: "Invalid fixture",
      value: { type: "key", key: "TEEPORT_SYNTHETIC_INVALID" } })
    await prompt("TEEPORT_INVALID_CREDENTIAL_CANARY")
    phase = "missing-credential"
    for (const credential of [credentialA, credentialB, invalid]) await sdk.credential.remove({ credentialID: credential.id })
    const beforeMissing = requests.length
    await prompt("TEEPORT_MISSING_CREDENTIAL_CANARY")
    checks.missingCredentialSends = requests.length - beforeMissing
    phase = "direct-choices"
    const aiModule = await import(pathToFileURL(source + "/packages/ai/src/index.ts").href)
    const { route } = await import(pathToFileURL(source + "/packages/ai/src/protocols/openai-compatible-chat.ts").href)
    const { bearer } = await import(pathToFileURL(source + "/packages/ai/src/route/auth.ts").href)
    const client = aiModule.make()
    const directModel = route.with({ provider: "teeport", endpoint: { baseURL: address + "/v1" },
      auth: bearer("TEEPORT_SYNTHETIC_DIRECT") }).model({
        id: "fixture-direct", compatibility: { maxTokensField: "max_tokens", requireFinishReason: true },
      })
    const originalReadSchema = JSON.parse(readFileSync(
      new URL("../schemas.json", import.meta.url), "utf8")).read
    const tool = aiModule.tool({ name: "read", description: "Synthetic read fixture", input: originalReadSchema,
      execute: async () => { throw Error("direct-tools-must-not-execute") } })
    try {
      for (const choice of ["auto", "none", "required", { type: "tool", name: "read" }]) {
        phase = "choice-" + (typeof choice === "string" ? choice : "named")
        for await (const event of client.stream({ model: directModel, prompt: "TEEPORT_CHOICE_CANARY",
          tools: [tool], toolChoice: choice, maxTokens: 64, providerOptions: { parallelToolCalls: false } })) {
          ensure(event.type !== "tool-result", "direct-tool-executed")
        }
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
        for await (const _event of client.stream({ model, prompt: "TEEPORT_NEGATIVE_CANARY",
          tools: [tool], maxTokens: 64, providerOptions: { parallelToolCalls: false }, ...overrides })) {}
      }
      phase = "bad-pattern"
      const originalSubagent = JSON.parse(readFileSync(new URL("../schemas.json", import.meta.url), "utf8")).subagent
      const incompatible = aiModule.tool({ name: "subagent", description: "Excluded source schema",
        input: originalSubagent, execute: async () => { throw Error("subagent-must-not-execute") } })
      for await (const _event of client.stream({ model: directModel, prompt: "TEEPORT_SCHEMA_NEGATIVE_CANARY",
        tools: [incompatible], maxTokens: 64, providerOptions: { parallelToolCalls: false } })) {}
      phase = "retry-policy"
      const { Effect } = await import(pathToFileURL(source + "/packages/core/node_modules/effect/dist/index.js").href)
      const retryModule = await import(pathToFileURL(source + "/packages/core/src/model-retry.ts").href)
      const errors = await import(pathToFileURL(source + "/packages/ai/src/schema/errors.ts").href)
      checks.retryPolicy = await client.run(Effect.gen(function* () {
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
      }))
    } finally {
      await client.dispose()
    }
    writeFileSync(output + "/messages.json", JSON.stringify(checks, null, 2) + "\n")
    console.log("TEEPORT_TEST:sdk-request-captured")
  } finally {
    await sdk.close()
    server.stop(true)
    writeFileSync(output + "/requests.json", JSON.stringify(requests, null, 2) + "\n")
    writeFileSync(output + "/responses.json", JSON.stringify(responses, null, 2) + "\n")
    writeFileSync(output + "/summary.json", JSON.stringify({ phase, requests: requests.length, deniedOrigins,
      deniedSensitiveRequests, deniedDestinations }, null, 2) + "\n")
  }
}

main().catch((error) => {
  const known = error?.code === "ERR_MODULE_NOT_FOUND" ? "dependency-missing" : "sdk-failed"
  console.log("TEEPORT_TEST:" + known + ":" + phase + ":" + (error?.name ?? "unknown"))
  process.exitCode = 1
})
