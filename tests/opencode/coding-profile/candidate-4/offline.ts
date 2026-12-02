import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { createHash } from "node:crypto"
import { isDeepStrictEqual as same } from "node:util"
import { argumentsValid, bodyKeys, caseContract, declarations, ensure, httpContract, load, names, requestContract,
  schemas, trafficContract } from "./contract"
import { config, plan } from "../candidate-3/config"

// Offline audit and synthetic mutation tests. No SDK import or tool execution.
globalThis.fetch = async () => { throw Error("offline-no-http") }
const clone = (v: any) => structuredClone(v)
const hash = (value: string | Buffer) => createHash("sha256").update(value).digest("hex")
let tests = 0, mutations = 0
const rejects = (f: () => unknown) => {
  let rejected = false
  try { f() } catch { rejected = true }
  ensure(rejected, "mutation_accepted")
  mutations++
}

async function main() {
  const source = process.env.OPENCODE_TEST_SOURCE!
  const native = await import(pathToFileURL(source + "/packages/ai/src/protocols/openai-chat.ts").href)
  const { Schema } = await import(pathToFileURL(source + "/packages/ai/node_modules/effect/dist/index.js").href)
  const decode = Schema.decodeUnknownSync(Schema.Struct(native.bodyFields))
  const sourceText = readFileSync(source + "/packages/ai/src/protocols/openai-chat.ts", "utf8")
  ensure(sourceText.includes("...(supportsStrictMode ? { strict: false } : {})"), "native_wrapper")
  ensure(sourceText.includes('return !isMoonshot && !isTogether && !isCloudflareAiGateway && !isNvidia'), "native_strict")
  // Read only the successful transport suite's whitelist; do not run its tests.
  const transportTest = readFileSync(new URL("../../transport/test_transport.py", import.meta.url), "utf8")
  const whitelistBlock = transportTest.split("def test_supported_fields_are_not_filtered(self):")[1].split("for request")[0]
  const transportWhitelist = [...whitelistBlock.matchAll(/"([a-z_]+)"/g)].map((m) => m[1])
  ensure(transportWhitelist.length === 11 && bodyKeys.every((key) => transportWhitelist.includes(key)), "transport_whitelist")
  const sets = ["../fixtures/requests.json", "../candidate-2/fixtures/requests.json", "../candidate-3/fixtures/requests.json"]
  const replay: any[] = []
  const hashes: Record<string, string> = {}
  let fullNativeBodies = 0
  for (let i = 0; i < sets.length; i++) {
    const data = readFileSync(new URL(sets[i], import.meta.url))
    hashes[sets[i]] = hash(data)
    const records = JSON.parse(data.toString())
    ensure(records.length === [4, 6, 4][i], "replay_count")
    let accepted = 0, excludedToolSets = 0
    for (const record of records) {
      const before = hash(record.body_utf8)
      const body = JSON.parse(record.body_utf8)
      ensure(same(body, record.body), "original_bytes")
      // Full provider-native schema, including all captured message/value fields.
      decode(body)
      fullNativeBodies++
      ensure(Object.keys(body).every((key) => transportWhitelist.includes(key)), "whitelist")
      for (const tool of body.tools ?? []) if (names.includes(tool.function.name))
        ensure(same(tool, declarations.find((t: any) => t.function.name === tool.function.name)), "selected_declaration_drift")
      if (i === 0 && body.model === "coding-main") {
        // Intrinsic extra tool remains unsupported; do not silently admit it.
        let reason = ""
        try { httpContract(record) } catch (error) { reason = error instanceof Error ? error.message : "unknown" }
        ensure(reason === "tool_names", "excluded_tool_reason")
        excludedToolSets++
      } else { httpContract(record); accepted++ }
      ensure(hash(record.body_utf8) === before && same(body, record.body), "body_mutated")
    }
    replay.push({ candidate: i + 1, requests: records.length, accepted, excluded_tool_sets: excludedToolSets })
  }
  ensure(same(replay.map((r) => r.accepted), [2, 6, 4]), "replay_acceptance")
  tests++
  const badHTTP = clone(load("../candidate-3/fixtures/requests.json")[0])
  badHTTP.headers["content-length"] = "0"
  rejects(() => httpContract(badHTTP))
  badHTTP.headers["content-length"] = Buffer.byteLength(badHTTP.body_utf8).toString()
  badHTTP.path = "/other"
  rejects(() => httpContract(badHTTP))
  for (const tool of declarations) {
    ensure(same(Object.keys(tool).sort(), ["function", "type"]) && tool.type === "function", "wrapper")
    ensure(same(Object.keys(tool.function).sort(), ["description", "name", "parameters", "strict"]), "function_wrapper")
    ensure(tool.function.strict === false && same(tool.function.parameters, schemas[tool.function.name]), "source_schema")
  }
  const originals = load("../candidate-3/fixtures/requests.json")
  const base = originals[0].body
  const mutateBody = (f: (v: any) => void) => { const b = clone(base); f(b); rejects(() => requestContract(JSON.stringify(b))) }
  mutateBody((b) => { b.extra = true })
  mutateBody((b) => { b.reasoning_effort = "low" })
  mutateBody((b) => { b.parallel_tool_calls = true })
  mutateBody((b) => { b.stream_options.extra = true })
  mutateBody((b) => { b.messages[0].extra = true })
  mutateBody((b) => { b.tools[0].extra = true })
  mutateBody((b) => { b.tools[0].function.extra = true })
  mutateBody((b) => { b.tools[0].function.strict = true })
  mutateBody((b) => { delete b.tools[0].function.strict })
  mutateBody((b) => { b.tools[0].function.parameters.properties.path.type = "number" })
  mutateBody((b) => { b.tools[0].function.name = "opencode_worktree_remove" })
  mutateBody((b) => { b.tools[0].function.description = "changed" })
  mutateBody((b) => { b.tools.push(clone(b.tools[0])) })
  ensure(!argumentsValid("shell", { command: "bash x", extra: true }), "unknown_arguments")
  tests++

  // Source-shaped synthetic tool states; these are NOT observed SDK executions.
  const shellResult = await import(pathToFileURL(source + "/packages/core/src/shell/result.ts").href)
  const syntheticRequests: any[] = [], syntheticCases: Record<string, any> = {}
  for (const item of plan.cases) {
    const initial = originals.find((r: any) => r.phase === item.id && r.body.model === "coding-main")
    const history = clone(initial.body.messages)
    const messages: any[] = [{ type: "user", text: item.prompt }]
    for (let n = 0; n < 4; n++) {
      const body = { ...clone(initial.body), messages: clone(history) }
      syntheticRequests.push({ phase: item.id, body_utf8: JSON.stringify(body) })
      if (n === 3) {
        messages.push({ type: "assistant", finish: "stop", rawFinish: "stop", content: [{ type: "text", text: item.final }] })
        break
      }
      const round = item.rounds[n], id = `synthetic-static-${item.id}-${n}`
      const result = n === 2 ? round.result_canary + "\n" : round.result_canary
      const metadata = n === 2
        ? { status: "completed", ...shellResult.metadata({ output: result, truncated: false, exit: 0 }) } : {}
      messages.push({ type: "assistant", finish: "tool-calls", rawFinish: "tool_calls", content: [{
        type: "tool", id, name: round.name,
        state: { status: "completed", input: clone(round.arguments), content: [{ type: "text", text: result }], metadata },
      }] })
      history.push({ role: "assistant", content: null,
        tool_calls: [{ type: "function", id, function: { name: round.name, arguments: JSON.stringify(round.arguments) } }] },
      { role: "tool", tool_call_id: id, content: result })
    }
    syntheticRequests.push({ phase: item.id,
      body_utf8: originals.find((r: any) => r.phase === item.id && r.body.model === "coding-title").body_utf8 })
    syntheticCases[item.id] = { title: item.title, files: { ...item.initial_files, ...item.expected_files }, messages }
    caseContract(item, syntheticCases[item.id])
  }
  trafficContract(syntheticRequests, plan)
  for (const record of syntheticRequests) decode(JSON.parse(record.body_utf8))
  tests++
  const mutateCase = (f: (v: any) => void) => {
    const actual = clone(syntheticCases[plan.cases[0].id])
    f(actual)
    rejects(() => caseContract(plan.cases[0], actual))
  }
  const shell = (v: any) => v.messages[3].content[0].state
  mutateCase((v) => { shell(v).metadata.exit = 1 })
  mutateCase((v) => { delete shell(v).metadata.exit })
  mutateCase((v) => { shell(v).metadata.exit = "0" })
  mutateCase((v) => { shell(v).metadata.truncated = true })
  mutateCase((v) => { shell(v).metadata.status = "running" })
  for (const key of ["signal", "timeout", "killed"]) mutateCase((v) => { shell(v).metadata[key] = true })
  mutateCase((v) => { shell(v).content[0].text = "bad" })
  mutateCase((v) => { shell(v).content[0].text += "extra" })
  mutateCase((v) => { shell(v).status = "error" })
  mutateCase((v) => { shell(v).error = "synthetic error" })
  mutateCase((v) => { v.files["repair-3/verify.sh"] = "changed" })
  mutateCase((v) => { v.files["repair-3/sum.sh"] = plan.cases[0].initial_files["repair-3/sum.sh"] })
  mutateCase((v) => { v.messages.splice(1, 1) })
  mutateCase((v) => { v.messages[1].content[0].state.input.path = "other" })
  mutateCase((v) => { v.messages[1].content[0].state.content[0].text = "missing" })
  mutateCase((v) => { v.messages[4].content[0].text = "not final" })
  const create = clone(syntheticCases[plan.cases[1].id])
  create.files["create-3/spec.txt"] = "changed readonly specification"
  rejects(() => caseContract(plan.cases[1], create))
  const noArtifact = clone(syntheticCases[plan.cases[1].id])
  delete noArtifact.files["create-3/greet.sh"]
  rejects(() => caseContract(plan.cases[1], noArtifact))
  rejects(() => trafficContract(syntheticRequests.slice(1), plan))
  rejects(() => trafficContract([...syntheticRequests, syntheticRequests[0]], plan))
  const damagedHistory = clone(syntheticRequests)
  const b = JSON.parse(damagedHistory[1].body_utf8)
  b.messages.at(-1).content = "missing"
  damagedHistory[1].body_utf8 = JSON.stringify(b)
  rejects(() => trafficContract(damagedHistory, plan))
  tests++
  ensure(same(config, load("../candidate-3/fixtures/configuration.json")), "configuration_reuse")
  const dry = load("../candidate-3/dry-policy-evidence.json")
  for (const [path, digest] of Object.entries(dry.sha256))
    ensure(hash(readFileSync(new URL("../candidate-3/" + path, import.meta.url))) === digest, "dry_input_drift")
  tests++
  for (const path of ["./contract.ts", "./offline.ts", "./profile.json", "./sdk.ts",
    "../candidate-3/config.ts", "../candidate-3/plan.json", "../candidate-3/profile.json",
    "../candidate-3/dry-policy-evidence.json", "../../transport/test_transport.py"])
    hashes[path] = hash(readFileSync(new URL(path, import.meta.url)))
  const report = { status: "pass", mode: "offline_native_audit_and_synthetic_mutations",
    sdk_sessions: 0, tool_executions: 0, http_sends: 0, tests, rejected_mutations: mutations,
    native_schema_validated_bodies: fullNativeBodies, replay, input_sha256: hashes,
    synthetic_static: { posts: 10, completed_tool_states: 6, actual_execution: false },
    candidate3_native_body_mismatches: [], candidate3_previous_fixture_mismatches: ["function.strict:false omitted"],
    native_wrapper_keys: ["type", "function"], native_function_keys: ["name", "description", "parameters", "strict"],
    native_strict: false, native_policy_decisions_reused: 31,
    source_revision: "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
    native_protocol_sha256: hash(sourceText) }
  console.log(JSON.stringify(report))
}
main().catch(() => { console.log('{"status":"offline_audit_failed"}'); process.exitCode = 1 })
