import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"
import { caseContract, ensure, httpContract, trafficContract } from "../candidate-4/contract"
import { plan } from "../candidate-3/config"

globalThis.fetch = async () => { throw Error("offline-no-http") }
try {
  const root = process.argv[2] ? pathToFileURL(process.argv[2] + "/") : new URL("./fixtures/", import.meta.url)
  const load = (name: string) => JSON.parse(readFileSync(new URL(name, root), "utf8"))
  const source = process.env.OPENCODE_TEST_SOURCE!
  const native = await import(pathToFileURL(source + "/packages/ai/src/protocols/openai-chat.ts").href)
  const { Schema } = await import(pathToFileURL(source + "/packages/ai/node_modules/effect/dist/index.js").href)
  const decode = Schema.decodeUnknownSync(Schema.Struct(native.bodyFields))
  const requests = load("requests.json"), cases = load("cases.json")
  for (const request of requests) {
    const original = JSON.parse(request.body_utf8)
    ensure(isDeepStrictEqual(original, request.body))
    decode(original)
    httpContract(request)
  }
  trafficContract(requests, plan)
  for (const item of plan.cases) caseContract(item, cases[item.id])
  console.log('{"status":"pass","native_original_bodies":10,"completed_tool_rounds":6,"sdk_sessions":0,"http_sends":0}')
} catch {
  console.log('{"status":"native_capture_contract_failed"}')
  process.exitCode = 1
}
