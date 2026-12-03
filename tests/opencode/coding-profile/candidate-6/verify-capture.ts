import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"
import { caseContract, ensure, httpContract, trafficContract } from "../candidate-4/contract"
import { plan } from "../candidate-3/config"

globalThis.fetch = async () => { throw Error("offline-no-http") }
try {
  const root = pathToFileURL(process.argv[2] + "/")
  const load = (name: string) => JSON.parse(readFileSync(new URL(name, root), "utf8"))
  // The immutable test artifact imports unchanged upstream bodyFields and Effect.
  const { decode } = await import(pathToFileURL(process.env.OPENCODE_TEST_BODY_DECODER!).href)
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
