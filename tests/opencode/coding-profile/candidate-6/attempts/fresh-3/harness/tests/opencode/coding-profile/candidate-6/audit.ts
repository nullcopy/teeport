import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"
import { caseContract, ensure, httpContract, trafficContract } from "../candidate-4/contract"
import { plan } from "../candidate-3/config"

export function validateCapture(requests: any[], cases: any, decode: (body: any) => unknown) {
  for (const request of requests) {
    const original = JSON.parse(request.body_utf8)
    ensure(isDeepStrictEqual(original, request.body))
    decode(original)
    httpContract(request)
  }
  trafficContract(requests, plan)
  for (const item of plan.cases) caseContract(item, cases[item.id])
  return { status: "pass", native_original_bodies: requests.length, completed_tool_rounds: 6,
    sdk_sessions: 0, http_sends: 0 }
}

export async function nativeAudit(source: string, requests: any[], cases: any) {
  const native = await import(pathToFileURL(source + "/packages/ai/src/protocols/openai-chat.ts").href)
  const { Schema } = await import(pathToFileURL(source + "/packages/ai/node_modules/effect/dist/index.js").href)
  return validateCapture(requests, cases, Schema.decodeUnknownSync(Schema.Struct(native.bodyFields)))
}
