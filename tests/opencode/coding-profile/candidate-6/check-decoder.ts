import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"

globalThis.fetch = async () => { throw Error("offline-no-http") }
const source = process.env.OPENCODE_TEST_SOURCE!
const { bodyFields } = await import(pathToFileURL(source + "/packages/ai/src/protocols/openai-chat.ts").href)
const { Schema } = await import(pathToFileURL(source + "/packages/ai/node_modules/effect/dist/index.js").href)
const schema = Schema.Struct(bodyFields)
const decode = Schema.decodeUnknownSync(schema)
const bundled = await import(pathToFileURL(process.env.OPENCODE_TEST_BODY_DECODER!).href)
const ensure = (v: unknown) => { if (!v) throw Error("decoder-equivalence") }
ensure(isDeepStrictEqual(Schema.toJsonSchemaDocument(schema), bundled.schema))
const sets = ["../fixtures", "../candidate-2/fixtures", "../candidate-3/fixtures",
  "../candidate-5/fixtures", "../../transport/fixtures"]
let bodies = 0, mutations = 0
const result = (decoder: (v: any) => any, value: any) => {
  try { return { accepted: true, value: decoder(value) } } catch { return { accepted: false } }
}
for (const set of sets) {
  const requests = JSON.parse(readFileSync(new URL(set + "/requests.json", import.meta.url), "utf8"))
  for (const request of requests) {
    const body = JSON.parse(request.body_utf8)
    ensure(isDeepStrictEqual(result(decode, body), result(bundled.decode, body)))
    bodies++
    for (const mutate of [
      (v: any) => { v.messages = "invalid" },
      (v: any) => { v.model = 1 },
      (v: any) => { v.stream = "invalid" },
      (v: any) => { v.tools = [{ type: "function", function: { name: 1 } }] },
    ]) {
      const value = structuredClone(body)
      mutate(value)
      ensure(isDeepStrictEqual(result(decode, value), { accepted: false }))
      ensure(isDeepStrictEqual(result(bundled.decode, value), { accepted: false }))
      mutations++
    }
  }
}
console.log(JSON.stringify({ status: "pass", identical_full_schema: true, bodies, rejected_mutations: mutations,
  sdk_sessions: 0, http_sends: 0 }))
