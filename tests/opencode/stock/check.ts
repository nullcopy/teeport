import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"

// Decode with the exact pinned V2 schema, not the moving public schema.
globalThis.fetch = async () => { throw Error("offline-no-http") }
const source = process.env.OPENCODE_TEST_SOURCE!
const { Info } = await import(pathToFileURL(source + "/packages/schema/src/config.ts").href)
const { Schema } = await import(pathToFileURL(source + "/packages/schema/node_modules/effect/dist/index.js").href)
const config = JSON.parse(readFileSync(new URL("./opencode.json", import.meta.url), "utf8"))
const decode = Schema.decodeUnknownSync(Info, { onExcessProperty: "error" })
decode(config)
const ensure = (value: unknown) => { if (!value) throw Error("stock-config-contract") }
function contract(value: any) {
  ensure(value.model === "teeport/coder")
  ensure(["ollama", "lmstudio", "vllm"].every((id) => value.plugins.includes(`-opencode.provider.${id}`)))
  ensure(isDeepStrictEqual(Object.keys(value.agents).sort(),
    ["build", "compaction", "explore", "general", "plan", "summary", "title"]))
  ensure(Object.values(value.agents).every((agent: any) => agent.model === value.model))
  ensure(isDeepStrictEqual(value.policies, [
    { action: "provider.use", resource: "*", effect: "deny" },
    { action: "provider.use", resource: "teeport", effect: "allow" },
  ]))
  ensure(Object.keys(value.providers).join() === "teeport")
  const provider = value.providers.teeport
  ensure(provider.settings.compaction.type === "summary")
  ensure(provider.settings.baseURL === "http://127.0.0.1:8787/v1")
  ensure(!("apiKey" in provider.settings) && !("env" in provider) && !("headers" in provider))
  ensure(!("canonical" in provider) && !("fallback" in value))
  ensure(provider.package === "@opencode/ai/providers/openai-compatible")
  ensure(Object.keys(provider.models).join() === "coder")
  ensure(isDeepStrictEqual(provider.models.coder.limit, { context: 16384, input: 12288, output: 4096 }))
  ensure(provider.models.coder.disabled !== true)
  ensure(provider.settings.headerTimeout > 180000 && provider.settings.timeout > provider.settings.headerTimeout)
  ensure(!("model_reexecution" in value))
}
contract(config)
const mutations = [
  (v: any) => { v.plugins = v.plugins.filter((id: string) => id !== "-opencode.provider.ollama") },
  (v: any) => { v.model = "openai/direct" },
  (v: any) => { v.agents.title.model = "openai/direct" },
  (v: any) => { delete v.agents.compaction },
  (v: any) => { v.policies.push({ action: "provider.use", resource: "*", effect: "allow" }) },
  (v: any) => { v.providers.direct = {} },
  (v: any) => { v.providers.teeport.settings.baseURL = "https://api.venice.ai/api/v1" },
  (v: any) => { v.providers.teeport.settings.apiKey = "SYNTHETIC" },
  (v: any) => { v.providers.teeport.env = ["SYNTHETIC_KEY"] },
  (v: any) => { v.providers.teeport.headers = { Authorization: "Bearer SYNTHETIC" } },
  (v: any) => { v.providers.teeport.canonical = "openai" },
  (v: any) => { v.providers.teeport.settings.compaction.type = "native" },
  (v: any) => { v.providers.teeport.models.coder.disabled = true },
  (v: any) => { v.providers.teeport.models.coder.limit.input = 20000 },
  (v: any) => { v.providers.teeport.settings.headerTimeout = 1000 },
  (v: any) => { v.fallback = "openai/direct" },
  (v: any) => { v.model_reexecution = "never" },
]
for (const mutate of mutations) {
  const value = structuredClone(config)
  mutate(value)
  let rejected = false
  try { contract(value) } catch { rejected = true }
  ensure(rejected)
}
let rejected = false
try { decode({ ...config, model_reexecution: "never" }) } catch { rejected = true }
ensure(rejected)
console.log(JSON.stringify({ status: "pass", pinned_config_decodes: 1,
  rejected_config_mutations: mutations.length, unsupported_controls_rejected: 1, http_sends: 0 }))
