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
ensure(config.model === "teeport/coder")
ensure(Object.values(config.agents).every((agent: any) => agent.model === config.model))
ensure(isDeepStrictEqual(config.policies, [
  { action: "provider.use", resource: "*", effect: "deny" },
  { action: "provider.use", resource: "teeport", effect: "allow" },
]))
ensure(Object.keys(config.providers).join() === "teeport")
ensure(config.providers.teeport.settings.compaction.type === "summary")
const provider = config.providers.teeport
ensure(provider.settings.baseURL === "http://127.0.0.1:8787/v1")
ensure(!("apiKey" in provider.settings) && !("env" in provider) && !("headers" in provider))
ensure(!("canonical" in provider) && !("fallback" in config))
ensure(provider.package === "@opencode/ai/providers/openai-compatible")
ensure(isDeepStrictEqual(provider.models.coder.limit, { context: 16384, input: 12288, output: 4096 }))
ensure(provider.models.coder.disabled !== true)
ensure(provider.settings.headerTimeout > 180000 && provider.settings.timeout > provider.settings.headerTimeout)
ensure(!("model_reexecution" in config))
let rejected = false
try { decode({ ...config, model_reexecution: "never" }) } catch { rejected = true }
ensure(rejected)
console.log(JSON.stringify({ status: "pass", pinned_config_decodes: 1, unsupported_controls_rejected: 1, http_sends: 0 }))
