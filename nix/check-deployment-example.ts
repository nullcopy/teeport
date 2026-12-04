import { readFileSync } from "node:fs"
import { pathToFileURL } from "node:url"
import { isDeepStrictEqual as same } from "node:util"

globalThis.fetch = async () => { throw Error("deployment-example-network-forbidden") }
const source = process.env.OPENCODE_TEST_SOURCE!
const read = (path: string) => readFileSync(`${source}/packages/core/src/${path}`, "utf8")
const ensure = (value: unknown) => { if (!value) throw Error("deployment-example-contract") }
const { Info } = await import(pathToFileURL(source + "/packages/schema/src/config.ts").href)
const { Schema } = await import(pathToFileURL(source + "/packages/schema/node_modules/effect/dist/index.js").href)
const decode = Schema.decodeUnknownSync(Info, { onExcessProperty: "error" })
const [configPath, canonicalPath] = process.argv.slice(2)
const config = JSON.parse(readFileSync(configPath, "utf8"))
const canonical = JSON.parse(readFileSync(canonicalPath, "utf8"))
decode(config)
ensure(same(config.plugins, canonical.plugins) && config.plugins.length === 9)
ensure(same(Object.keys(config.providers), ["teeport"]))
ensure(!("mcp" in config) && !("fallback" in config))

// Execute the unchanged pinned resolver's pure builtin branch. Effectful package
// loading is forbidden; this is source/catalog auditing, not an SDK execution.
const supervisor = read("plugin/supervisor.ts")
const resolver = supervisor.slice(supervisor.indexOf("const resolve = Effect.fn("),
  supervisor.indexOf("export const layer ="))
ensure(resolver.startsWith("const resolve = Effect.fn("))
const transpiled = new Bun.Transpiler({ loader: "ts" }).transformSync(resolver)
const internal = read("plugin/internal.ts")
ensure(internal.includes("new Set([OpencodePlugin.id, ConfigPolicyPlugin.Plugin.id])"))
const guarded = new Set(["plugin/provider/opencode.ts", "config/plugin/policy.ts"].map((file) => {
  const id = read(file).match(/id: "([^"]+)"/)?.[1]
  ensure(id)
  return id!
}))
const resolve = new Function("Effect", "PluginInternal", "Plugin", `${transpiled}; return resolve`)(
  { fn: () => (fn: unknown) => fn },
  { guarded },
  { ID: { make: (id: string) => id } },
)
const definitions: { id: string }[] = []
for (const entry of internal.matchAll(/import \{ (\w+) \} from "\.\.\/(tool\/plugin\/[^"]+)\.js"/g)) {
  ensure(internal.includes(`${entry[1]}.Plugin`))
  const id = read(entry[2] + ".ts").match(/id: "(opencode\.tools?(?:\.[^"]+)?)"/)?.[1]
  ensure(id)
  definitions.push({ id: id! })
}
ensure(definitions.length === 25)
for (const name of ["ollama", "lmstudio", "vllm"]) {
  const id = `opencode.provider.${name}`
  ensure(read(`plugin/provider/${name}.ts`).includes(`id: "${id}"`))
  definitions.push({ id })
}
const run = (plugins: string[]) => {
  const operations = plugins.map((id) => id.startsWith("-")
    ? { type: "remove", target: id.slice(1) } : { type: "add", target: id, options: {} })
  const iterator = resolve({ load: () => { throw Error("unexpected-package-load") } },
    definitions, [], operations, false, new Map())
  const result = iterator.next()
  ensure(result.done)
  return new Set<string>(result.value.plugins.map((plugin: { id: string }) => plugin.id))
}
const active = run(config.plugins)
const selected = [...active].filter((id) => id.startsWith("opencode.tool.")).sort()
ensure(same(selected, ["edit", "read", "shell", "write"].map((name) => `opencode.tool.${name}`)))
ensure(!active.has("opencode.tools"))
ensure(["ollama", "lmstudio", "vllm"].every((name) => !active.has(`opencode.provider.${name}`)))
ensure(run(config.plugins.filter((id: string) => id !== "-opencode.tool.*")).has("opencode.tool.subagent"))
ensure(run(config.plugins.filter((id: string) => id !== "-opencode.tools")).has("opencode.tools"))
ensure(run(config.plugins.filter((id: string) => id !== "-opencode.provider.ollama")).has("opencode.provider.ollama"))
console.log(JSON.stringify({ status: "pass", pinned_v2_decodes: 1, native_plugin_inventory: definitions.length,
  selected_builtin_tools: selected, discovery_plugins: 0, sdk_sessions: 0, http_sends: 0 }))
