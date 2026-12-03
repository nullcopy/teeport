import { pathToFileURL } from "node:url"
import { readFileSync } from "node:fs"

const source = process.argv[2]!
const example = process.argv[3]!
const { Schema } = await import(pathToFileURL(source + "/packages/schema/node_modules/effect/dist/index.js").href)
const { Info } = await import(pathToFileURL(source + "/packages/schema/src/config.ts").href)
const { Config } = await import(pathToFileURL(source + "/packages/core/src/config.ts").href)
const { ConfigNormalize } = await import(pathToFileURL(source + "/packages/core/src/config/normalize.ts").href)
const value = JSON.parse(readFileSync(example, "utf8"))
const decoded = Schema.decodeUnknownSync(Info)(value)
if (decoded.model_reexecution !== "never") throw new Error("policy-not-decoded")
const parsed = Config.parseInline(JSON.stringify(value))
if (parsed._tag !== "Some" || ConfigNormalize.normalize(value).diagnostics.length !== 0)
  throw new Error("config-diagnostics")
console.log(JSON.stringify({ schema: "teeport.opencode.config-check.v1", valid: true, maintained_patch: true }))
