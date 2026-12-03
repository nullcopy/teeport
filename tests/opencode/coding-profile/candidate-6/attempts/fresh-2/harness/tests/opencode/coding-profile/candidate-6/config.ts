import { readFileSync } from "node:fs"
import { config as original, plan } from "../candidate-3/config"

export { plan }
export const profile = JSON.parse(readFileSync(new URL("./profile.json", import.meta.url), "utf8"))
export const config = structuredClone(original)
config.plugins.push(...profile.disable_discovery.map((id: string) => "-" + id))
