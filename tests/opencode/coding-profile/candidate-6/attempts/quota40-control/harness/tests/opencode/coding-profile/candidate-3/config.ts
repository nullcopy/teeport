import { readFileSync } from "node:fs"

const load = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))
export const plan = load("./plan.json")
export const profile = load("./profile.json")
export const config = load(profile.base_configuration)
// Native configuration, applied before any SDK catalog or request exists.
config.plugins.push("-" + profile.disable_builtin)
config.permissions = profile.permissions
