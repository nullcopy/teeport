import { config as coding, plan } from "../candidate-3/config"

// Teeport-only profiles do not need periodic discovery of unrelated local
// runtimes. Native plugin selection suppresses the probes before they exist.
export const disabledDiscovery = ["ollama", "lmstudio", "vllm"].map((id) => `-opencode.provider.${id}`)
export const config = structuredClone(coding)
config.plugins.push(...disabledDiscovery)
export { plan }
