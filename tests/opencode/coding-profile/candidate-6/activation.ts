import { ensure } from "../candidate-4/contract"

// SessionPrompt.prepare awaits native plugin activation before admitting the prompt.
export async function promptWithCatalogCheck(sdk: any, input: any, project: string, diagnostic: any,
  budget?: { signal: (ceiling?: number) => AbortSignal }) {
  diagnostic.at("prompt-activation")
  await sdk.sessions.prompt(input, budget ? { signal: budget.signal() } : undefined)
  diagnostic.at("catalog-list")
  const signal = budget ? budget.signal(10000) : AbortSignal.timeout(10000)
  let available: any
  try {
    available = await sdk.model.list({ location: { directory: project } }, { signal })
  } catch (error) {
    diagnostic.catalogAborted(signal.aborted)
    throw error
  }
  diagnostic.at("catalog-check")
  diagnostic.catalogResult(available.data.length)
  ensure(available.data.some((model: any) => model.providerID === "teeport"), "catalog-provider-missing")
  diagnostic.at("ready")
}
