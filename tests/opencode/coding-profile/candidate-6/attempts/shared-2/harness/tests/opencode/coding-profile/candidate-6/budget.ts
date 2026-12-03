export function executionBudget(milliseconds: number, now = () => performance.now()) {
  const started = now(), deadline = started + milliseconds
  const remaining = () => {
    const value = Math.ceil(deadline - now())
    if (value <= 0) throw Error("sdk-budget-exhausted")
    return value
  }
  return {
    elapsed: () => Math.round(now() - started),
    remaining,
    signal: (ceiling = milliseconds) => AbortSignal.timeout(Math.min(ceiling, remaining())),
  }
}
