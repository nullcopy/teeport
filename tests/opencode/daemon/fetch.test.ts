import { expect, test } from "bun:test"
import { fetchToOrigin } from "./fetch"

test("an actual redirect cannot send a credential or body to another listener", async () => {
  let escaped = 0
  const target = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => {
    escaped++
    return new Response("unexpected")
  } })
  let sent = 0
  const daemon = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(request) {
    sent++
    expect(request.headers.get("authorization")).toBe("Bearer SYNTHETIC")
    expect(await request.text()).toBe("SYNTHETIC_BODY")
    return new Response(null, { status: 307, headers: { location: target.url.href } })
  } })
  try {
    let rejected = false
    try {
      await fetchToOrigin(daemon.url.href, {
        method: "POST", body: "SYNTHETIC_BODY", headers: { authorization: "Bearer SYNTHETIC" },
        signal: AbortSignal.timeout(1000),
      }, daemon.url.origin, () => {})
    } catch { rejected = true }
    expect(rejected).toBe(true)
    expect(sent).toBe(1)
    expect(escaped).toBe(0)
  } finally { daemon.stop(true); target.stop(true) }
})

test("an initial non-daemon origin is rejected before fetching", async () => {
  let denied = 0
  let failed = false
  try {
    await fetchToOrigin("http://127.0.0.1:1/v1/chat/completions", {},
      "http://127.0.0.1:8787", () => { denied++ })
  } catch { failed = true }
  expect(failed).toBe(true)
  expect(denied).toBe(1)
})
