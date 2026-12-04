import { expect, test } from "bun:test"
import { pathToFileURL } from "node:url"
import { finalizeSdk, lifecycleDiagnostic } from "./lifecycle"

const source = process.env.OPENCODE_TEST_SOURCE!
const { OwnedFetch } = await import(pathToFileURL(`${source}/packages/sdk/src/internal/fetch.ts`).href)

test("unchanged stock ownership can wait in runtime disposal after all request lifetimes finish", async () => {
  const disposalStarted = Promise.withResolvers<void>(), disposal = Promise.withResolvers<void>()
  const caller = new AbortController()
  const transport = OwnedFetch.make(async () => new Response('{"synthetic":true}'), async () => {
    disposalStarted.resolve()
    await disposal.promise
  })
  const response = await transport.fetch("http://opencode.local/synthetic-unit", { signal: caller.signal })
  await response.text()
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  diagnostic.at("workflow-completed")
  const closing = finalizeSdk({ close: transport.close }, () => {}, diagnostic)
  await disposalStarted.promise
  expect(caller.signal.aborted).toBe(false)
  expect(diagnostic.snapshot()).toMatchObject({
    checkpoint: "sdk-close-before", workflow_completed: true, sdk_closed: false,
  })
  disposal.resolve()
  await closing
  expect(diagnostic.snapshot().sdk_closed).toBe(true)
  expect(caller.signal.aborted).toBe(false)
})

test("unchanged stock ownership waits for pending response cancellation before runtime disposal", async () => {
  const cancelStarted = Promise.withResolvers<void>(), cancelDone = Promise.withResolvers<void>()
  let disposed = false
  const transport = OwnedFetch.make(async () => new Response(new ReadableStream({
    cancel() { cancelStarted.resolve(); return cancelDone.promise },
  })), async () => { disposed = true })
  await transport.fetch("http://opencode.local/synthetic-stream-unit")
  const diagnostic = lifecycleDiagnostic("unused", () => {})
  const closing = finalizeSdk({ close: transport.close }, () => {}, diagnostic)
  await cancelStarted.promise
  expect(disposed).toBe(false)
  expect(diagnostic.snapshot().checkpoint).toBe("sdk-close-before")
  expect(diagnostic.snapshot().sdk_closed).toBe(false)
  cancelDone.resolve()
  await closing
  expect(disposed).toBe(true)
  expect(diagnostic.snapshot().sdk_closed).toBe(true)
})
