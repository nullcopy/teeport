// A redirect is not a second approved destination, even if it stays on loopback.
export async function fetchToOrigin(input: any, init: any, origin: string, denied: () => void) {
  const request = new Request(input, init)
  if (new URL(request.url).origin !== origin) {
    denied()
    throw Error("outside-daemon")
  }
  return globalThis.fetch(new Request(request, { redirect: "error" }))
}
