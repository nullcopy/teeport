import { pathToFileURL } from "node:url"
import { isDeepStrictEqual } from "node:util"
import { config, plan, profile } from "./config"

// This entry imports only policy/scanner modules, never the SDK or a provider.
const ensure = (value: unknown) => { if (!value) throw Error("dry-policy-contract") }
globalThis.fetch = async () => { throw Error("dry-policy-no-http") }
async function main() {
  const source = process.env.OPENCODE_TEST_SOURCE!
  const native = async (path: string) => import(pathToFileURL(source + "/packages/core/src/" + path).href)
  const policy = await native("permission/policy.ts")
  const parse = await native("shell/parse.ts")
  const { Effect } = await import(pathToFileURL(source + "/packages/core/node_modules/effect/dist/index.js").href)
  const rules = policy.fromRules(config.permissions)
  let checks = 0
  const expect = (action: string, resource: string, effect: string) => {
    ensure(policy.evaluate(rules, action, resource).effect === effect)
    checks++
  }
  ensure(config.permissions[0].action === "*" && config.permissions[0].effect === "deny")
  ensure(config.permissions.filter((r: any) => r.effect === "allow").every((r: any) => !/[?*]/.test(r.resource)))
  ensure(isDeepStrictEqual(profile.expected_tools, ["read", "edit", "write", "shell"]))
  ensure(config.plugins.includes("-opencode.tools"))
  for (const item of plan.cases) {
    for (const round of item.rounds) {
      if (round.name === "shell") {
        ensure(round.arguments.workdir === "/tmp/teeport-test/project/" + item.id)
        const scanned = await Effect.runPromise(parse.scan(round.arguments.command, config.shell,
          round.arguments.workdir, { home: "/tmp/teeport-test/home" }))
        ensure(isDeepStrictEqual(scanned.commands.map((c: any) => c.resource), [round.arguments.command]))
        for (const command of scanned.commands) expect("shell", command.resource, "allow")
        for (const directory of scanned.directories)
          ensure(directory === round.arguments.workdir || directory.startsWith(round.arguments.workdir + "/"))
      } else {
        expect(round.name === "read" ? "read" : "edit", round.arguments.path, "allow")
        expect(round.name === "read" ? "edit" : "read", round.arguments.path,
          round.arguments.path === "repair-3/sum.sh" ? "allow" : "deny")
      }
    }
    expect("read", item.id + "/not-allowed.txt", "deny")
    expect("edit", item.id + "/verify.sh", "deny")
  }
  for (const action of ["read", "edit", "external_directory"]) {
    for (const resource of ["/outside/fixture.txt", "/tmp/teeport-test/outside/file.txt",
      "../outside/file.txt", "/tmp/teeport-test/project-sibling/file.txt"])
      expect(action, resource, "deny")
  }
  for (const command of ["bash verify.sh", "bash /outside/verify.sh", "bash other.sh",
    "bash /tmp/teeport-test/project/repair-3/verify.sh extra", "rm -rf ."])
    expect("shell", command, "deny")
  for (const action of ["glob", "grep", "webfetch", "websearch", "subagent", "execute"])
    ensure(policy.isActionDenied(rules, action))
  for (const action of ["read", "edit", "shell"])
    ensure(!policy.isActionDenied(rules, action))
  console.log(JSON.stringify({ status: "pass", candidate: 3, native_policy_checks: checks, sdk_sessions: 0, http_sends: 0 }))
}
main().catch(() => { console.log('{"status":"dry_policy_failed"}'); process.exitCode = 1 })
