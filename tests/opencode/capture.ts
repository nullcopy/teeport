/**
 * Execute byte-exact declaration/function slices, not replacements for schemas.
 * No plugin, tool executor, account store, HTTP client, or inference is started.
 */
import { readFileSync, writeFileSync, unlinkSync } from "node:fs"
import { createHash } from "node:crypto"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL(".", import.meta.url))
const manifest = JSON.parse(readFileSync(root + "provenance.json", "utf8"))
for (const [path, sha] of Object.entries(manifest.files)) {
  const data = readFileSync(root + "upstream/" + path)
  if (createHash("sha256").update(data).digest("hex") !== sha) throw Error("source digest mismatch")
}
const slices: { path: string; first: number; last: number }[] = []
const slice = (path: string, first: number, last: number) => {
  slices.push({ path, first, last })
  return readFileSync(root + "upstream/" + path, "utf8").split("\n").slice(first - 1, last).join("\n")
}
const core = "packages/core/src/"
const schema = "packages/schema/src/"
const plugin = core + "tool/plugin/"
let program = `import { DateTime, Effect, JsonPointer, Option, Schema, SchemaGetter } from "effect";
import { writeFileSync } from "node:fs";
`
program += slice(schema + "schema.ts", 3, 41) + "\n"
program += slice("packages/util/src/record.ts", 1, 3) + "\n"
program += `namespace FileSystem {\n${slice(core + "filesystem.ts", 68, 85)}\n}\n`
program += `namespace ReadToolFileSystem {\n${slice(core + "tool/read-filesystem.ts", 68, 71)}\n}\n`
program += `namespace Skill {\n${slice(schema + "skill.ts", 8, 8)}\n}\n`
program += `namespace SessionSchema {\n${slice(schema + "session-id.ts", 5, 11)}\nexport const ID = SessionID;\n}\n`
program += "const Session = SessionSchema;\n"
program += `namespace Question {\n${slice(schema + "question.ts", 6, 18)}\n}\n`
program += slice(core + "tool/runtime.ts", 224, 320) + "\n"
const tools = [
  ["read", "read", 19, 28],
  ["glob", "glob", 18, 29],
  ["grep", "grep", 19, 40],
  ["shell", "shell", 61, 74],
  ["write", "write", 18, 23],
  ["edit", "edit", 21, 31],
  ["patch", "patch", 22, 26],
  ["skill", "skill", 12, 14],
  ["webfetch", "webfetch", 22, 32],
  ["websearch", "websearch", 25, 27],
  ["subagent", "subagent", 30, 44],
  ["question", "question", 23, 25],
  ["todowrite", "todo", 12, 22],
  ["cd", "cd", 13, 18],
  ["opencode_session_interrupt", "session-interrupt", 11, 13],
] as const
for (const [name, file, first, last] of tools) {
  program += `namespace T_${name} {\n`
  if (name === "shell") program += slice(plugin + "shell.ts", 29, 29) + "\n"
  if (name === "webfetch") program += slice(plugin + "webfetch.ts", 16, 16) + "\n"
  program += slice(plugin + file + ".ts", first, last) + `\nexport const captured = toJsonSchema(Input);\n}\n`
}
program += `const tools = {${tools.map(([name]) => `${name}: T_${name}.captured`).join(",")}};\n`
program += `
const persist = (path, data) => {
  const text = JSON.stringify(data, null, 2) + "\\n";
  if (process.argv.includes("--check")) {
    if (Bun.file(path).size !== Buffer.byteLength(text) || require("node:fs").readFileSync(path, "utf8") !== text)
      throw Error("capture mismatch");
  } else writeFileSync(path, text);
};
persist(process.argv[2], tools);
`
program += `namespace ProviderShared {\n`
program += slice("packages/ai/src/utils/json.ts", 3, 5) + "\n"
program += slice("packages/ai/src/protocols/shared.ts", 220, 255) + "\n"
program += slice("packages/ai/src/protocols/shared.ts", 489, 492) + "\n}\n"
program += slice("packages/ai/src/protocols/openai-chat.ts", 87, 90) + "\n"
program += slice("packages/ai/src/protocols/openai-chat.ts", 402, 755) + "\n"
program += `
const inputs = JSON.parse(require("node:fs").readFileSync(process.argv[3], "utf8"));
const transport = {};
for (const [name, request] of Object.entries(inputs)) {
  const messages = await Effect.runPromise(lowerMessages(request, { custom: new Map() }));
  transport[name] = { messages };
}
persist(process.argv[4], transport);
`
const generated = root + ".generated.ts"
writeFileSync(generated, program)
try {
  const output = Bun.spawnSync([process.execPath, generated, root + "schemas.json", root + "history-inputs.json",
    root + "transport.json", ...(process.argv.includes("--check") ? ["--check"] : [])],
    { stdout: "inherit", stderr: "inherit" })
  if (output.exitCode !== 0) throw Error("source extraction failed")
  const sliced = JSON.stringify(slices, null, 2) + "\n"
  if (process.argv.includes("--check")) {
    if (readFileSync(root + "slices.json", "utf8") !== sliced) throw Error("slice inventory mismatch")
  } else writeFileSync(root + "slices.json", sliced)
} finally {
  unlinkSync(generated)
}
