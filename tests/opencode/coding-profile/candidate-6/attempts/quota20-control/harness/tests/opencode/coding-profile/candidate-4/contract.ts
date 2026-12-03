import { readFileSync } from "node:fs"
import { isDeepStrictEqual as same } from "node:util"

export const load = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"))
export const schemas = load("../../schemas.json")
export const declarations = load("../candidate-3/fixtures/requests.json")[0].body.tools
export const names = ["edit", "read", "shell", "write"]
export const bodyKeys = ["model", "messages", "tools", "tool_choice", "parallel_tool_calls",
  "stream", "stream_options", "max_tokens", "temperature", "top_p"]
export const ensure = (value: unknown, code = "workflow") => { if (!value) throw Error(code) }
const object = (v: any) => v !== null && typeof v === "object" && !Array.isArray(v)
const keys = (v: any, allowed: string[], required: string[] = allowed) =>
  object(v) && Object.keys(v).every((k) => allowed.includes(k)) && required.every((k) => Object.hasOwn(v, k))
const str = (v: any) => typeof v === "string"
const content = (v: any) => str(v) || (Array.isArray(v) && v.every((p) =>
  keys(p, ["type", "text"]) && p.type === "text" && str(p.text)))

export function argumentsValid(name: string, input: any) {
  const schema = schemas[name]
  if (!schema || !keys(input, Object.keys(schema.properties), schema.required)) return false
  return Object.entries(input).every(([key, v]) => {
    const rule = schema.properties[key]
    return (rule.type === "integer" ? Number.isInteger(v) : typeof v === rule.type)
      && (rule.minimum === undefined || (v as number) >= rule.minimum)
      && (rule.maximum === undefined || (v as number) <= rule.maximum)
      && (rule.minLength === undefined || (v as string).length >= rule.minLength)
  })
}

// Validation only: no stripping, coercion, source mutation or re-serialization.
export function requestContract(body_utf8: string) {
  const body = JSON.parse(body_utf8)
  ensure(keys(body, bodyKeys, ["model", "messages", "stream", "stream_options", "parallel_tool_calls"]), "body_fields")
  ensure(["coding-main", "coding-title"].includes(body.model), "model")
  ensure(body.stream === true && body.parallel_tool_calls === false, "controls")
  ensure(keys(body.stream_options, ["include_usage"]) && body.stream_options.include_usage === true, "usage")
  for (const key of ["max_tokens", "temperature", "top_p"])
    if (Object.hasOwn(body, key)) ensure(typeof body[key] === "number" && Number.isFinite(body[key]), "numeric")
  if (Object.hasOwn(body, "tool_choice"))
    ensure(["auto", "none", "required"].includes(body.tool_choice)
      || (keys(body.tool_choice, ["type", "function"]) && body.tool_choice.type === "function"
        && keys(body.tool_choice.function, ["name"]) && names.includes(body.tool_choice.function.name)), "tool_choice")
  if (body.model === "coding-title") ensure(!Object.hasOwn(body, "tools"), "title_tools")
  else {
    ensure(Array.isArray(body.tools) && same(body.tools.map((t: any) => t.function?.name).sort(), names), "tool_names")
    for (const tool of body.tools) {
      ensure(keys(tool, ["type", "function"]) && tool.type === "function", "tool_wrapper")
      const f = tool.function
      ensure(keys(f, ["name", "description", "parameters", "strict"]), "function_fields")
      ensure(f.strict === false, "strict")
      ensure(str(f.description) && f.description === declarations.find((t: any) => t.function.name === f.name).function.description,
        "description")
      ensure(same(f.parameters, schemas[f.name]), "schema")
    }
  }
  ensure(Array.isArray(body.messages) && body.messages.length > 0, "messages")
  let pending: string | undefined
  const used = new Set<string>()
  for (const m of body.messages) {
    ensure(object(m), "message")
    if (m.role === "system" || m.role === "user") {
      ensure(!pending && keys(m, ["role", "content"]) && content(m.content), "text_message")
    } else if (m.role === "assistant") {
      ensure(!pending && keys(m, ["role", "content", "tool_calls"], ["role", "content"])
        && (m.content === null || content(m.content)), "assistant")
      if (m.tool_calls) {
        ensure(Array.isArray(m.tool_calls) && m.tool_calls.length === 1, "serial_calls")
        const call = m.tool_calls[0]
        ensure(keys(call, ["id", "type", "function"]) && str(call.id) && !used.has(call.id)
          && call.type === "function" && keys(call.function, ["name", "arguments"])
          && names.includes(call.function.name) && str(call.function.arguments), "call")
        ensure(argumentsValid(call.function.name, JSON.parse(call.function.arguments)), "arguments")
        pending = call.id
        used.add(call.id)
      }
    } else if (m.role === "tool") {
      ensure(keys(m, ["role", "tool_call_id", "content"]) && pending === m.tool_call_id && content(m.content), "tool_result")
      pending = undefined
    } else ensure(false, "role")
  }
  ensure(!pending, "pending")
  return body
}

export function httpContract(record: any) {
  ensure(record.method === "POST" && record.path === "/v1/chat/completions", "http_target")
  const h = record.headers
  ensure(h.host === "127.0.0.1:8787" && h["content-type"] === "application/json"
    && !Object.hasOwn(h, "content-encoding"), "http_headers")
  ensure(Number(h["content-length"]) === Buffer.byteLength(record.body_utf8, "utf8"), "body_length")
  ensure(h.authorization === "Bearer TEEPORT_SYNTHETIC_CODING_KEY", "synthetic_key")
  return requestContract(record.body_utf8)
}

export const text = (parts: any[]) => parts.filter((p) => p.type === "text").map((p) => p.text).join("\n")
export function caseContract(item: any, actual: any) {
  ensure(actual.title === item.title, "title")
  ensure(same(actual.files, { ...item.initial_files, ...item.expected_files }), "files")
  const assistants = actual.messages.filter((m: any) => m.type === "assistant")
  ensure(assistants.length === 4, "assistant_count")
  const tools = assistants.flatMap((m: any) => m.content.filter((p: any) => p.type === "tool"))
  ensure(tools.length === 3 && new Set(tools.map((p: any) => p.id)).size === 3, "round_count")
  for (let n = 0; n < 3; n++) {
    const part = tools[n], round = item.rounds[n]
    ensure(part.name === round.name && part.state.status === "completed" && !Object.hasOwn(part.state, "error"), "tool_state")
    ensure(same(part.state.input, round.arguments), "tool_input")
    ensure(text(part.state.content).includes(round.result_canary), "result_canary")
    ensure(assistants[n].finish === "tool-calls" && assistants[n].rawFinish === "tool_calls", "tool_finish")
  }
  const shell = tools[2].state
  ensure(shell.metadata.exit === 0 && shell.metadata.status === "completed" && shell.metadata.truncated === false, "shell_metadata")
  for (const key of ["signal", "timeout", "killed"]) ensure(!Object.hasOwn(shell.metadata, key), "shell_failure")
  ensure(text(shell.content) === item.rounds[2].result_canary + "\n", "shell_output")
  ensure(assistants[3].finish === "stop" && assistants[3].rawFinish === "stop"
    && text(assistants[3].content) === item.final, "final")
}

export function trafficContract(requests: any[], plan: any) {
  ensure(requests.length === 10, "post_count")
  for (const item of plan.cases) {
    const group = requests.filter((r) => r.phase === item.id)
    ensure(group.length === 5, "case_posts")
    const bodies = group.map((r) => { ensure(!r.fixture_rejected, "rejected"); return requestContract(r.body_utf8) })
    const main = bodies.filter((b) => b.model === "coding-main")
    ensure(main.length === 4 && bodies.filter((b) => b.model === "coding-title").length === 1, "model_counts")
    for (let n = 0; n < 4; n++) {
      const calls = main[n].messages.flatMap((m: any) => m.tool_calls ?? [])
      const results = main[n].messages.filter((m: any) => m.role === "tool")
      ensure(results.length === n && calls.length === n, "history_count")
      for (let j = 0; j < n; j++) {
        ensure(calls[j].function.name === item.rounds[j].name
          && same(JSON.parse(calls[j].function.arguments), item.rounds[j].arguments), "history_input")
        ensure(results[j].content.includes(item.rounds[j].result_canary), "history_result")
      }
    }
  }
}
