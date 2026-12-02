"""Deterministically render the synthetic, dependency-free workflow assets."""

import difflib
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "teeport-workflows-v1"


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rust_string(value):
    return json.dumps(value, ensure_ascii=False)


def fixtures(scenario, variant):
    """Literal input/output pairs, including the verification specification anchors."""
    i = "ABCD".index(variant)
    if scenario == "S01":
        anchors = [(2, 3, 5), (0, 7, 7), (-4, 9, 5), (1000, -1, 999)]
        boundaries = [
            [(2147483647, 0, 2147483647), (-2147483648, 0, -2147483648)],
            [(0, -2147483648, -2147483648), (17, -17, 0)],
            [(-2147483648, 2147483647, -1), (-9, -6, -15)],
            [(2147483647, -1, 2147483646), (-2147483648, 1, -2147483647)],
        ]
        return {"anchor": list(anchors[i]), "regressions": [list(x) for x in boundaries[i]],
                "exhaustive_domain": [-12 - i, 12 + i]}
    if scenario == "S02":
        anchors = [("Hello World", "hello-world"), (" A__B ", "a-b"),
                   ("---", ""), ("V2.0 Notes", "v2-0-notes")]
        tables = [
            [("  RED___fox!!  ", "red-fox"), ("A--B__C", "a-b-c"),
             ("", ""), ("a9", "a9"), ("caf\u00e9 NOTES", "caf-notes")],
            [("__BETA...42__", "beta-42"), ("X / / Y", "x-y"),
             ("", ""), ("9Lives", "9lives"), ("\u00e9A\u00e9B", "a-b")],
            [("C__D", "c-d"), ("x---y", "x-y"),
             (" ", ""), ("007", "007"), ("\u03bbZ", "z")],
            [("..R2__D2..", "r2-d2"), ("E\t\n F", "e-f"),
             ("", ""), ("9-0", "9-0"), ("A\u2603B", "a-b")],
        ]
        return {"anchor": list(anchors[i]), "regressions": [list(x) for x in tables[i]]}
    if scenario == "S03":
        def rows(values):
            return [{"k": k, "id": name, "payload": payload}
                    for k, name, payload in values]
        anchors = [
            ([(2, "a", "amber"), (1, "b", "birch")], ["b", "a"]),
            ([(1, "a", "blue"), (1, "b", "bronze")], ["a", "b"]),
            ([], []),
            ([(0, "a", "delta"), (-1, "b", "dawn"), (0, "c", "dusk")], ["b", "a", "c"]),
        ]
        cases = [
            ([(3, "a_tail", "tail"), (-2, "a_first", "first"),
              (-2, "a_second", "second")], ["a_first", "a_second", "a_tail"]),
            ([(9, "b_high", "high"), (0, "b_zero", "zero"),
              (9, "b_tie", "tie")], ["b_zero", "b_high", "b_tie"]),
            ([(4, "c_first", "keep first"), (4, "c_second", "keep second"),
              (-4, "c_low", "keep low")], ["c_low", "c_first", "c_second"]),
            ([(2147483647, "d_max", "maximum"), (-2147483648, "d_min", "minimum"),
              (2147483647, "d_again", "again")], ["d_min", "d_max", "d_again"]),
        ]
        def case(pair):
            records, order = pair
            original = rows(records)
            by_id = {record["id"]: record for record in original}
            return {"input": original, "expected": [by_id[name] for name in order]}
        return {"anchor": case(anchors[i]), "regressions": [case(cases[i])]}
    if scenario == "S04":
        anchors = [
            ({"enabled": True}, {"enabled": False}, {"enabled": False}),
            ({"n": 8}, {"n": 0}, {"n": 0}),
            ({"a": 1}, {"b": 2}, {"a": 1, "b": 2}),
            ({"label": "x"}, {"label": ""}, {"label": ""}),
        ]
        cases = [
            ({"active_a": True, "keep_a": 4}, {"active_a": False, "new_a": None},
             {"active_a": False, "keep_a": 4, "new_a": None}),
            ({"count_b": 9, "keep_b": "b"}, {"count_b": 0, "off_b": False},
             {"count_b": 0, "keep_b": "b", "off_b": False}),
            ({"enabled_c": True, "count_c": 7}, {"enabled_c": False, "count_c": 0},
             {"enabled_c": False, "count_c": 0}),
            ({"label_d": "d", "object_d": {"old": 1}}, {"label_d": "", "object_d": {}},
             {"label_d": "", "object_d": {}}),
        ]
        def case(pair):
            left, right, expected = pair
            return {"left": left, "right": right, "expected": expected}
        return {"anchor": case(anchors[i]), "regressions": [
            case(cases[i]),
            case(({"nested_" + variant: {"a": 1, "b": 2}},
                  {"nested_" + variant: {"b": 0}},
                  {"nested_" + variant: {"b": 0}})),
            case(({"array_" + variant: [1, 2]}, {"array_" + variant: []},
                  {"array_" + variant: []})),
        ]}
    anchors = [("a\nb\n", ["a", "b"]), ("a", ["a"]),
               ("\n\n", []), (" a \n\nb\n", [" a ", "b"])]
    cases = [
        [("alpha_a\n\nbeta_a\n", ["alpha_a", "beta_a"]), ("", []),
         (" \n", [" "]), ("abc\n", ["abc"])],
        [("beta_b\n", ["beta_b"]), ("\nend_b", ["end_b"]),
         ("x\n\n\n", ["x"]), ("", [])],
        [("gamma_c\n", ["gamma_c"]), (" c \n\nlast_c", [" c ", "last_c"]),
         ("", []), (" \n", [" "])],
        [("delta_d\n", ["delta_d"]), ("\nD\n\nE", ["D", "E"]),
         (" \n", [" "]), ("", [])],
    ]
    return {"anchor": list(anchors[i]), "regressions": [list(x) for x in cases[i]],
            "max_bytes": 32 + i, "max_records": 3 + i}


def source(scenario, variant, correct=False):
    suffix = variant.lower()
    if scenario == "S01":
        body = "left + right" if correct else "left - right"
        return f"pub fn add_{suffix}(left: i32, right: i32) -> i32 {{\n    {body}\n}}\n"
    if scenario == "S02":
        if not correct:
            return f"""pub fn slug_{suffix}(text: &str) -> String {{
    text.to_ascii_lowercase().replace(' ', "-")
}}
"""
        return f"""pub fn slug_{suffix}(text: &str) -> String {{
    let mut slug = String::new();
    let mut separator = false;
    for byte in text.bytes() {{
        if byte.is_ascii_alphanumeric() {{
            if separator && !slug.is_empty() {{
                slug.push('-');
            }}
            slug.push(byte.to_ascii_lowercase() as char);
            separator = false;
        }} else {{
            separator = true;
        }}
    }}
    slug
}}
"""
    if scenario == "S03":
        key = "record.k" if correct else "-(record.k as i64)"
        # Sorting by a widened negation has a real, deterministic ordering defect
        # without an overflow or unstable-sort implementation dependency.
        return f"""#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {{
    pub k: i32,
    pub id: String,
    pub payload: String,
}}

pub fn sort_{suffix}(records: &mut [Record]) {{
    records.sort_by_key(|record| {key});
}}
"""
    if scenario == "S04":
        condition = "" if correct else """        if matches!(value, Value::Bool(false) | Value::Number(0) | Value::Null)
            || matches!(value, Value::Text(text) if text.is_empty())
        {
            continue;
        }
"""
        return f"""use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {{
    Null,
    Bool(bool),
    Number(i64),
    Text(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}}

pub type Config = BTreeMap<String, Value>;

pub fn merge_{suffix}(left: &Config, right: &Config) -> Config {{
    let mut merged = left.clone();
    for (key, value) in right {{
{condition}        merged.insert(key.clone(), value.clone());
    }}
    merged
}}
"""
    guard = "" if correct else """        if text.ends_with('\\n') && index == line_count - 1 {
            continue;
        }
"""
    # The initial split is otherwise correct: it is the deliberate extra final
    # line suppression that loses the last nonempty record.
    if correct:
        loop = "for line in text.split('\\n') {"
    else:
        loop = """let line_count = text.split_terminator('\\n').count();
    for (index, line) in text.split_terminator('\\n').enumerate() {"""
    return f"""#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {{
    TooManyBytes,
    TooManyRecords,
}}

pub fn parse_{suffix}(text: &str, max_bytes: usize, max_records: usize)
    -> Result<Vec<String>, ParseError>
{{
    if text.len() > max_bytes {{
        return Err(ParseError::TooManyBytes);
    }}
    let mut records = Vec::new();
    {loop}
{guard}        if line.is_empty() {{
            continue;
        }}
        if records.len() == max_records {{
            return Err(ParseError::TooManyRecords);
        }}
        records.push(line.to_owned());
    }}
    Ok(records)
}}
"""


def rust_value(value):
    if value is None:
        return "Value::Null"
    if isinstance(value, bool):
        return f"Value::Bool({str(value).lower()})"
    if isinstance(value, int):
        return f"Value::Number({value})"
    if isinstance(value, str):
        return f"Value::Text({rust_string(value)}.into())"
    if isinstance(value, list):
        return "Value::Array(vec![" + ", ".join(map(rust_value, value)) + "])"
    return "Value::Object(" + rust_map(value) + ")"


def rust_map(value):
    items = [f"({rust_string(k)}.into(), {rust_value(v)})" for k, v in value.items()]
    return "std::collections::BTreeMap::from([" + ", ".join(items) + "])"


def regression(scenario, variant, data):
    suffix = variant.lower()
    crate = f"fixture_{scenario.lower()}_{suffix}"
    lines = [f"use {crate}::*;", ""]
    if scenario == "S01":
        lines += ["#[test]", "fn frozen_anchor_and_boundaries() {"]
        for left, right, expected in [data["anchor"]] + data["regressions"]:
            lines.append(f"    assert_eq!(add_{suffix}({left}, {right}), {expected});")
        low, high = data["exhaustive_domain"]
        lines += ["}", "", "#[test]", "fn exhaustive_small_domain() {",
                  f"    for left in {low}i32..={high} {{",
                  f"        for right in {low}i32..={high} {{",
                  # Count signed unit steps instead of reusing the repaired operation.
                  "            let mut expected = left;",
                  "            for _ in 0..right.unsigned_abs() {",
                  "                expected = if right >= 0 { expected + 1 } else { expected - 1 };",
                  "            }",
                  f"            assert_eq!(add_{suffix}(left, right), expected);",
                  "        }", "    }", "}"]
    elif scenario == "S02":
        for index, (text, expected) in enumerate([data["anchor"]] + data["regressions"]):
            lines += ["#[test]", f"fn frozen_{index}() {{",
                      f"    assert_eq!(slug_{suffix}({rust_string(text)}), {rust_string(expected)});", "}", ""]
    elif scenario == "S03":
        def rows(records):
            return "vec![" + ", ".join(
                f"Record {{ k: {r['k']}, id: {rust_string(r['id'])}.into(), "
                f"payload: {rust_string(r['payload'])}.into() }}" for r in records) + "]"
        for index, case in enumerate([data["anchor"]] + data["regressions"]):
            lines += ["#[test]", f"fn frozen_full_records_{index}() {{",
                      f"    let mut records: Vec<Record> = {rows(case['input'])};",
                      f"    sort_{suffix}(&mut records);",
                      f"    let expected: Vec<Record> = {rows(case['expected'])};",
                      "    assert_eq!(records, expected);", "}", ""]
    elif scenario == "S04":
        for index, case in enumerate([data["anchor"]] + data["regressions"]):
            lines += ["#[test]", f"fn frozen_shallow_merge_{index}() {{",
                      f"    let left = {rust_map(case['left'])};",
                      f"    let right = {rust_map(case['right'])};",
                      "    let before = (left.clone(), right.clone());",
                      f"    assert_eq!(merge_{suffix}(&left, &right), {rust_map(case['expected'])});",
                      "    assert_eq!((left, right), before);", "}", ""]
    else:
        b, r = data["max_bytes"], data["max_records"]
        for index, (text, expected) in enumerate([data["anchor"]] + data["regressions"]):
            expected = "vec![" + ", ".join(f"{rust_string(x)}.to_owned()" for x in expected) + "]"
            lines += ["#[test]", f"fn frozen_lines_{index}() {{",
                      f"    let expected: Vec<String> = {expected};",
                      f"    assert_eq!(parse_{suffix}({rust_string(text)}, {b}, {r}), Ok(expected));",
                      "}", ""]
        lines += ["#[test]", "fn frozen_bounds() {",
                  f"    assert!(parse_{suffix}(\"\", 0, 0).unwrap().is_empty());",
                  f"    assert_eq!(parse_{suffix}(\"x\", 0, 1), Err(ParseError::TooManyBytes));",
                  f"    assert_eq!(parse_{suffix}(\"x\", 1, 0), Err(ParseError::TooManyRecords));",
                  f"    let at_bytes = \"x\".repeat({b});",
                  f"    assert_eq!(parse_{suffix}(&at_bytes, {b}, 1), Ok(vec![at_bytes.clone()]));",
                  f"    assert_eq!(parse_{suffix}(&(at_bytes + \"x\"), {b}, 1), Err(ParseError::TooManyBytes));",
                  f"    let at_records = vec![\"x\"; {r}].join(\"\\n\");",
                  f"    assert_eq!(parse_{suffix}(&at_records, {b}, {r}).unwrap().len(), {r});",
                  f"    assert_eq!(parse_{suffix}(&(at_records + \"\\nx\"), {b}, {r}), Err(ParseError::TooManyRecords));",
                  f"    assert_eq!(parse_{suffix}(\"é\\n\", 3, 1), Ok(vec![\"é\".into()]));",
                  f"    assert_eq!(parse_{suffix}(\"é\\n\", 2, 1), Err(ParseError::TooManyBytes));",
                  f"    assert_eq!(parse_{suffix}(\"x\\r\\n\", 3, 1), Ok(vec![\"x\\r\".into()]));",
                  "}", ""]
    return "\n".join(lines).rstrip() + "\n"


def tool_definitions(paths):
    def function(name, description, properties, required):
        return {"type": "function", "function": {
            "name": name, "description": description, "parameters": {
                "type": "object", "properties": properties, "required": required,
                "additionalProperties": False}}}
    return [
        function("read_file", "Read one allowlisted synthetic project file.",
                 {"path": {"type": "string", "enum": paths}}, ["path"]),
        function("replace_text", "Replace exactly one literal occurrence in src/lib.rs.",
                 {"path": {"type": "string", "enum": ["src/lib.rs"]},
                  "old_text": {"type": "string", "minLength": 1, "maxLength": 16384},
                  "new_text": {"type": "string", "maxLength": 16384}},
                 ["path", "old_text", "new_text"]),
        function("run_tests", "Run the fixed, immutable regression suite; no command arguments.",
                 {}, []),
    ]


TASKS = {
    "S01": "Correct integer addition for all i32 inputs whose sum is representable. "
           "Keep the function signature. The regression suite includes an exhaustive small domain.",
    "S02": "Repair ASCII slug normalization: lowercase ASCII letters, retain ASCII digits, "
           "collapse each run of non-ASCII-alphanumeric bytes to one hyphen between tokens, "
           "and trim edge separators. A slug can be empty.",
    "S03": "Correct ascending record sorting by k. Keep equal-key input order stable "
           "and preserve every complete record, including id and payload.",
    "S04": "Repair shallow JSON-value config merge. Every right-hand value takes priority, "
           "including false, zero, empty string, null, empty arrays and objects. "
           "Keep non-overridden left keys and do not mutate either input. "
           "Value represents JSON values; no JSON text codec is needed.",
    "S05": "Repair the bounded text parser. Split on LF, ignore empty lines, preserve all "
           "nonempty text exactly, and handle both trailing LF and no trailing LF. "
           "max_bytes counts UTF-8 bytes; max_records counts nonempty lines. "
           "Limits are inclusive; exceeding either returns its existing error. "
           "A CR is ordinary preserved text.",
}


def render():
    assets = {}
    entries = []

    def put(path, data):
        if isinstance(data, str):
            data = data.encode()
        assets[path] = data
        return {"path": path, "sha256": digest(data)}

    for scenario in TASKS:
        for variant in "ABCD":
            identity = f"{scenario}-{variant}"
            prefix = f"fixtures/{identity}"
            project = f"{prefix}/project"
            data = fixtures(scenario, variant)
            name = f"fixture_{scenario.lower()}_{variant.lower()}"
            cargo = (f'[package]\nname = "{name}"\nversion = "0.1.0"\n'
                     'edition = "2021"\nrust-version = "1.88"\n\n[workspace]\n')
            lock = (f'version = 4\n\n[[package]]\nname = "{name}"\nversion = "0.1.0"\n')
            files = {"Cargo.toml": cargo, "Cargo.lock": lock,
                     "src/lib.rs": source(scenario, variant),
                     "tests/regression.rs": regression(scenario, variant, data),
                     "fixtures/input.json": json_bytes(data)}
            workspace_files = {}
            for path, content in files.items():
                workspace_files[path] = put(f"{project}/{path}", content)
            tools = put(f"{prefix}/tools.json", json_bytes(tool_definitions(sorted(files))))
            prompt = (
                f"Synthetic Rust repair {identity}.\n\n{TASKS[scenario]}\n\n"
                f"Read fixtures/input.json and src/lib.rs using read_file. Repair "
                f"src/lib.rs using replace_text, then call run_tests. Only src/lib.rs "
                f"may change; all tests and fixtures are immutable. Use at least "
                f"three separate tool-call/result rounds before your final answer: "
                f"read, patch, test, in that order. Several calls in one assistant "
                f"turn count as one round. Do not claim success unless run_tests "
                f"passes after the last edit. Finish with a brief accurate summary "
                f"of the repair and test result. Tools cannot access other paths, "
                f"run arbitrary commands, or use the network.\n"
            )
            prompt_ref = put(f"{prefix}/prompt.txt", prompt)
            reference = source(scenario, variant, correct=True)
            oracle_prefix = f"oracles/{identity}"
            reference_ref = put(f"{oracle_prefix}/reference.rs", reference)
            patch = "".join(difflib.unified_diff(files["src/lib.rs"].splitlines(True),
                                               reference.splitlines(True),
                                               fromfile="a/src/lib.rs", tofile="b/src/lib.rs"))
            patch_ref = put(f"{oracle_prefix}/expected.patch", patch)
            expected = put(f"{oracle_prefix}/expected.json", json_bytes({
                "workflow": identity, "fixtures": data,
                "baseline": "regression_assertion_failure",
                "reference": "all_regressions_pass",
                "comparison": "behavioral_tests_not_patch_equality",
                "minimum_tool_result_rounds": 3,
                "final": "accurate_repair_and_post_edit_test_summary",
            }))
            entries.append({
                "id": identity, "scenario": scenario, "variant": variant,
                "slice": variant == "A" and scenario in ("S01", "S02", "S03"),
                "workspace_files": workspace_files, "prompt": prompt_ref, "tools": tools,
                "oracle": {"reference": reference_ref, "patch": patch_ref, "expected": expected},
                "permitted_read_paths": sorted(files), "permitted_write_paths": ["src/lib.rs"],
                "tool_choice": "auto", "seed": None, "seed_status": "unavailable_offline",
                "minimum_tool_result_rounds": 3,
                "required_order": ["read_file", "replace_text", "run_tests", "final"],
                "test_argv": ["cargo", "test", "--offline", "--locked", "--quiet"],
                "test_timeout_seconds": 30,
                "expected_test_count": files["tests/regression.rs"].count("#[test]"),
            })
    integrations = [
        {
            "id": "I01-compaction",
            "workflow": "S01-A",
            "stimulus": {"point": "after_read_before_patch", "action": "force_compaction",
                         "history_marker": "synthetic-compaction-amber"},
            "expected": {"continuation_passes_workflow_oracle": True,
                         "compaction_requests_use_approved_route": True,
                         "plaintext_sink_canary_count": 0, "malformed_released_calls": 0},
        },
        {
            "id": "I02-auxiliary",
            "workflow": "S02-A",
            "stimulus": {"point": "after_read_before_patch", "action": "supported_auxiliary_request",
                         "history_marker": "synthetic-auxiliary-birch"},
            "expected": {"continuation_passes_workflow_oracle": True,
                         "all_conversation_bearing_requests_use_approved_route": True,
                         "plaintext_sink_canary_count": 0, "malformed_released_calls": 0},
        },
        {
            "id": "I03-cancel",
            "workflow": "S03-A",
            "stimulus": {"point": "buffered_generation_before_release", "action": "cancel",
                         "deadline_ms": 1000, "history_marker": "synthetic-cancel-copper"},
            "expected": {"content_releases": 0, "tool_releases": 0, "additional_inference_sends": 0,
                         "local_resources_released_within_ms": 1000,
                         "remote_stop_and_billing": "unknown"},
        },
        {
            "id": "I04-timeout",
            "workflow": "S05-A",
            "stimulus": {"point": "buffered_generation_before_release", "action": "expire_timeout",
                         "timeout_ms": 100, "history_marker": "synthetic-timeout-dogwood"},
            "expected": {"content_releases": 0, "tool_releases": 0, "additional_inference_sends": 0,
                         "automatic_retries": 0, "remote_stop_and_billing": "unknown"},
        },
    ]
    integration_refs = [put(f"integrations/{case['id']}.json", json_bytes(case)) for case in integrations]
    manifest = {
        "suite": VERSION, "specification": "docs/design/verification.md#preregistered-synthetic-workflow-suite",
        "provenance": {"kind": "synthetic", "license": "AGPL-3.0-or-later",
                       "external_data": False, "candidate_model_outputs_used": False,
                       "oracle_derivation": "Frozen literal tables; signed-unit-step addition oracle."},
        "rust_version": "1.88.0", "workflow_count": 20,
        "slice": ["S01-A", "S02-A", "S03-A"],
        "workflows": entries, "integration_subchecks": integration_refs,
        "integration_status": "preregistered_not_executed",
        "model_evaluation_status": "not_run",
        "runner_scope": "trusted_committed_baselines_and_references_only",
        "isolation": "temporary_directories_and_environment_allowlist_not_a_sandbox",
    }
    assets["manifest.json"] = json_bytes(manifest)
    return assets


if __name__ == "__main__":
    for relative, content in render().items():
        destination = ROOT / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(content)
