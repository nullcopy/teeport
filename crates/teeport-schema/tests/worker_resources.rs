use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn worker(frame: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_teeport-schema-worker"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(frame).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("schema worker exceeded qualification deadline");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}

fn framed(schema: &str, argument: &str, steps: u32) -> Vec<u8> {
    let mut payload = vec![1];
    payload.extend_from_slice(&steps.to_be_bytes());
    payload.extend_from_slice(&(schema.len() as u32).to_be_bytes());
    payload.extend_from_slice(schema.as_bytes());
    payload.extend_from_slice(argument.as_bytes());
    let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    frame
}

fn valid(schema: &str, argument: &str, expected: bool) -> (u64, u64) {
    let output = worker(&framed(schema, argument, 100000));
    assert!(output.status.success(), "worker status: {}", output.status);
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout.len(), 22);
    assert_eq!(&output.stdout[..4], &18u32.to_be_bytes());
    assert_eq!(output.stdout[4], 1);
    assert_eq!(output.stdout[5], u8::from(expected));
    let bytes = u64::from_be_bytes(output.stdout[6..14].try_into().unwrap());
    let micros = u64::from_be_bytes(output.stdout[14..22].try_into().unwrap());
    assert!(bytes > 0 && bytes <= 64 * 1024 * 1024);
    assert!(micros < 2_000_000);
    (bytes, micros)
}

#[test]
fn cold_meta_schema_and_first_use_optimization_run_under_hard_limits() {
    let mut cases = vec![
        (r#"{"type":"object"}"#.to_owned(), "{}".to_owned(), true),
        (
            r#"{"type":"object","properties":{"x":{"multipleOf":0.1}}}"#.to_owned(),
            r#"{"x":-0.3}"#.to_owned(),
            true,
        ),
        (
            r#"{"type":"object","properties":{"x":{"uniqueItems":true}}}"#.to_owned(),
            r#"{"x":[1,1.0]}"#.to_owned(),
            false,
        ),
    ];
    // Each separate process exercises cold built-in meta-schema initialization.
    for branch in ["true", "false", "{}"] {
        cases.push((
            format!(
                r#"{{"type":"object","anyOf":[{}]}}"#,
                vec![branch; 128].join(",")
            ),
            "{}".to_owned(),
            branch != "false",
        ));
    }
    let definitions: Vec<_> = (0..500).map(|i| format!(r#""d{i}":{{}}"#)).collect();
    cases.push((
        format!(
            r#"{{"type":"object","$defs":{{{}}}}}"#,
            definitions.join(",")
        ),
        "{}".to_owned(),
        true,
    ));
    // Long common pointer prefixes must not be stored once per descendant.
    // The input remains below 64 KiB and 1024 physical values.
    let mut nested = format!(
        r#"{{"$defs":{{{}}}}}"#,
        (0..500)
            .map(|i| format!(r#""d{i}":true"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let name = "/".repeat(8192);
    for _ in 0..7 {
        nested = format!(r#"{{"properties":{{"{name}":{nested}}}}}"#);
    }
    let long_prefix_schema = format!(r#"{{"type":"object","allOf":[{nested}]}}"#);
    assert!(long_prefix_schema.len() < 65536);
    cases.push((long_prefix_schema, "{}".to_owned(), true));
    // Distinct long common-prefix names exercise linear name insertion and
    // hashing; required-name overflow causes the optimization's fallback path.
    for names in [8, 64, 70] {
        let branches: Vec<_> = (0..names)
            .map(|i| {
                let name = format!("{}_{i}", "n".repeat(100));
                format!(r#"{{"properties":{{"{name}":true}},"required":["{name}"]}}"#)
            })
            .collect();
        let instance: Vec<_> = (0..names)
            .map(|i| format!(r#""{}_{i}":0"#, "n".repeat(100)))
            .collect();
        cases.push((
            format!(r#"{{"type":"object","allOf":[{}]}}"#, branches.join(",")),
            format!("{{{}}}", instance.join(",")),
            true,
        ));
    }
    // Local pointer targets, same-draft nested $schema, annotation objects and
    // original number spellings traverse registry/meta-validation paths.
    cases.push((
        r##"{"type":"object","properties":{"x":{"$ref":"#/$defs/n"}},
       "$defs":{"n":{"$schema":"https://json-schema.org/draft/2020-12/schema",
                    "type":"number","minimum":0}},
       "default":{"$schema":"not-an-applied-schema","nested":{"a":[1,2,3]}}}"##
            .to_owned(),
        r#"{"x":1.0}"#.to_owned(),
        true,
    ));
    let mut definitions = r#""d0":{"minProperties":0}"#.to_owned();
    for level in 1..12 {
        definitions.push_str(&format!(
            r##","d{level}":{{"allOf":[{{"$ref":"#/$defs/d{}"}},{{"$ref":"#/$defs/d{}"}}]}}"##,
            level - 1,
            level - 1
        ));
    }
    cases.push((
        format!(r##"{{"type":"object","$ref":"#/$defs/d11","$defs":{{{definitions}}}}}"##),
        "{}".to_owned(),
        true,
    ));
    let mut deep = r#"{"type":"integer"}"#.to_owned();
    for _ in 0..24 {
        deep = format!(r#"{{"not":{deep}}}"#);
    }
    cases.push((
        format!(r#"{{"type":"object","properties":{{"x":{deep}}}}}"#),
        r#"{"x":0}"#.to_owned(),
        true,
    ));
    let values: Vec<_> = (0..128).map(|i| format!("[{i},{i},{i}]")).collect();
    cases.push((
        format!(
            r#"{{"type":"object","properties":{{"x":{{"enum":[{}]}}}}}}"#,
            values.join(",")
        ),
        r#"{"x":[127,127,127]}"#.to_owned(),
        true,
    ));
    let mut max_bytes = 0;
    let mut max_micros = 0;
    for (schema, argument, expected) in cases {
        let (bytes, micros) = valid(&schema, &argument, expected);
        max_bytes = max_bytes.max(bytes);
        max_micros = max_micros.max(micros);
    }
    println!("cold corpus maximum: {max_bytes} cumulative allocated bytes; {max_micros} CPU microseconds");
}

#[test]
fn malformed_frames_and_preflight_failures_never_return_success_bytes() {
    let normal = framed(r#"{"type":"object"}"#, "{}", 100000);
    let mut trailing = normal.clone();
    trailing.push(0);
    for frame in [
        Vec::new(),
        vec![0, 0, 0],
        (131082u32).to_be_bytes().to_vec(),
        normal[..normal.len() - 1].to_vec(),
        trailing,
        framed(r#"{"type":"object","anyOf":[true,true]}"#, "{}", 2),
        framed(r#"{"type":"object","pattern":"x"}"#, "{}", 100000),
        framed(
            r#"{"type":"object"}"#,
            r#"{"x":1.00000000000000000001}"#,
            100000,
        ),
        framed(
            r##"{"type":"object","$ref":"https://invalid.test/a"}"##,
            "{}",
            100000,
        ),
    ] {
        let output = worker(&frame);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn compile_only_is_not_a_validation_or_admission_result() {
    valid(r#"{"type":"object","required":["x"]}"#, "", true);
    valid(r#"{"type":"object","required":["x"]}"#, "{}", false);
}

#[test]
fn worker_rejects_configuration_arguments_without_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_teeport-schema-worker"))
        .arg("--disable-limits")
        .env_clear()
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}
