//! Offline source-derived schema checks. No tool executor or transport exists.
use serde_json::Value;
use teeport_schema::{preflight, Error, JsonLimits, SchemaLimits, SchemaWorker};

fn main() {
    let mut args = std::env::args_os().skip(1);
    let root = std::path::PathBuf::from(args.next().expect("fixture directory"));
    let worker = args.next().map(|launcher| {
        SchemaWorker::new(launcher.into(), args.next().expect("immutable worker").into())
            .expect("immutable worker paths")
    });
    assert!(args.next().is_none());
    let schemas: Value =
        serde_json::from_slice(&std::fs::read(root.join("schemas.json")).unwrap()).unwrap();
    let cases: Value =
        serde_json::from_slice(&std::fs::read(root.join("arguments.json")).unwrap()).unwrap();
    let mut accepted = 0;
    let mut rejected = 0;
    let mut assertions = 0;
    for (name, schema) in schemas.as_object().unwrap() {
        let bytes = serde_json::to_vec(schema).unwrap();
        let prepared = preflight(&bytes, SchemaLimits::default());
        if matches!(name.as_str(), "subagent" | "opencode_session_interrupt") {
            assert!(matches!(prepared, Err(Error::Schema)));
            if let Some(worker) = &worker {
                assert!(worker.prepare(&bytes, SchemaLimits::default()).is_err());
            }
            rejected += 1;
            assertions += 1;
            continue;
        }
        let prepared = prepared.expect("source schema must pass the real dialect preflight");
        let valid = serde_json::to_vec(&cases[name]["valid"]).unwrap();
        let invalid = serde_json::to_vec(&cases[name]["invalid"]).unwrap();
        prepared.check_instance(&valid, JsonLimits::argument()).unwrap();
        // This is only the lexical/domain/work gate, not schema evaluation.
        if let Some(worker) = &worker {
            let isolated = worker.prepare(&bytes, SchemaLimits::default()).unwrap();
            assert!(isolated.is_valid(&valid, JsonLimits::argument()).unwrap());
            assert!(!isolated.is_valid(&invalid, JsonLimits::argument()).unwrap());
            let mut extra = cases[name]["valid"].clone();
            extra.as_object_mut().unwrap().insert("unrecognized_canary".into(), true.into());
            assert!(!isolated
                .is_valid(&serde_json::to_vec(&extra).unwrap(), JsonLimits::argument())
                .unwrap());
            assertions += 3;
        }
        // An unsupported assertion must be rejected, not ignored or stripped.
        let mut mutated = schema.clone();
        mutated.as_object_mut().unwrap().insert("pattern".into(), "canary".into());
        assert!(matches!(
            preflight(&serde_json::to_vec(&mutated).unwrap(), SchemaLimits::default()),
            Err(Error::Schema)
        ));
        accepted += 1;
        assertions += 3;
    }
    assert_eq!((accepted, rejected), (13, 2));
    println!(
        "opencode schemas: accepted={accepted} incompatible={rejected} assertions={assertions} isolated={}",
        worker.is_some()
    );
}
