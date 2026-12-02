//! Exercise the production supervisor/client using immutable packaged workers.

use std::sync::atomic::AtomicBool;
use teeport_schema::{JsonLimits, SchemaLimits, SchemaWorker};

fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let launcher = arguments.next().expect("fixed launcher").into();
    let worker = arguments.next().expect("fixed worker").into();
    assert!(arguments.next().is_none());
    let worker = SchemaWorker::new(launcher, worker).expect("immutable worker paths");
    let schema = worker
        .prepare(
            br#"{"type":"object","properties":{"x":{"type":"number","multipleOf":0.1}},
        "required":["x"],"additionalProperties":false}"#,
            SchemaLimits::default(),
        )
        .unwrap();
    assert!(schema
        .is_valid(br#"{"x":-0.3}"#, JsonLimits::argument())
        .unwrap());
    assert!(!schema
        .is_valid(br#"{"x":0.25}"#, JsonLimits::argument())
        .unwrap());
    assert!(schema
        .is_valid(br#"{"x":1.00000000000000000001}"#, JsonLimits::argument())
        .is_err());
    assert!(schema
        .is_valid(
            br#"{"x":{"$serde_json::private::Number":"0"}}"#,
            JsonLimits::argument()
        )
        .is_ok_and(|v| !v));
    assert!(worker
        .prepare(
            br#"{"type":"object","pattern":"x"}"#,
            SchemaLimits::default()
        )
        .is_err());
    let cancelled = AtomicBool::new(true);
    assert!(schema
        .is_valid_cancellable(br#"{"x":0.3}"#, JsonLimits::argument(), &cancelled)
        .is_err());
    assert!(worker
        .prepare_cancellable(br#"{"type":"object"}"#, SchemaLimits::default(), &cancelled)
        .is_err());
    println!("supervised cold schema compilation and validation passed");
}
