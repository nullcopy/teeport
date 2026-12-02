//! Validate unmodified SDK HTTP bodies through the actual Teeport codec.
use serde_json::Value;
use teeport_codec::{Limits, ValidatedRequest};
use teeport_schema::SchemaWorker;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let corpus = args.next().expect("request corpus");
    let worker = args.next().map(|launcher| {
        SchemaWorker::new(launcher.into(), args.next().expect("immutable worker").into())
            .expect("immutable worker")
    });
    assert!(args.next().is_none());
    let requests: Value =
        serde_json::from_slice(&std::fs::read(corpus).unwrap()).expect("synthetic corpus JSON");
    let mut accepted = 0;
    let mut rejected = 0;
    for request in requests.as_array().unwrap() {
        let phase = request["phase"].as_str().unwrap();
        let body = request["body_utf8"].as_str().unwrap().as_bytes();
        let parsed = ValidatedRequest::parse(body, Limits::default());
        if phase.starts_with("bad-") {
            assert!(parsed.is_err(), "incompatible source profile must reject");
            rejected += 1;
        } else {
            let request = parsed.expect("supported SDK request must parse without field changes");
            if let Some(worker) = &worker {
                request.prepare(worker).expect("actual schema worker preparation");
            }
            accepted += 1;
        }
    }
    assert_eq!(accepted, 42);
    assert_eq!(rejected, 5);
    println!("SDK codec bodies: accepted={accepted} incompatible={rejected} isolated={}", worker.is_some());
}
