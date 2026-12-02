//! Actual contained worker diagnostics, not fresh route admission.
#![cfg(feature = "measured-boot")]

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::atomic::AtomicBool, time::Duration};
use teeport_helper::{Limits, Runner};

fn path(name: &str) -> PathBuf {
    std::env::var_os(name)
        .expect("immutable test artifact")
        .into()
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[test]
#[ignore = "requires immutable packaged attestation artifacts and Linux sandbox support"]
fn actual_runner_authenticates_bound_runtime_diagnostics_and_denies_invalid_work() {
    let launcher = path("TEEPORT_TEST_ATTESTATION_LAUNCHER");
    let worker = path("TEEPORT_TEST_ATTESTATION_WORKER");
    let config = path("TEEPORT_TEST_ATTESTATION_CONFIG");
    let launch_bytes = std::fs::read(&config).unwrap();
    let launch: Value = serde_json::from_slice(&launch_bytes).unwrap();
    let payload = std::fs::read(launch["config"]["path"].as_str().unwrap()).unwrap();
    let payload_json: Value = serde_json::from_slice(&payload).unwrap();
    let runner = Runner::new(
        launcher,
        worker.clone(),
        config,
        Limits {
            request_bytes: 8 * 1024 * 1024,
            reply_bytes: 1024 * 1024,
            time: Duration::from_secs(30),
        },
    )
    .unwrap();
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../fixtures/quote-report.json")).unwrap();
    let quote = include_bytes!("../fixtures/dstack_legacy_quote_exact");
    let request = json!({
        "version":1,
        "profile":"teeport-offline-tdx-v1",
        "operation":"cpu-runtime",
        "request_id":"11".repeat(32),
        "context_sha256":"22".repeat(32),
        "quote_hex":hex::encode(quote),
        "event_log":fixture["event_log"],
        "vm_config":fixture["vm_config"],
        "time":{
            "basis":"caller-healthy-utc-v1",
            "utc_lower":1771500000_u64,
            "utc_upper":1771500000_u64
        }
    });
    let bytes = serde_json::to_vec(&request).unwrap();
    let reply: Value = serde_json::from_slice(&runner.run(&bytes).unwrap()).unwrap();
    assert_eq!(reply["purpose"], "diagnostic-only");
    assert_eq!(reply["request_id"], request["request_id"]);
    assert_eq!(reply["context_sha256"], request["context_sha256"]);
    assert_eq!(reply["request_sha256"], sha(&bytes));
    assert_eq!(reply["launcher_config_sha256"], sha(&launch_bytes));
    assert_eq!(reply["configuration_sha256"], sha(&payload));
    assert_eq!(reply["worker_sha256"], sha(&std::fs::read(worker).unwrap()));
    assert_eq!(
        reply["collateral_sha256"],
        payload_json["collateral"]["sha256"]
    );
    assert_eq!(reply["quote_sha256"], sha(quote));
    assert_eq!(
        reply["event_log_sha256"],
        sha(request["event_log"].as_str().unwrap().as_bytes())
    );
    assert_eq!(
        reply["vm_config_sha256"],
        sha(request["vm_config"].as_str().unwrap().as_bytes())
    );
    assert_eq!(reply["finding"]["scope"], "cpu-runtime");
    assert_eq!(reply["finding"]["os_image"], "not-verified");
    assert_eq!(
        reply["finding"]["cpu"]["report_data"],
        fixture["report_data"]
    );
    assert_eq!(reply["finding"]["cpu"]["tcb_status"], "UpToDate");
    assert!(reply["not_appraised"]
        .as_array()
        .unwrap()
        .contains(&json!("admission")));
    assert!(reply.get("admission").is_none());

    let mut damaged = quote.to_vec();
    damaged[600] ^= 1;
    let mut invalid = request.clone();
    invalid["quote_hex"] = json!(hex::encode(damaged));
    assert!(runner.run(&serde_json::to_vec(&invalid).unwrap()).is_err());
    invalid = request;
    invalid["operation"] = json!("full-boot");
    assert!(runner.run(&serde_json::to_vec(&invalid).unwrap()).is_err());
    assert!(runner
        .run_cancellable(&bytes, &AtomicBool::new(true))
        .is_err());
}
