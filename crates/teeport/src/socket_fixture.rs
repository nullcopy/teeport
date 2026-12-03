//! Test-only actual-socket orchestration. No fabricated hardware-verifier object
//! is constructed. Synthetic route authorization exists only in this test build.
use crate::server::{Backend, Service};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use teeport_api::{Error, ModelAliases};
use teeport_codec::{ProtectedTranscript, ValidatedCompletion};
use teeport_crypto::{
    open_field, seal_field, CanonicalPublicKey, EnvelopeSet, FieldLimits, ReplyKey,
};
use teeport_foundation::{config::Config, limits::Limits};
use teeport_runtime::{RequestPermit, Runtime};
use teeport_schema::SchemaWorker;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u8,
    aliases: Vec<String>,
    generations: Vec<Generation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    alias: String,
    tool_round: usize,
    #[serde(default)]
    request_contains: Option<String>,
    output: Value,
}
struct State {
    plan: Plan,
    used: Mutex<Vec<bool>>,
    evidence: AtomicUsize,
    inference: AtomicUsize,
    released: AtomicUsize,
    done: Notify,
    scenario: Scenario,
    canary_leaks: AtomicUsize,
    native_tool_fields: AtomicUsize,
    credential_mismatches: AtomicUsize,
}
#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Happy,
    Plaintext,
    MalformedCipher,
    InvalidProtected,
}
impl Scenario {
    fn from_environment() -> Self {
        match std::env::var("TEEPORT_TEST_SCENARIO")
            .as_deref()
            .unwrap_or("happy")
        {
            "happy" => Self::Happy,
            "plaintext" => Self::Plaintext,
            "malformed-cipher" => Self::MalformedCipher,
            "invalid-protected" => Self::InvalidProtected,
            _ => panic!("unsupported synthetic fixture scenario"),
        }
    }
}
pub(crate) struct FixtureBackend {
    address: SocketAddr,
    state: Arc<State>,
}
impl FixtureBackend {
    pub fn failed_response(&self) {
        if self.state.scenario != Scenario::Happy {
            self.state.done.notify_one();
        }
    }
    pub fn released(&self) {
        if self.state.released.fetch_add(1, Ordering::AcqRel) + 1
            == self.state.plan.generations.len()
        {
            self.state.done.notify_one();
        }
    }
    pub async fn infer(
        &self,
        transcript: ProtectedTranscript,
        credential: teeport_api::Credential,
        permit: RequestPermit,
        limits: Limits,
    ) -> Result<(RequestPermit, ValidatedCompletion), Error> {
        let alias = transcript.model().to_owned();
        let token = credential.with_venice_credential(|b| zeroize::Zeroizing::new(b.to_vec()));
        let challenge = hex::encode(sha2::Sha256::digest(
            ReplyKey::generate()
                .map_err(|_| Error::InternalError)?
                .public_key()
                .as_bytes(),
        ));
        let evidence_path = format!("/tee/attestation?model={alias}&nonce={challenge}");
        let evidence = permit
            .run(exchange(
                self.address,
                "GET",
                &evidence_path,
                &[],
                &token,
                &[],
                65536,
            ))
            .await
            .map_err(crate::production::runtime_error)??;
        let evidence: Value =
            serde_json::from_slice(&evidence).map_err(|_| Error::AdmissionDenied)?;
        if evidence["synthetic_test_only"] != true
            || evidence["nonce"] != challenge
            || evidence["model"] != alias
        {
            return Err(Error::AdmissionDenied);
        }
        let key = CanonicalPublicKey::from_hex(
            evidence["signing_key"]
                .as_str()
                .ok_or(Error::AdmissionDenied)?,
        )
        .map_err(|_| Error::AdmissionDenied)?;
        let mut pending = teeport_provider::prepare(
            transcript,
            &key,
            &alias,
            limits.clone(),
            teeport_provider::ReasoningChannel::Disabled,
        )
        .map_err(|_| Error::InternalError)?;
        let bytes = permit
            .run(exchange(
                self.address,
                "POST",
                "/chat/completions",
                &pending.request().headers().fields(),
                &token,
                pending.request().body().as_bytes(),
                limits.upstream_bytes as usize,
            ))
            .await
            .map_err(crate::production::runtime_error)??;
        let mut parser = pending
            .response_parser()
            .map_err(|_| Error::InvalidCompletion)?;
        for piece in bytes.chunks(7) {
            parser.feed(piece).map_err(|_| Error::InvalidCompletion)?;
        }
        let complete = parser.finish().map_err(|_| Error::InvalidCompletion)?;
        let (permit, completion) = permit
            .blocking(move |_, cancelled| {
                pending
                    .complete_cancellable(complete, cancelled)
                    .map_err(|_| Error::InvalidCompletion)
            })
            .await
            .map_err(crate::production::runtime_error)?;
        Ok((permit, completion?))
    }
}
use sha2::Digest;

async fn exchange(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    token: &[u8],
    body: &[u8],
    max: usize,
) -> Result<Vec<u8>, Error> {
    let mut socket = TcpStream::connect(address)
        .await
        .map_err(|_| Error::UpstreamFailed)?;
    let mut head = zeroize::Zeroizing::new(format!("{method} {path} HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\nAuthorization: Bearer "));
    head.push_str(std::str::from_utf8(token).map_err(|_| Error::InvalidCredential)?);
    head.push_str("\r\n");
    for (name, value) in headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    socket
        .write_all(head.as_bytes())
        .await
        .map_err(|_| Error::UpstreamFailed)?;
    socket
        .write_all(body)
        .await
        .map_err(|_| Error::UpstreamFailed)?;
    let mut response = Vec::new();
    socket
        .take((max + 16385) as u64)
        .read_to_end(&mut response)
        .await
        .map_err(|_| Error::UpstreamFailed)?;
    let end = response
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .ok_or(Error::UpstreamFailed)?
        + 4;
    if end > 16384 || response.len() > max + end {
        return Err(Error::UpstreamFailed);
    }
    let head = std::str::from_utf8(&response[..end]).map_err(|_| Error::UpstreamFailed)?;
    if !head.starts_with("HTTP/1.1 200 ") {
        return Err(Error::UpstreamFailed);
    }
    let length = head
        .lines()
        .find_map(|s| s.strip_prefix("Content-Length: "))
        .and_then(|s| s.parse::<usize>().ok())
        .ok_or(Error::UpstreamFailed)?;
    if length != response.len() - end {
        return Err(Error::UpstreamFailed);
    }
    Ok(response[end..].to_vec())
}

async fn upstream(listener: TcpListener, key: ReplyKey, state: Arc<State>) {
    let field = FieldLimits::new(4_194_304).unwrap();
    loop {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut head = zeroize::Zeroizing::new(Vec::new());
        loop {
            let mut byte = [0u8; 1];
            assert_eq!(socket.read(&mut byte).await.unwrap(), 1);
            head.push(byte[0]);
            assert!(head.len() <= 16384);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let text = std::str::from_utf8(&head).unwrap();
        let credential_matches = text.lines().find_map(|s| s.strip_prefix("Authorization: "))
            == Some("Bearer TEEPORT_SYNTHETIC_CODING_KEY");
        if !credential_matches {
            state.credential_mismatches.fetch_add(1, Ordering::AcqRel);
        }
        assert!(credential_matches, "fixture credential confinement failure");
        let target = text.lines().next().unwrap().split(' ').nth(1).unwrap();
        let length = text
            .lines()
            .find_map(|s| s.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!(length <= 16_777_216);
        let mut body = zeroize::Zeroizing::new(vec![0; length]);
        socket.read_exact(&mut body).await.unwrap();
        let (mime, result) = if text.starts_with("GET ") {
            state.evidence.fetch_add(1, Ordering::AcqRel);
            let query = target.strip_prefix("/tee/attestation?model=").unwrap();
            let (model, nonce) = query.split_once("&nonce=").unwrap();
            ("application/json", serde_json::to_vec(&json!({
                "synthetic_test_only":true, "signing_key":key.public_key().to_hex(), "model":model,"nonce":nonce,
            })).unwrap())
        } else {
            assert!(text.starts_with("POST /chat/completions HTTP/1.1"));
            state.inference.fetch_add(1, Ordering::AcqRel);
            let canary_leaks = body
                .windows(b"TEEPORT_".len())
                .filter(|b| *b == b"TEEPORT_")
                .count();
            state.canary_leaks.fetch_add(canary_leaks, Ordering::AcqRel);
            assert_eq!(canary_leaks, 0, "plaintext canary in upstream request body");
            let request: Value = serde_json::from_slice(&body).unwrap();
            let native_fields = native_tool_fields(&request);
            state
                .native_tool_fields
                .fetch_add(native_fields, Ordering::AcqRel);
            assert_eq!(
                native_fields, 0,
                "native tool field in upstream request body"
            );
            let model = request["model"].as_str().unwrap();
            assert!(state.plan.aliases.iter().any(|a| a == model));
            assert_eq!(request["messages"].as_array().unwrap().len(), 2);
            let mut envelopes = EnvelopeSet::new(2).unwrap();
            let system = open_field(
                &key,
                request["messages"][0]["content"].as_str().unwrap(),
                field,
                &mut envelopes,
            )
            .unwrap();
            assert_eq!(system.plaintext(), teeport_codec::SYSTEM_INSTRUCTION);
            let transcript = open_field(
                &key,
                request["messages"][1]["content"].as_str().unwrap(),
                field,
                &mut envelopes,
            )
            .unwrap();
            let parsed: Value = serde_json::from_str(transcript.plaintext()).unwrap();
            let rounds = parsed["messages"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|m| m["role"] == "tool")
                .count();
            let matches = state
                .plan
                .generations
                .iter()
                .enumerate()
                .filter(|(index, g)| {
                    if state.scenario != Scenario::Happy {
                        *index == 0
                    } else {
                        g.alias == model
                            && g.tool_round == rounds
                            && g.request_contains
                                .as_ref()
                                .is_none_or(|s| transcript.plaintext().contains(s))
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(
                matches.len(),
                1,
                "fixture plan must select exactly one generation"
            );
            let (index, generation) = matches[0];
            {
                let mut used = state.used.lock().unwrap();
                assert!(!used[index], "unexpected inference reexecution");
                used[index] = true;
            }
            let reply = text
                .lines()
                .find_map(|s| s.strip_prefix("X-Venice-TEE-Client-Pub-Key: "))
                .unwrap();
            let recipient = text
                .lines()
                .find_map(|s| s.strip_prefix("X-Venice-TEE-Model-Pub-Key: "))
                .unwrap();
            assert_eq!(recipient, key.public_key().to_hex());
            let reply = CanonicalPublicKey::from_hex(reply).unwrap();
            let output = if state.scenario == Scenario::InvalidProtected {
                r#"{"kind":"call","name":"unapproved_fixture_tool","arguments":{}}"#.to_owned()
            } else {
                serde_json::to_string(&generation.output).unwrap()
            };
            let encrypted = if state.scenario == Scenario::Plaintext {
                "synthetic_unencrypted_reply".to_owned()
            } else {
                let mut encrypted = seal_field(&reply, &output, field).unwrap();
                if state.scenario == Scenario::MalformedCipher {
                    let last = encrypted.pop().unwrap();
                    encrypted.push(if last == '0' { '1' } else { '0' });
                }
                encrypted
            };
            let event = json!({"model":model,"choices":[{"index":0,"delta":{"content":encrypted},"finish_reason":"stop"}]});
            (
                "text/event-stream",
                format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes(),
            )
        };
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", result.len()).as_bytes()).await.unwrap();
        // Fragment at adversarial boundaries rather than relying on TCP writes
        // to preserve ciphertext or SSE event boundaries.
        for piece in result.chunks(11) {
            socket.write_all(piece).await.unwrap();
        }
        socket.shutdown().await.unwrap();
    }
}

fn schema() -> SchemaWorker {
    SchemaWorker::new(
        std::env::var_os("TEEPORT_TEST_SCHEMA_LAUNCHER")
            .expect("immutable schema launcher")
            .into(),
        std::env::var_os("TEEPORT_TEST_SCHEMA_WORKER")
            .expect("immutable schema worker")
            .into(),
    )
    .expect("qualified immutable schema worker")
}

async fn fixture(
    plan: Plan,
    port: u16,
) -> (
    Arc<Service>,
    Vec<TcpListener>,
    Arc<State>,
    tokio::task::JoinHandle<()>,
) {
    assert_eq!(plan.schema_version, 1);
    assert!(!plan.generations.is_empty() && plan.generations.len() <= 64);
    let aliases = ModelAliases::from_policy_eligible(plan.aliases.clone()).unwrap();
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = upstream_listener.local_addr().unwrap();
    let state = Arc::new(State {
        used: Mutex::new(vec![false; plan.generations.len()]),
        plan,
        evidence: AtomicUsize::new(0),
        inference: AtomicUsize::new(0),
        released: AtomicUsize::new(0),
        done: Notify::new(),
        scenario: Scenario::from_environment(),
        canary_leaks: AtomicUsize::new(0),
        native_tool_fields: AtomicUsize::new(0),
        credential_mismatches: AtomicUsize::new(0),
    });
    let task = tokio::spawn(upstream(
        upstream_listener,
        ReplyKey::generate().unwrap(),
        state.clone(),
    ));
    let mut toml = format!("schema_version=1\nlisten=[\"127.0.0.1:{port}\"]\npolicy_file=\"/etc/fixture-policy.json\"\npolicy_sha256=\"{}\"\n", "1".repeat(64));
    for alias in &state.plan.aliases {
        toml.push_str(&format!("[[routes]]\nalias=\"{alias}\"\nprotocol=\"venice-legacy\"\npolicy_route=\"{alias}\"\ncontext_tokens=32768\ninput_tokens=32768\noutput_tokens=8192\ntoken_estimator=\"utf8-bytes-v1\"\n"));
    }
    let config = Config::parse(toml.as_bytes()).unwrap();
    let runtime = Runtime::new(
        config.limits.clone(),
        config.memory_budget_bytes,
        config.memory_headroom_bytes,
    )
    .unwrap();
    let listeners = crate::server::bind_all(&config.listen).unwrap();
    let service = Arc::new(Service {
        config,
        runtime,
        aliases,
        schema: Some(schema()),
        backend: Backend::Fixture(FixtureBackend {
            address,
            state: state.clone(),
        }),
        ready: std::sync::atomic::AtomicBool::new(true),
    });
    (service, listeners, state, task)
}

/// External SDK harness starts this test executable with the exact test name,
/// waits for /readyz, sends only synthetic requests, and waits for this finite
/// plan to complete. This is not an authentic route-admission qualification.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "external SDK runtime-plumbing fixture; requires qualified immutable schema helpers and healthy time"]
async fn sdk_server() {
    let path = std::env::var_os("TEEPORT_SDK_PLAN_PATH")
        .or_else(|| std::env::var_os("TEEPORT_TEST_FIXTURE_PLAN"))
        .expect("synthetic SDK fixture plan");
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.len() <= 1_048_576);
    let plan = load_plan(&bytes);
    let (service, listeners, state, upstream) = fixture(plan, 8787).await;
    println!("teeport_fixture_ready:runtime_plumbing_only");
    crate::server::run(service, listeners, async {
        tokio::time::timeout(Duration::from_secs(180), async {
            tokio::select! {
                _ = state.done.notified() => (),
                _ = crate::server::shutdown_signal() => (),
            }
        })
        .await
        .expect("bounded SDK fixture completion");
    })
    .await
    .unwrap();
    upstream.abort();
    let expected = if state.scenario == Scenario::Happy {
        state.plan.generations.len()
    } else {
        1
    };
    assert_eq!(state.inference.load(Ordering::Acquire), expected);
    assert_eq!(state.evidence.load(Ordering::Acquire), expected);
    let released = if state.scenario == Scenario::Happy {
        expected
    } else {
        0
    };
    assert_eq!(state.released.load(Ordering::Acquire), released);
    if state.scenario == Scenario::Happy {
        assert!(state.used.lock().unwrap().iter().all(|b| *b));
    }
    let result = json!({"schema_version":1,"qualification":"runtime_plumbing_only",
        "inference_posts":expected,"evidence_gets":expected,"released":released,
        "canary_leaks":state.canary_leaks.load(Ordering::Acquire),
        "native_tool_fields":state.native_tool_fields.load(Ordering::Acquire),
        "credential_mismatches":state.credential_mismatches.load(Ordering::Acquire)});
    if let Some(path) = std::env::var_os("TEEPORT_SDK_RESULT_PATH") {
        std::fs::write(path, result.to_string()).unwrap();
    }
    println!("{result}");
}

fn native_tool_fields(value: &Value) -> usize {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(name, value)| {
                usize::from(
                    [
                        "tools",
                        "tool_calls",
                        "tool_choice",
                        "parallel_tool_calls",
                        "function_call",
                    ]
                    .contains(&name.as_str()),
                ) + native_tool_fields(value)
            })
            .sum(),
        Value::Array(values) => values.iter().map(native_tool_fields).sum(),
        _ => 0,
    }
}

fn load_plan(bytes: &[u8]) -> Plan {
    if let Ok(plan) = serde_json::from_slice::<Plan>(bytes) {
        return plan;
    }
    // Existing independently authored SDK coding-plan format. It remains test
    // data, never a production policy or workload approval.
    let plan: Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(plan["schema"], 1);
    assert_eq!(plan["synthetic"], true);
    let mut generations = Vec::new();
    for case in plan["cases"].as_array().unwrap() {
        let marker = case["prompt"].as_str().unwrap().to_owned();
        let rounds = case["rounds"].as_array().unwrap();
        for (index, round) in rounds.iter().enumerate() {
            generations.push(Generation {
                alias: "coding-main".into(),
                tool_round: index,
                request_contains: Some(marker.clone()),
                output: json!({"kind":"call","name":round["name"],"arguments":round["arguments"]}),
            });
        }
        generations.push(Generation {
            alias: "coding-main".into(),
            tool_round: rounds.len(),
            request_contains: Some(marker.clone()),
            output: json!({"kind":"text","text":case["final"]}),
        });
        generations.push(Generation {
            alias: "coding-title".into(),
            tool_round: 0,
            request_contains: Some(marker),
            output: json!({"kind":"text","text":case["title"]}),
        });
    }
    assert_eq!(
        plan["expected_posts"].as_u64().unwrap(),
        generations.len() as u64
    );
    Plan {
        schema_version: 1,
        aliases: vec!["coding-main".into(), "coding-title".into()],
        generations,
    }
}
