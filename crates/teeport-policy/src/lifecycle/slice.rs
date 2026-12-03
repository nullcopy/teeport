//! Offline integration oracle. Authorization is exclusively the parent module's
//! synthetic fixture scaffolding, never authenticated CPU/GPU/serving evidence.
//! No listener, socket, real credential, model execution or service is present.

use super::{
    tests::{admit, boundary, context, context_changes, floor, seconds},
    AdmittedRoute, Boundary, Cancellation, Context, InFlightLease,
};
use serde_json::{json, Value};
use teeport_api::{encode_completion, PreparedResponse};
use teeport_codec::{ProtectedTranscript, ValidatedRequest, SYSTEM_INSTRUCTION};
use teeport_crypto::{open_field, seal_field, EnvelopeSet, FieldLimits, ReplyKey};
use teeport_provider::{
    prepare, Limits, PendingGeneration, PreparedLegacyRequest, ReasoningChannel,
};
use teeport_schema::SchemaWorker;

#[derive(Debug, Eq, PartialEq)]
enum Failure {
    Policy(crate::Error),
    Provider(teeport_provider::Error),
    Transport,
    Encoding,
}

struct SealedFixture {
    admitted: AdmittedRoute,
    pending: PendingGeneration,
}
struct InFlightFixture {
    lease: InFlightLease,
    pending: PendingGeneration,
    response: FixtureResponse,
}
struct BufferedFixture {
    lease: InFlightLease,
    response: PreparedResponse,
}

impl SealedFixture {
    // No caller key/model/protocol override exists at the seal boundary.
    fn seal(admitted: AdmittedRoute, transcript: ProtectedTranscript) -> Result<Self, Failure> {
        assert_eq!(admitted.context.protocol, "venice-legacy");
        let pending = prepare(
            transcript,
            &admitted.context.key,
            &admitted.context.model,
            Limits::default(),
            ReasoningChannel::Disabled,
        )
        .map_err(Failure::Provider)?;
        Ok(Self { admitted, pending })
    }

    fn dispatch(
        self,
        current: &Boundary<'_>,
        transport: &mut FixtureTransport<'_>,
    ) -> Result<InFlightFixture, Failure> {
        // Recheck after sealing, immediately before the one counted fake send.
        let lease = self
            .admitted
            .dispatch(current, seconds(180))
            .map_err(Failure::Policy)?;
        let response = transport.send(self.pending.request())?;
        Ok(InFlightFixture {
            lease,
            pending: self.pending,
            response,
        })
    }
}

impl InFlightFixture {
    fn validate(mut self, stream: bool, fragment: usize) -> Result<BufferedFixture, Failure> {
        if self.response.status != 200 || self.response.mime != "text/event-stream" {
            return Err(Failure::Transport);
        }
        let mut parser = self.pending.response_parser().map_err(Failure::Provider)?;
        for frame in self.response.bytes.chunks(fragment) {
            parser.feed(frame).map_err(Failure::Provider)?;
        }
        // A terminal SSE marker cannot stand in for clean actual HTTP EOF.
        if !self.response.clean_eof {
            return Err(Failure::Transport);
        }
        let complete = parser.finish().map_err(Failure::Provider)?;
        let validated = self.pending.complete(complete).map_err(Failure::Provider)?;
        let response = encode_completion(&validated, stream, false, &Limits::default())
            .map_err(|_| Failure::Encoding)?;
        Ok(BufferedFixture {
            lease: self.lease,
            response,
        })
    }
}
impl BufferedFixture {
    fn release(
        self,
        current: &Boundary<'_>,
        transport: &mut FixtureTransport<'_>,
    ) -> Result<PreparedResponse, Failure> {
        self.lease.release(current).map_err(Failure::Policy)?;
        // This is the only fixture-local output handoff.
        transport.releases += 1;
        Ok(self.response)
    }
}

#[derive(Clone, Copy)]
enum ResponseCase {
    Text,
    Tool,
    AmbiguousSend,
    WrongStatus,
    WrongMime,
    Truncated,
    InterruptedAfterDone,
    Trailing,
    WrongModel,
    Plaintext,
    WrongReplyKey,
    BadSecondCiphertext,
    InvalidCodec,
    InvalidArguments,
}
struct FixtureResponse {
    status: u16,
    mime: &'static str,
    clean_eof: bool,
    bytes: Vec<u8>,
}
struct FixtureTransport<'a> {
    recipient: &'a ReplyKey,
    context: &'a Context,
    response: ResponseCase,
    sends: usize,
    releases: usize,
}
impl FixtureTransport<'_> {
    fn send(&mut self, request: &PreparedLegacyRequest) -> Result<FixtureResponse, Failure> {
        self.sends += 1;
        assert_eq!(self.sends, 1, "no inference reexecution");
        assert_eq!(request.method(), "POST");
        assert_eq!(request.path(), "/chat/completions");
        assert!(request.headers().unauthenticated_recipient() == &self.context.key);
        assert!(self.recipient.public_key() == self.context.key);
        let body: Value = serde_json::from_slice(request.body().as_bytes()).unwrap();
        assert_eq!(body["model"], self.context.model);
        let limits = FieldLimits::new(2 * 1024 * 1024).unwrap();
        let mut seen = EnvelopeSet::new(2).unwrap();
        let system = open_field(
            self.recipient,
            body["messages"][0]["content"].as_str().unwrap(),
            limits,
            &mut seen,
        )
        .unwrap();
        assert_eq!(system.plaintext(), SYSTEM_INSTRUCTION);
        let user = open_field(
            self.recipient,
            body["messages"][1]["content"].as_str().unwrap(),
            limits,
            &mut seen,
        )
        .unwrap();
        assert!(user.plaintext().contains("request_canary"));
        assert!(!std::str::from_utf8(request.body().as_bytes())
            .unwrap()
            .contains("request_canary"));
        if matches!(self.response, ResponseCase::AmbiguousSend) {
            return Err(Failure::Transport);
        }

        let output = match self.response {
            ResponseCase::Tool => r#"{"kind":"call","name":"lookup","arguments":{"id":7}}"#,
            ResponseCase::InvalidArguments => {
                r#"{"kind":"call","name":"lookup","arguments":{"id":"wrong_type"}}"#
            }
            ResponseCase::InvalidCodec => r#"{"kind":"unchecked","text":"response_canary"}"#,
            _ => r#"{"kind":"text","text":"response_canary 🦀"}"#,
        };
        let reply = request.headers().reply_public_key();
        let content = match self.response {
            ResponseCase::Plaintext => output.to_owned(),
            ResponseCase::WrongReplyKey => {
                seal_field(&ReplyKey::generate().unwrap().public_key(), output, limits).unwrap()
            }
            _ => seal_field(reply, output, limits).unwrap(),
        };
        let model = if matches!(self.response, ResponseCase::WrongModel) {
            "substituted-model"
        } else {
            &self.context.model
        };
        let mut bytes = if matches!(self.response, ResponseCase::BadSecondCiphertext) {
            let first = json!({"model":model,"choices":[{"index":0,"delta":{"content":content}}]});
            let last = json!({"model":model,"choices":[{"index":0,"delta":{"content":"00"},"finish_reason":"stop"}]});
            format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n").into_bytes()
        } else {
            let event = json!({"model":model,"choices":[{"index":0,"delta":{"content":content},"finish_reason":"stop"}]});
            format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes()
        };
        match self.response {
            ResponseCase::Truncated => bytes.truncate(bytes.len() - 14),
            ResponseCase::Trailing => bytes.extend_from_slice(b"data: [DONE]\n\n"),
            _ => {}
        }
        Ok(FixtureResponse {
            status: if matches!(self.response, ResponseCase::WrongStatus) {
                503
            } else {
                200
            },
            mime: if matches!(self.response, ResponseCase::WrongMime) {
                "application/json"
            } else {
                "text/event-stream"
            },
            clean_eof: !matches!(self.response, ResponseCase::InterruptedAfterDone),
            bytes,
        })
    }
}

fn worker() -> SchemaWorker {
    SchemaWorker::new(
        std::env::var_os("TEEPORT_TEST_SCHEMA_LAUNCHER")
            .expect("immutable launcher")
            .into(),
        std::env::var_os("TEEPORT_TEST_SCHEMA_WORKER")
            .expect("immutable worker")
            .into(),
    )
    .expect("reviewed immutable schema artifacts")
}
fn transcript(worker: &SchemaWorker, tool: bool) -> ProtectedTranscript {
    let mut request = json!({
        "model":"local-alias","max_tokens":128,
        "messages":[{"role":"user","content":"request_canary"}]
    });
    if tool {
        request["messages"] = json!([
            {"role":"user","content":"request_canary"},
            {"role":"assistant","content":null,"tool_calls":[
                {"id":"history","type":"function","function":{"name":"lookup","arguments":"{\"id\":6}"}}
            ]},
            {"role":"tool","tool_call_id":"history","content":"historical_result_canary"}
        ]);
        request["tools"] = json!([{"type":"function","function":{
            "name":"lookup","parameters":{"type":"object","properties":{"id":{"type":"integer"}},"required":["id"],"additionalProperties":false}
        }}]);
        request["tool_choice"] = json!("required");
    }
    ValidatedRequest::parse(&serde_json::to_vec(&request).unwrap(), Limits::default())
        .unwrap()
        .prepare(worker)
        .unwrap()
}
fn fixture_context(recipient: &ReplyKey) -> Context {
    let mut c = context();
    c.key = recipient.public_key();
    c
}
fn transport<'a>(
    recipient: &'a ReplyKey,
    c: &'a Context,
    response: ResponseCase,
) -> FixtureTransport<'a> {
    FixtureTransport {
        recipient,
        context: c,
        response,
        sends: 0,
        releases: 0,
    }
}
fn sealed(worker: &SchemaWorker, c: &Context, tool: bool, expiry: u64) -> SealedFixture {
    SealedFixture::seal(admit(c, expiry, 180), transcript(worker, tool)).unwrap()
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn real_crypto_codec_and_encoder_release_only_after_fixture_lease_check() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let c = fixture_context(&recipient);
    let f = floor(&c);
    for tool in [false, true] {
        for stream in [false, true] {
            for fragment in [1, 7, 4096] {
                let response = if tool {
                    ResponseCase::Tool
                } else {
                    ResponseCase::Text
                };
                let mut t = transport(&recipient, &c, response);
                let buffered = sealed(&worker, &c, tool, 1400)
                    .dispatch(&boundary(&c, &f, 20), &mut t)
                    .unwrap()
                    .validate(stream, fragment)
                    .unwrap();
                assert_eq!((t.sends, t.releases), (1, 0));
                let output = buffered.release(&boundary(&c, &f, 179), &mut t).unwrap();
                assert_eq!((t.sends, t.releases), (1, 1));
                let body = std::str::from_utf8(output.body().as_bytes()).unwrap();
                assert!(body.contains(if tool {
                    "tool_calls"
                } else {
                    "response_canary"
                }));
                if stream {
                    assert!(body.ends_with("data: [DONE]\n\n"));
                } else {
                    let json: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(json["model"], "local-alias");
                    if tool {
                        assert_eq!(
                            json["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
                            r#"{"id":7}"#
                        );
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn every_tuple_substitution_after_sealing_has_zero_sends() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let c = fixture_context(&recipient);
    let f = floor(&c);
    for changed in context_changes(&c) {
        let prepared = sealed(&worker, &c, false, 1400);
        let mut t = transport(&recipient, &c, ResponseCase::Text);
        assert!(matches!(
            prepared.dispatch(&boundary(&changed, &f, 20), &mut t),
            Err(Failure::Policy(crate::Error::ContextMismatch))
        ));
        assert_eq!((t.sends, t.releases), (0, 0));
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn actual_dispatch_rechecks_floor_clock_cancellation_and_full_lease() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let c = fixture_context(&recipient);
    let f = floor(&c);
    let rotated = teeport_foundation::policy::PolicyFloorRecord::new(2, c.policy).unwrap();
    for change in 0..7 {
        let prepared = sealed(&worker, &c, false, if change == 6 { 1180 } else { 1400 });
        let mut b = boundary(&c, &f, 20);
        match change {
            0 => b.floor = &rotated,
            1 => b.cancellation = Cancellation::Cancelled,
            2 => b.cancellation = Cancellation::Revoked,
            3 => b.sample.kernel.flags = 0x40,
            4 => b = boundary(&c, &f, 60),
            5 => b.sample.kernel.maxerror_micros = 30_000_001,
            _ => {}
        }
        let mut t = transport(&recipient, &c, ResponseCase::Text);
        assert!(matches!(
            prepared.dispatch(&b, &mut t),
            Err(Failure::Policy(_))
        ));
        assert_eq!((t.sends, t.releases), (0, 0));
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn transport_crypto_and_codec_failures_release_nothing_and_never_retry() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let c = fixture_context(&recipient);
    let f = floor(&c);
    for response in [
        ResponseCase::AmbiguousSend,
        ResponseCase::WrongStatus,
        ResponseCase::WrongMime,
        ResponseCase::Truncated,
        ResponseCase::InterruptedAfterDone,
        ResponseCase::Trailing,
        ResponseCase::WrongModel,
        ResponseCase::Plaintext,
        ResponseCase::WrongReplyKey,
        ResponseCase::BadSecondCiphertext,
        ResponseCase::InvalidCodec,
        ResponseCase::InvalidArguments,
    ] {
        let tool = matches!(response, ResponseCase::InvalidArguments);
        let mut t = transport(&recipient, &c, response);
        let dispatched = sealed(&worker, &c, tool, 1400).dispatch(&boundary(&c, &f, 20), &mut t);
        if matches!(response, ResponseCase::AmbiguousSend) {
            assert!(matches!(dispatched, Err(Failure::Transport)));
        } else {
            assert!(dispatched.unwrap().validate(false, 1).is_err());
        }
        assert_eq!((t.sends, t.releases), (1, 0));
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn state_changes_after_complete_validation_suppress_entire_buffer() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let c = fixture_context(&recipient);
    let f = floor(&c);
    let rotated = teeport_foundation::policy::PolicyFloorRecord::new(2, c.policy).unwrap();
    let mut contexts = context_changes(&c);
    contexts.push(c.clone());
    for (index, changed) in contexts.iter().enumerate() {
        let mut t = transport(&recipient, &c, ResponseCase::Text);
        let buffered = sealed(&worker, &c, false, 1400)
            .dispatch(&boundary(&c, &f, 20), &mut t)
            .unwrap()
            .validate(false, 1)
            .unwrap();
        let mut b = boundary(changed, &f, 80);
        if index == contexts.len() - 1 {
            b.floor = &rotated;
        }
        assert!(matches!(
            buffered.release(&b, &mut t),
            Err(Failure::Policy(_))
        ));
        assert_eq!((t.sends, t.releases), (1, 0));
    }
    for change in 0..6 {
        let mut t = transport(&recipient, &c, ResponseCase::Tool);
        let buffered = sealed(&worker, &c, true, if change == 5 { 1181 } else { 1400 })
            .dispatch(&boundary(&c, &f, 20), &mut t)
            .unwrap()
            .validate(true, 1)
            .unwrap();
        let mut b = boundary(&c, &f, 80);
        match change {
            0 => b.cancellation = Cancellation::Cancelled,
            1 => b.cancellation = Cancellation::Revoked,
            2 => b.sample.kernel.flags = 0x40,
            3 => b = boundary(&c, &f, 180),
            4 => b.sample.kernel.maxerror_micros = 30_000_001,
            _ => {
                b = boundary(&c, &f, 179);
                b.sample.utc_before += seconds(2);
                b.sample.utc += seconds(2);
            }
        }
        assert!(matches!(
            buffered.release(&b, &mut t),
            Err(Failure::Policy(_))
        ));
        assert_eq!((t.sends, t.releases), (1, 0));
    }
}
