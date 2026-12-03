//! One-shot admitted inference over the same bounded, pinned-address TLS engine.
use super::*;
use std::{
    io,
    pin::Pin,
    sync::Mutex,
    task::{Context as TaskContext, Poll},
};
use teeport_policy::{AdmittedRoute, ExecutionLease};
use teeport_provider::{CompletedGeneration, PendingGeneration};
use teeport_runtime::RequestPermit;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Authorize<'a, L> = Box<dyn FnOnce() -> Result<L, InferenceError> + Send + 'a>;
type Recheck<'a, L> = Box<dyn Fn(&L) -> Result<(), InferenceError> + Send + Sync + 'a>;
struct SendState<'a, L> {
    authorize: Option<Authorize<'a, L>>,
    lease: Option<L>,
    denied: Option<InferenceError>,
}
struct SendGate<'a, I, L> {
    inner: I,
    state: Arc<Mutex<SendState<'a, L>>>,
    recheck: Recheck<'a, L>,
}
impl<I, L> SendGate<'_, I, L> {
    fn check(&self, begin: bool) -> io::Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let result = if state.denied.is_some() {
            Err(InferenceError::Admission)
        } else {
            if begin && state.lease.is_none() {
                let authorize = state
                    .authorize
                    .take()
                    .ok_or(io::ErrorKind::PermissionDenied)?;
                match authorize() {
                    Ok(lease) => state.lease = Some(lease),
                    Err(error) => state.denied = Some(error),
                }
            }
            match (&state.lease, state.denied) {
                (_, Some(error)) => Err(error),
                (Some(lease), None) => (self.recheck)(lease),
                (None, None) => Ok(()),
            }
        };
        if let Err(error) = result {
            state.denied = Some(error);
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}
impl<I: AsyncRead + Unpin, L> AsyncRead for SendGate<'_, I, L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, output)
    }
}
impl<I: AsyncWrite + Unpin, L> AsyncWrite for SendGate<'_, I, L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !bytes.is_empty() {
            this.check(true)?;
        }
        Pin::new(&mut this.inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(false)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check(false)?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InferenceError {
    #[error("admission_denied")]
    Admission,
    #[error("upstream_authentication_failed")]
    Authentication,
    #[error("upstream_rate_limited")]
    RateLimited,
    #[error("upstream_failed")]
    Upstream,
    #[error("invalid_completion")]
    Invalid,
    #[error("response_too_large")]
    Limit,
    #[error("deadline_exceeded")]
    Deadline,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use teeport_codec::ValidatedRequest;
    use teeport_crypto::{seal_field, FieldLimits, ReplyKey};
    use teeport_provider::ReasoningChannel;

    fn prepared() -> PendingGeneration {
        let request = ValidatedRequest::parse(
            br#"{
            "model":"local-alias","messages":[{"role":"user","content":"plaintext_input_canary"}]
        }"#,
            Limits::default(),
        )
        .unwrap()
        .prepare_without_tools()
        .unwrap();
        let key = ReplyKey::generate().unwrap().public_key();
        teeport_provider::prepare(
            request,
            &key,
            "wire-model",
            Limits::default(),
            ReasoningChannel::Disabled,
        )
        .unwrap()
    }
    fn stream(pending: &PendingGeneration, plaintext: &str) -> Vec<u8> {
        let content = seal_field(
            pending.request().headers().reply_public_key(),
            plaintext,
            FieldLimits::new(65536).unwrap(),
        )
        .unwrap();
        let event = json!({"model":"wire-model","choices":[{"index":0,
            "delta":{"content":content},"finish_reason":"stop"}]});
        format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes()
    }
    fn response(body: &[u8]) -> Vec<u8> {
        let mut bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }
    fn fixture_target(root: &[u8]) -> (teeport_policy::RouteTarget, Vec<u8>) {
        let bundle = serde_json::to_vec(&json!({
            "schema":"teeport.tls-roots.v1","certificates_der_hex":[hex::encode(root)]
        }))
        .unwrap();
        let pin = hex::encode(Sha256::digest(&bundle)).parse().unwrap();
        (
            teeport_policy::RouteTarget {
                route: "fixture".into(),
                model: "wire-model".into(),
                origin: "https://acquisition.test".into(),
                evidence_path: "/api/v1/tee/attestation".into(),
                inference_path: "/api/v1/chat/completions".into(),
                trust_bundle: pin,
            },
            bundle,
        )
    }
    #[tokio::test]
    async fn controlled_https_real_encryption_codec_and_json_sse_pipeline() {
        let mut pending = prepared();
        let f = crate::tests::Fixture::fragmented(
            response(&stream(
                &pending,
                r#"{"kind":"text","text":"validated_output_canary 🦀"}"#,
            )),
            false,
            7,
        )
        .await;
        let transport = f.transport();
        let context = transport
            .start_with_credential(Credential::new("request_key_canary".into()).unwrap())
            .unwrap();
        let (target, roots) = fixture_target(&f.root);
        let recipient = pending
            .request()
            .headers()
            .unauthenticated_recipient()
            .clone();
        // Authorization is private test-only injection. The production exported
        // operation requires the real single-use policy handle.
        let binding = *pending.request().request_binding();
        let (generation, ()) = transport
            .infer_inner(
                &context,
                &target,
                &mut pending,
                (&roots, Instant::now() + Duration::from_secs(5)),
                |model, key, request| {
                    assert_eq!(model, "wire-model");
                    assert!(key == &recipient);
                    assert!(*request == binding);
                    Ok(())
                },
                |_| Ok(()),
            )
            .await
            .unwrap();
        let completion = pending.complete(generation).unwrap();
        assert!(*completion.request_binding() == binding);
        let json =
            teeport_api::encode_completion(&completion, false, false, &Limits::default()).unwrap();
        assert!(json.request_binding() == Some(&binding));
        let value: Value = serde_json::from_slice(json.body().as_bytes()).unwrap();
        assert_eq!(value["model"], "local-alias");
        assert_eq!(
            value["choices"][0]["message"]["content"],
            "validated_output_canary 🦀"
        );
        let sse =
            teeport_api::encode_completion(&completion, true, true, &Limits::default()).unwrap();
        assert!(sse.request_binding() == Some(&binding));
        let sse = std::str::from_utf8(sse.body().as_bytes()).unwrap();
        assert!(sse.contains("validated_output_canary"));
        assert!(sse.ends_with("data: [DONE]\n\n"));
        let captured = f.requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let request = std::str::from_utf8(&captured[0]).unwrap();
        assert!(request.starts_with("POST /api/v1/chat/completions HTTP/1.1\r\n"));
        assert!(request.contains("Bearer request_key_canary"));
        assert!(!request.contains("plaintext_input_canary"));
        assert!(!request.contains("validated_output_canary"));
    }

    #[tokio::test]
    async fn denied_dispatch_sends_zero_inference_and_invalid_results_never_retry() {
        let mut pending = prepared();
        let f = crate::tests::Fixture::new(
            response(&stream(
                &pending,
                r#"{"kind":"text","text":"not_released"}"#,
            )),
            false,
        )
        .await;
        let transport = f.transport();
        let context = transport
            .start_with_credential(Credential::new("ephemeral".into()).unwrap())
            .unwrap();
        let (target, roots) = fixture_target(&f.root);
        let result = transport
            .infer_inner(
                &context,
                &target,
                &mut pending,
                (&roots, Instant::now() + Duration::from_secs(5)),
                |_, _, _| Err::<(), _>(InferenceError::Admission),
                |_| Ok(()),
            )
            .await;
        assert_eq!(result.err(), Some(InferenceError::Admission));
        assert!(f
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|bytes| !bytes.starts_with(b"POST ")));
        for wire in [
            b"data: {\"model\":\"wire-model\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"plaintext_output_canary\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n".to_vec(),
            stream(&prepared(), r#"{"kind":"text","text":"foreign_reply_key"}"#),
            b"data: [DONE]\n\n".to_vec(),
        ] {
            let mut pair = prepared();
            let fixture = crate::tests::Fixture::fragmented(response(&wire), false, 3).await;
            let transport = fixture.transport();
            let context = transport.start_with_credential(Credential::new("ephemeral".into()).unwrap()).unwrap();
            let (target, roots) = fixture_target(&fixture.root);
            let result = transport.infer_inner(&context, &target, &mut pair,
                (&roots, Instant::now() + Duration::from_secs(5)), |_, _, _| Ok(()), |_| Ok(())).await;
            let released = result.ok().and_then(|(generation, ())| pair.complete(generation).ok());
            assert!(released.is_none());
            assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn authentication_rate_limits_and_ambiguous_transport_failures_are_single_send() {
        for (status, expected) in [
            (401, InferenceError::Authentication),
            (403, InferenceError::Authentication),
            (429, InferenceError::RateLimited),
            (500, InferenceError::Upstream),
        ] {
            let body = b"upstream_error_body_canary";
            let mut wire = format!("HTTP/1.1 {status} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            wire.extend_from_slice(body);
            let fixture = crate::tests::Fixture::new(wire, false).await;
            let transport = fixture.transport();
            let context = transport
                .start_with_credential(Credential::new("ephemeral".into()).unwrap())
                .unwrap();
            let (target, roots) = fixture_target(&fixture.root);
            let error = transport
                .infer_inner(
                    &context,
                    &target,
                    &mut prepared(),
                    (&roots, Instant::now() + Duration::from_secs(5)),
                    |_, _, _| Ok(()),
                    |_| Ok(()),
                )
                .await
                .err()
                .unwrap();
            assert_eq!(error, expected);
            assert!(!error.to_string().contains("canary"));
            assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        }
        let mut pending = prepared();
        let mut wire = response(&stream(
            &pending,
            r#"{"kind":"text","text":"complete_but_truncated_http"}"#,
        ));
        wire.pop();
        let fixture = crate::tests::Fixture::new(wire, false).await;
        let transport = fixture.transport();
        let context = transport
            .start_with_credential(Credential::new("ephemeral".into()).unwrap())
            .unwrap();
        let (target, roots) = fixture_target(&fixture.root);
        assert!(transport
            .infer_inner(
                &context,
                &target,
                &mut pending,
                (&roots, Instant::now() + Duration::from_secs(5)),
                |_, _, _| Ok(()),
                |_| Ok(())
            )
            .await
            .is_err());
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pending_socket_wakeup_rechecks_authorization_before_more_bytes() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (writer, mut reader) = tokio::io::duplex(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let revoked = Arc::new(AtomicBool::new(false));
        let check = revoked.clone();
        let state = Arc::new(Mutex::new(SendState {
            authorize: Some(Box::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }) as Authorize<'_, ()>),
            lease: None,
            denied: None,
        }));
        let mut gate = SendGate {
            inner: writer,
            state,
            recheck: Box::new(move |_| {
                if check.load(Ordering::SeqCst) {
                    Err(InferenceError::Admission)
                } else {
                    Ok(())
                }
            }),
        };
        let task = tokio::spawn(async move { gate.write_all(b"abc").await });
        let mut first = [0u8; 1];
        reader.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"a");
        revoked.store(true, Ordering::SeqCst);
        assert!(task.await.unwrap().is_err());
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancelled_inference_closes_owned_https_body_without_retry() {
        let observed = Arc::new(Notify::new());
        let notify = observed.clone();
        let fixture = crate::tests::Fixture::responding(
            Arc::new(move |_| {
                notify.notify_one();
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 100\r\n\r\n"
                    .to_vec()
            }),
            true,
            4096,
        )
        .await;
        let transport = Arc::new(fixture.transport());
        let context = Arc::new(
            transport
                .start_with_credential(Credential::new("ephemeral".into()).unwrap())
                .unwrap(),
        );
        let (target, roots) = fixture_target(&fixture.root);
        let request_context = context.clone();
        let task = tokio::spawn(async move {
            transport
                .infer_inner(
                    &request_context,
                    &target,
                    &mut prepared(),
                    (&roots, Instant::now() + Duration::from_secs(5)),
                    |_, _, _| Ok(()),
                    |_| Ok(()),
                )
                .await
        });
        timeout_at(Instant::now() + Duration::from_secs(2), observed.notified())
            .await
            .unwrap();
        context.cancel();
        assert!(timeout_at(Instant::now() + Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .is_err());
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn local_http_to_https_uses_received_transcript_credentials_and_validated_replay() {
        use teeport_crypto::{open_field, CanonicalPublicKey, EnvelopeSet};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let recipient = Arc::new(ReplyKey::generate().unwrap());
        let server_key = recipient.clone();
        let remote = crate::tests::Fixture::responding(
            Arc::new(move |wire| {
                let boundary = wire
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                    .unwrap();
                let head = std::str::from_utf8(&wire[..boundary]).unwrap();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case(name).then(|| value.trim())
                        })
                        .unwrap()
                };
                assert!(header("authorization").starts_with("Bearer account_canary_"));
                assert_eq!(
                    header("x-venice-tee-model-pub-key"),
                    server_key.public_key().to_hex()
                );
                let reply =
                    CanonicalPublicKey::from_hex(header("x-venice-tee-client-pub-key")).unwrap();
                let body: Value = serde_json::from_slice(&wire[boundary + 4..]).unwrap();
                let mut seen = EnvelopeSet::new(2).unwrap();
                let system = open_field(
                    &server_key,
                    body["messages"][0]["content"].as_str().unwrap(),
                    FieldLimits::new(65536).unwrap(),
                    &mut seen,
                )
                .unwrap();
                assert!(system.plaintext().contains("teeport"));
                let transcript = open_field(
                    &server_key,
                    body["messages"][1]["content"].as_str().unwrap(),
                    FieldLimits::new(65536).unwrap(),
                    &mut seen,
                )
                .unwrap();
                assert!(transcript.plaintext().contains("received_original_canary"));
                let content = seal_field(
                    &reply,
                    r#"{"kind":"text","text":"socket_validated_canary"}"#,
                    FieldLimits::new(65536).unwrap(),
                )
                .unwrap();
                let event = json!({"model":"wire-model","choices":[{"index":0,
                "delta":{"content":content},"finish_reason":"stop"}]});
                response(format!("data: {event}\n\ndata: [DONE]\n\n").as_bytes())
            }),
            false,
            1,
        )
        .await;
        let transport = Arc::new(remote.transport());
        let (target, roots) = fixture_target(&remote.root);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, peer) = listener.accept().await.unwrap();
                let mut head = Zeroizing::new(Vec::new());
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < Limits::default().header_bytes as usize);
                    let mut byte = [0u8; 1];
                    socket.read_exact(&mut byte).await.unwrap();
                    head.push(byte[0]);
                }
                let mut audit =
                    teeport_api::validate_head(&head, address, peer, &Limits::default()).unwrap();
                let mut body = Zeroizing::new(vec![0u8; audit.content_length() as usize]);
                socket.read_exact(&mut body).await.unwrap();
                let request = audit
                    .parse_chat(
                        teeport_api::RequestBody::new(
                            std::mem::take(&mut *body),
                            &Limits::default(),
                        )
                        .unwrap(),
                        Limits::default(),
                    )
                    .unwrap();
                let stream = request.local_options().stream;
                let credential = audit
                    .take_credential()
                    .unwrap()
                    .with_venice_credential(|bytes| {
                        Credential::new(std::str::from_utf8(bytes).unwrap().to_owned()).unwrap()
                    });
                let context = transport.start_with_credential(credential).unwrap();
                let mut pending = teeport_provider::prepare(
                    request.prepare_without_tools().unwrap(),
                    &recipient.public_key(),
                    "wire-model",
                    Limits::default(),
                    ReasoningChannel::Disabled,
                )
                .unwrap();
                let (generation, ()) = transport
                    .infer_inner(
                        &context,
                        &target,
                        &mut pending,
                        (&roots, Instant::now() + Duration::from_secs(5)),
                        |model, key, _request| {
                            assert_eq!(model, "wire-model");
                            assert!(key == &recipient.public_key());
                            Ok(())
                        },
                        |_| Ok(()),
                    )
                    .await
                    .unwrap();
                let completion = pending.complete(generation).unwrap();
                let encoded =
                    teeport_api::encode_completion(&completion, stream, false, &Limits::default())
                        .unwrap();
                let mut head = format!("HTTP/1.1 {} OK\r\nConnection: close\r\n", encoded.status());
                for (key, value) in encoded.headers() {
                    head.push_str(&format!("{key}: {value}\r\n"));
                }
                head.push_str("\r\n");
                socket.write_all(head.as_bytes()).await.unwrap();
                socket.write_all(encoded.body().as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        for (index, stream) in [false, true].into_iter().enumerate() {
            let body = serde_json::to_vec(&json!({"model":"local-alias",
                "messages":[{"role":"user","content":"received_original_canary"}],"stream":stream}))
            .unwrap();
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let head = format!("POST /v1/chat/completions HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer account_canary_{index}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
            for fragment in head.as_bytes().chunks(3) {
                client.write_all(fragment).await.unwrap();
            }
            client.write_all(&body).await.unwrap();
            let mut response = Vec::new();
            timeout_at(
                Instant::now() + Duration::from_secs(5),
                client.read_to_end(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            let response = std::str::from_utf8(&response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200"));
            assert!(response.contains("socket_validated_canary"));
            assert!(!response.contains("account_canary"));
            if stream {
                assert!(response.ends_with("data: [DONE]\n\n"));
            }
        }
        server.await.unwrap();
        let requests = remote.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (index, request) in requests.iter().enumerate() {
            let request = std::str::from_utf8(request).unwrap();
            assert!(request.contains(&format!("Bearer account_canary_{index}")));
            assert!(!request.contains("received_original_canary"));
        }
    }
}
impl From<Error> for InferenceError {
    fn from(error: Error) -> Self {
        match error {
            Error::ResourceLimit => Self::Limit,
            Error::Deadline => Self::Deadline,
            Error::PolicyInvalid | Error::NetworkForbidden => Self::Admission,
            Error::Malformed => Self::Invalid,
            Error::Authentication => Self::Authentication,
            Error::RateLimited => Self::RateLimited,
            _ => Self::Upstream,
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Roots {
    schema: String,
    certificates_der_hex: Vec<String>,
}

/// A fixed DER-root bundle. Its exact bytes must match the policy network pin.
pub fn roots(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    if bytes.len() > 1024 * 1024 {
        return Err(Error::PolicyInvalid);
    }
    let roots: Roots = serde_json::from_slice(bytes).map_err(|_| Error::PolicyInvalid)?;
    if roots.schema != "teeport.tls-roots.v1"
        || roots.certificates_der_hex.is_empty()
        || roots.certificates_der_hex.len() > 8
    {
        return Err(Error::PolicyInvalid);
    }
    roots
        .certificates_der_hex
        .into_iter()
        .map(|root| {
            if root.len() > 128 * 1024 {
                return Err(Error::PolicyInvalid);
            }
            hex::decode(root).map_err(|_| Error::PolicyInvalid)
        })
        .collect()
}

impl Transport {
    /// No generic POST/body/URL handoff is available. Only a single-use policy
    /// route and its inseparable encrypted pending pair may reach this operation.
    /// Every returned generation still requires decryption and lease release.
    pub async fn infer(
        &self,
        context: &Context,
        admitted: AdmittedRoute,
        permit: &RequestPermit,
        pending: &mut PendingGeneration,
        trust_bundle: &[u8],
    ) -> Result<(CompletedGeneration, ExecutionLease), InferenceError> {
        let target = admitted.target().clone();
        let operation = permit.run(self.infer_inner(
            context,
            &target,
            pending,
            (trust_bundle, permit.deadline()),
            |model, key, request| {
                admitted
                    .dispatch(permit, context.identity(), model, key, request)
                    .map_err(|_| InferenceError::Admission)
            },
            |lease| lease.check(permit).map_err(|_| InferenceError::Admission),
        ));
        tokio::select! {
            biased;
            _ = context.cancellation() => Err(InferenceError::Upstream),
            result = operation => result.map_err(|_| InferenceError::Deadline)?,
        }
    }

    // Private network implementation. Only `infer` is exported; production
    // callers cannot supply a body, target or authorization callback.
    async fn infer_inner<L>(
        &self,
        context: &Context,
        target: &teeport_policy::RouteTarget,
        pending: &mut PendingGeneration,
        transport_bounds: (&[u8], Instant),
        authorize: impl FnOnce(
                &str,
                &teeport_crypto::CanonicalPublicKey,
                &teeport_codec::RequestBinding,
            ) -> Result<L, InferenceError>
            + Send,
        recheck: impl Fn(&L) -> Result<(), InferenceError> + Send + Sync,
    ) -> Result<(CompletedGeneration, L), InferenceError> {
        let (trust_bundle, deadline) = transport_bounds;
        target
            .trust_bundle
            .verify_bytes(trust_bundle)
            .map_err(|_| InferenceError::Admission)?;
        let origin = Origin::<Venice>::from_admin(&target.origin, &roots(trust_bundle)?)?;
        let mut url = origin.base.clone();
        url.set_path(&target.inference_path);
        let mut request = self
            .builder
            .post(url.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close")
            .header(
                header::CONTENT_LENGTH,
                pending.request().body().as_bytes().len(),
            )
            .body(pending.request().body().as_bytes().to_vec());
        for (name, value) in pending.request().headers().fields() {
            request = request.header(name, value);
        }
        let key = context
            .credential
            .as_ref()
            .ok_or(InferenceError::Authentication)?;
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {}", &*key.0))
            .map_err(|_| InferenceError::Authentication)?;
        authorization.set_sensitive(true);
        let request = request
            .header(header::AUTHORIZATION, authorization)
            .build()
            .map_err(|_| InferenceError::Invalid)?;
        let mut request: http::Request<reqwest::Body> =
            request.try_into().map_err(|_| InferenceError::Invalid)?;
        *request.uri_mut() = url.path().parse().map_err(|_| InferenceError::Admission)?;
        let host = origin.base.host_str().ok_or(InferenceError::Admission)?;
        request.headers_mut().insert(
            header::HOST,
            header::HeaderValue::from_str(host).map_err(|_| InferenceError::Admission)?,
        );
        let header_bytes = request
            .headers()
            .iter()
            .try_fold(url.path().len() + 32usize, |n, (name, value)| {
                n.checked_add(name.as_str().len() + value.len() + 4)
            })
            .ok_or(InferenceError::Limit)?;
        if header_bytes as u64 > self.limits.header_bytes
            || request.headers().len() as u64 > self.limits.header_count
            || key.0.len() as u64 > self.limits.credential_bytes
        {
            return Err(InferenceError::Limit);
        }
        let limit = self.limits.upstream_bytes;
        let connect_deadline =
            deadline.min(Instant::now() + Duration::from_millis(self.limits.connect_ms));
        let tls = timeout_at(connect_deadline, async {
            let address = self.resolve(host).await?;
            let socket = tokio::net::TcpStream::connect(address)
                .await
                .map_err(|_| Error::Unavailable)?;
            let socket = wire::SocketBound::new(socket, limit + self.limits.header_bytes + 262_144);
            let name = ServerName::try_from(host.to_owned()).map_err(|_| Error::PolicyInvalid)?;
            tokio_rustls::TlsConnector::from(origin.tls.clone())
                .connect(name, socket)
                .await
                .map_err(|_| Error::Unavailable)
        })
        .await
        .map_err(|_| InferenceError::Deadline)??;
        // Inference has its own finite wire allowance, not a refreshed evidence
        // acquisition budget. Credential/challenge identity remains immutable.
        let wire_context = Context {
            nonce: context.nonce,
            identity: context.identity,
            deadline,
            attempts: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
            credential: None,
            admission: None,
            target: None,
        };
        let total = limit
            .checked_add(self.limits.header_bytes)
            .ok_or(InferenceError::Limit)?;
        let model = pending.request().wire_model().to_owned();
        let recipient = pending
            .request()
            .headers()
            .unauthenticated_recipient()
            .clone();
        let binding = *pending.request().request_binding();
        let state = Arc::new(Mutex::new(SendState {
            authorize: Some(
                Box::new(move || authorize(&model, &recipient, &binding)) as Authorize<'_, L>
            ),
            lease: None,
            denied: None,
        }));
        let gate = SendGate {
            inner: tls,
            state: state.clone(),
            recheck: Box::new(recheck),
        };
        let io = wire::Bounded::new(
            gate,
            self.limits.header_bytes as usize,
            self.limits.header_count as usize,
            total,
            &wire_context,
            total,
        )
        .with_venice_errors();
        let mut engine = hyper::client::conn::http1::Builder::new();
        engine
            .max_headers(self.limits.header_count as usize)
            .max_buf_size((self.limits.header_bytes as usize).max(8192));
        let (mut sender, connection) = engine
            .handshake(hyper_util::rt::TokioIo::new(io))
            .await
            .map_err(|_| InferenceError::Upstream)?;
        let mut parser = pending
            .response_parser()
            .map_err(|_| InferenceError::Invalid)?;
        let exchange = async {
            let response = timeout_at(
                deadline
                    .min(Instant::now() + Duration::from_millis(self.limits.upstream_header_ms)),
                sender.send_request(request),
            )
            .await
            .map_err(|_| InferenceError::Deadline)?
            .map_err(|_| InferenceError::Upstream)?;
            match response.status().as_u16() {
                200 => {}
                401 | 403 => return Err(InferenceError::Authentication),
                429 => return Err(InferenceError::RateLimited),
                _ => return Err(InferenceError::Upstream),
            }
            let headers = response.headers();
            if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
                || !headers[header::CONTENT_TYPE].to_str().is_ok_and(|value| {
                    value.eq_ignore_ascii_case("text/event-stream")
                        || value.eq_ignore_ascii_case("text/event-stream; charset=utf-8")
                })
                || headers.contains_key(header::TRAILER)
                || (headers.contains_key(header::CONTENT_ENCODING)
                    && (headers.get_all(header::CONTENT_ENCODING).iter().count() != 1
                        || headers[header::CONTENT_ENCODING] != "identity"))
            {
                return Err(InferenceError::Invalid);
            }
            if response
                .body()
                .size_hint()
                .upper()
                .is_some_and(|size| size > limit)
            {
                return Err(InferenceError::Limit);
            }
            let mut body = response.into_body();
            let mut count = 0u64;
            while let Some(frame) = timeout_at(
                deadline.min(Instant::now() + Duration::from_millis(self.limits.upstream_idle_ms)),
                body.frame(),
            )
            .await
            .map_err(|_| InferenceError::Deadline)?
            {
                let frame = frame.map_err(|_| InferenceError::Upstream)?;
                if frame.is_trailers() {
                    return Err(InferenceError::Invalid);
                }
                if let Ok(data) = frame.into_data() {
                    count = count
                        .checked_add(data.len() as u64)
                        .ok_or(InferenceError::Limit)?;
                    if count > limit {
                        return Err(InferenceError::Limit);
                    }
                    // Hyper's fragment size is not an application-frame promise.
                    // Feed the existing parser in bounded transport fragments.
                    for fragment in data.chunks(self.limits.http_frame_bytes as usize) {
                        parser.feed(fragment).map_err(|_| InferenceError::Invalid)?;
                    }
                }
            }
            let completed = parser.finish().map_err(|_| InferenceError::Invalid)?;
            Ok(completed)
        };
        tokio::pin!(connection);
        tokio::pin!(exchange);
        let operation = async {
            tokio::select! {
                result = &mut exchange => result,
                _ = &mut connection => exchange.await,
            }
        };
        let result = tokio::select! {
            biased;
            _ = context.cancellation() => Err(InferenceError::Upstream),
            result = timeout_at(deadline, operation) => result.map_err(|_| InferenceError::Deadline)?,
        };
        let mut state = state.lock().map_err(|_| InferenceError::Admission)?;
        if let Some(error) = state.denied {
            return Err(error);
        }
        let completed = result?;
        let lease = state.lease.take().ok_or(InferenceError::Admission)?;
        Ok((completed, lease))
    }
}
