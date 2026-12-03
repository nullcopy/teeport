//! Single-send inference uses only a sealed production policy capability.
use super::*;
use std::sync::Mutex;
use teeport_policy::{InFlightLease, InstalledPolicy, SealedAdmission};
use teeport_runtime::RequestPermit;
struct SendState {
    sealed: Option<SealedAdmission>,
    pending: Option<teeport_provider::PendingGeneration>,
    lease: Option<Arc<InFlightLease>>,
    failure: Option<InferenceError>,
}
fn policy_error(error: teeport_policy::Error) -> InferenceError {
    if error == teeport_policy::Error::Expired {
        InferenceError::Deadline
    } else {
        InferenceError::Admission
    }
}
fn send_error(state: &Mutex<SendState>) -> InferenceError {
    state
        .lock()
        .ok()
        .and_then(|s| s.failure)
        .unwrap_or(InferenceError::Upstream)
}
fn accept_status(status: u16) -> Result<(), InferenceError> {
    match status {
        200 => Ok(()),
        401 | 403 => Err(InferenceError::Authentication),
        429 => Err(InferenceError::RateLimited),
        _ => Err(InferenceError::Upstream),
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
    Completion,
    #[error("deadline_exceeded")]
    Deadline,
}

impl Transport {
    pub async fn infer(
        &self,
        context: &Context,
        origin: &Origin<Venice>,
        sealed: SealedAdmission,
        installed: &Mutex<InstalledPolicy>,
        permit: &RequestPermit,
    ) -> Result<
        (
            teeport_provider::PendingGeneration,
            teeport_provider::CompletedGeneration,
            Arc<InFlightLease>,
        ),
        InferenceError,
    > {
        if origin.base != Url::parse(sealed.origin()).map_err(|_| InferenceError::Admission)?
            || sealed.credential_context() != context.identity()
        {
            return Err(InferenceError::Admission);
        }
        let credential = context
            .credential
            .as_ref()
            .ok_or(InferenceError::Authentication)?;
        let path = sealed.path().to_owned();
        let work = async {
            let host = origin.base.host_str().ok_or(InferenceError::Admission)?;
            let limit = self.limits.upstream_bytes;
            let connect_deadline = permit
                .phase_deadline(teeport_runtime::Phase::Connect)
                .map_err(|_| InferenceError::Deadline)?;
            let tls = timeout_at(connect_deadline, async {
                let address = self
                    .resolve(host)
                    .await
                    .map_err(|_| InferenceError::Upstream)?;
                let socket = tokio::net::TcpStream::connect(address)
                    .await
                    .map_err(|_| InferenceError::Upstream)?;
                let socket =
                    wire::SocketBound::new(socket, limit + self.limits.header_bytes + 262_144);
                let name =
                    ServerName::try_from(host.to_owned()).map_err(|_| InferenceError::Admission)?;
                tokio_rustls::TlsConnector::from(origin.tls.clone())
                    .connect(name, socket)
                    .await
                    .map_err(|_| InferenceError::Upstream)
            })
            .await
            .map_err(|_| InferenceError::Deadline)??;
            // Independent inference accounting, not a refreshed evidence context.
            let io_context = Context {
                nonce: context.nonce,
                identity: context.identity,
                deadline: permit.deadline(),
                attempts: AtomicU64::new(0),
                bytes: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
                credential: None,
            };
            let state = Arc::new(Mutex::new(SendState {
                sealed: Some(sealed),
                pending: None,
                lease: None,
                failure: None,
            }));
            let observe_state = state.clone();
            let commit_state = state.clone();
            let check_state = state.clone();
            let failure_state = state.clone();
            let gate = crate::write_gate::WriteGate {
                inner: tls,
                accepted: false,
                timer: None,
                observe: Box::new(move || {
                    let state = observe_state
                        .lock()
                        .map_err(|_| InferenceError::Admission)?;
                    installed
                        .lock()
                        .map_err(|_| InferenceError::Admission)?
                        .observe_dispatch(
                            state.sealed.as_ref().ok_or(InferenceError::Admission)?,
                            permit,
                            context.identity(),
                        )
                        .map_err(policy_error)
                }),
                commit: Box::new(move |observation| {
                    let mut state = commit_state.lock().map_err(|_| InferenceError::Admission)?;
                    let sealed = state.sealed.take().ok_or(InferenceError::Admission)?;
                    let (pending, lease) =
                        sealed.commit_write(observation).map_err(policy_error)?;
                    let deadline = lease.deadline().map_err(policy_error)?;
                    state.pending = Some(pending);
                    state.lease = Some(Arc::new(lease));
                    Ok(deadline)
                }),
                check: Box::new(move || {
                    let state = check_state.lock().map_err(|_| InferenceError::Admission)?;
                    installed
                        .lock()
                        .map_err(|_| InferenceError::Admission)?
                        .release(
                            state.lease.as_ref().ok_or(InferenceError::Admission)?,
                            permit,
                            context.identity(),
                        )
                        .map_err(policy_error)
                }),
                failed: Box::new(move |error| {
                    if let Ok(mut state) = failure_state.lock() {
                        state.failure.get_or_insert(error);
                    }
                }),
            };
            let io = wire::Bounded::new(
                gate,
                self.limits.header_bytes as usize,
                self.limits.header_count as usize,
                limit + self.limits.header_bytes,
                &io_context,
                limit + self.limits.header_bytes,
            )
            .with_venice_errors();
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder
                .max_headers(self.limits.header_count as usize)
                .max_buf_size((self.limits.header_bytes as usize).max(8192));
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(io))
                .await
                .map_err(|_| InferenceError::Upstream)?;
            let exchange = async {
                // Request construction and Hyper queueing do not consume admission.
                // The IO gate reobserves the initial window on every prewrite poll.
                let request = {
                    let state = state.lock().map_err(|_| InferenceError::Admission)?;
                    let prepared = state
                        .sealed
                        .as_ref()
                        .ok_or(InferenceError::Admission)?
                        .request();
                    let mut request = self
                        .builder
                        .post(
                            origin
                                .base
                                .join(&path)
                                .map_err(|_| InferenceError::Admission)?,
                        )
                        .header(header::CONNECTION, "close")
                        .header(header::ACCEPT_ENCODING, "identity")
                        .header(header::CONTENT_LENGTH, prepared.body().as_bytes().len())
                        .body(prepared.body().as_bytes().to_vec());
                    for (name, value) in prepared.headers().fields() {
                        request = request.header(name, value);
                    }
                    let token = Zeroizing::new(format!("Bearer {}", &*credential.0));
                    let mut value = header::HeaderValue::from_str(&token)
                        .map_err(|_| InferenceError::Authentication)?;
                    value.set_sensitive(true);
                    request = request.header(header::AUTHORIZATION, value);
                    let request = request.build().map_err(|_| InferenceError::Upstream)?;
                    let mut request: http::Request<reqwest::Body> =
                        request.try_into().map_err(|_| InferenceError::Upstream)?;
                    *request.uri_mut() = path.parse().map_err(|_| InferenceError::Admission)?;
                    request.headers_mut().insert(
                        header::HOST,
                        header::HeaderValue::from_str(host)
                            .map_err(|_| InferenceError::Admission)?,
                    );
                    let bytes = request
                        .headers()
                        .iter()
                        .try_fold(path.len() + 19_usize, |n, (name, value)| {
                            n.checked_add(name.as_str().len() + value.len() + 4)
                        })
                        .ok_or(InferenceError::Upstream)?;
                    if bytes as u64 > self.limits.header_bytes
                        || request.headers().len() as u64 > self.limits.header_count
                    {
                        return Err(InferenceError::Upstream);
                    }
                    request
                };
                let response = timeout_at(
                    permit
                        .phase_deadline(teeport_runtime::Phase::UpstreamHeaders)
                        .map_err(|_| InferenceError::Deadline)?,
                    sender.send_request(request),
                )
                .await
                .map_err(|_| InferenceError::Deadline)?
                .map_err(|_| send_error(&state))?;
                accept_status(response.status().as_u16())?;
                let (mut pending, lease) = {
                    let mut state = state.lock().map_err(|_| InferenceError::Admission)?;
                    (
                        state.pending.take().ok_or(InferenceError::Admission)?,
                        state.lease.clone().ok_or(InferenceError::Admission)?,
                    )
                };
                let lease_deadline = lease.deadline().map_err(policy_error)?;
                let headers = response.headers();
                if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
                    || headers.contains_key(header::TRAILER)
                    || (headers.contains_key(header::CONTENT_ENCODING)
                        && (headers.get_all(header::CONTENT_ENCODING).iter().count() != 1
                            || headers[header::CONTENT_ENCODING] != "identity"))
                {
                    return Err(InferenceError::Completion);
                }
                let mime = headers[header::CONTENT_TYPE]
                    .to_str()
                    .map_err(|_| InferenceError::Completion)?;
                if !mime.eq_ignore_ascii_case("text/event-stream")
                    && !mime.eq_ignore_ascii_case("text/event-stream; charset=utf-8")
                {
                    return Err(InferenceError::Completion);
                }
                if response
                    .body()
                    .size_hint()
                    .upper()
                    .is_some_and(|n| n > limit)
                {
                    return Err(InferenceError::Completion);
                }
                let mut parser = pending
                    .response_parser()
                    .map_err(|_| InferenceError::Completion)?;
                let mut body = response.into_body();
                while let Some(frame) = timeout_at(
                    lease_deadline.min(
                        permit
                            .phase_deadline(teeport_runtime::Phase::UpstreamIdle)
                            .map_err(|_| InferenceError::Deadline)?,
                    ),
                    body.frame(),
                )
                .await
                .map_err(|_| InferenceError::Deadline)?
                {
                    let frame = frame.map_err(|_| send_error(&state))?;
                    if frame.is_trailers() {
                        return Err(InferenceError::Completion);
                    }
                    if let Ok(data) = frame.into_data() {
                        for piece in data.chunks(self.limits.http_frame_bytes as usize) {
                            parser.feed(piece).map_err(|_| InferenceError::Completion)?;
                        }
                    }
                }
                if Instant::now() >= lease_deadline {
                    return Err(InferenceError::Deadline);
                }
                let completed = parser.finish().map_err(|_| InferenceError::Completion)?;
                Ok((pending, completed, lease))
            };
            tokio::pin!(connection);
            tokio::pin!(exchange);
            tokio::select! {
                result = &mut exchange => result,
                _ = &mut connection => exchange.await,
            }
        };
        permit
            .run(work)
            .await
            .map_err(|_| InferenceError::Deadline)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn actual_socket_non200_reaches_fixed_inference_mapping_without_body_reflection() {
        for (status, expected) in [
            (401, InferenceError::Authentication),
            (403, InferenceError::Authentication),
            (429, InferenceError::RateLimited),
            (302, InferenceError::Upstream),
            (500, InferenceError::Upstream),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let fixture = tokio::spawn(async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                loop {
                    let mut b = [0; 1];
                    peer.read_exact(&mut b).await.unwrap();
                    request.push(b[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                peer.write_all(format!("HTTP/1.1 {status} Error\r\nContent-Length: 25\r\n\r\nTEEPORT_ERROR_BODY_CANARY").as_bytes()).await.unwrap();
                peer.shutdown().await.unwrap();
            });
            let transport = Transport::new(Limits::default()).unwrap();
            let context = transport.start().unwrap();
            let socket = tokio::net::TcpStream::connect(address).await.unwrap();
            let io =
                wire::Bounded::new(socket, 16384, 64, 65536, &context, 65536).with_venice_errors();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io))
                    .await
                    .unwrap();
            let request = http::Request::builder()
                .method("POST")
                .uri("/chat/completions")
                .header("Host", "fixture.invalid")
                .header("Content-Length", "0")
                .body(reqwest::Body::from(Vec::<u8>::new()))
                .unwrap();
            let exchange = async {
                let response = sender.send_request(request).await.unwrap();
                let error = accept_status(response.status().as_u16()).unwrap_err();
                assert_eq!(error, expected);
                assert!(!error.to_string().contains("TEEPORT_"));
                // Drop the untrusted body without parsing or reflecting it.
            };
            tokio::pin!(connection);
            tokio::pin!(exchange);
            tokio::select! { _=&mut exchange=>(), _=&mut connection=>exchange.await }
            fixture.await.unwrap();
        }
    }
}
