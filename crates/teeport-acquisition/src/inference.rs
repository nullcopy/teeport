//! Single-send inference uses only a sealed production policy capability.
use super::*;
use std::sync::Mutex;
use teeport_policy::{InFlightLease, InstalledPolicy, SealedAdmission};
use teeport_runtime::RequestPermit;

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
            InFlightLease,
        ),
        InferenceError,
    > {
        if origin.base.as_str().trim_end_matches('/') != sealed.origin().trim_end_matches('/')
            || sealed.credential_context() != context.identity()
        {
            return Err(InferenceError::Admission);
        }
        let credential = context
            .credential
            .as_ref()
            .ok_or(InferenceError::Authentication)?;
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
            let io = wire::Bounded::new(
                tls,
                self.limits.header_bytes as usize,
                self.limits.header_count as usize,
                limit + self.limits.header_bytes,
                &io_context,
                limit + self.limits.header_bytes,
            );
            let mut builder = hyper::client::conn::http1::Builder::new();
            builder
                .max_headers(self.limits.header_count as usize)
                .max_buf_size((self.limits.header_bytes as usize).max(8192));
            let (mut sender, connection) = builder
                .handshake(hyper_util::rt::TokioIo::new(io))
                .await
                .map_err(|_| InferenceError::Upstream)?;
            let path = sealed.path().to_owned();
            let exchange = async {
                // The floor, clock, exact key/model/origin, context and fixed full
                // lease are checked after all DNS/TLS waits and before body handoff.
                let (mut pending, lease) = installed
                    .lock()
                    .map_err(|_| InferenceError::Admission)?
                    .dispatch(sealed, permit, context.identity())
                    .map_err(|_| InferenceError::Admission)?;
                let prepared = pending.request();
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
                    header::HeaderValue::from_str(host).map_err(|_| InferenceError::Admission)?,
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
                permit.check().map_err(|_| InferenceError::Admission)?;
                let response = timeout_at(
                    permit
                        .phase_deadline(teeport_runtime::Phase::UpstreamHeaders)
                        .map_err(|_| InferenceError::Deadline)?,
                    sender.send_request(request),
                )
                .await
                .map_err(|_| InferenceError::Deadline)?
                .map_err(|_| InferenceError::Upstream)?;
                match response.status().as_u16() {
                    200 => (),
                    401 | 403 => return Err(InferenceError::Authentication),
                    429 => return Err(InferenceError::RateLimited),
                    _ => return Err(InferenceError::Upstream),
                }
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
                    permit
                        .phase_deadline(teeport_runtime::Phase::UpstreamIdle)
                        .map_err(|_| InferenceError::Deadline)?,
                    body.frame(),
                )
                .await
                .map_err(|_| InferenceError::Deadline)?
                {
                    let frame = frame.map_err(|_| InferenceError::Upstream)?;
                    if frame.is_trailers() {
                        return Err(InferenceError::Completion);
                    }
                    if let Ok(data) = frame.into_data() {
                        for piece in data.chunks(self.limits.http_frame_bytes as usize) {
                            parser.feed(piece).map_err(|_| InferenceError::Completion)?;
                        }
                    }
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
