use crate::{
    evidence,
    inventory::{Inventory, Verifiers},
};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use teeport_acquisition::{
    Credential, ExactPath, Origin, Segment, Transport, Venice, VeniceEndpoint,
};
use teeport_api::{
    encode_completion, validate_head, Endpoint, Error, ModelAliases, PreparedResponse, RequestBody,
};
use teeport_codec::ValidatedRequest;
use teeport_foundation::{
    clock::sample_clock,
    config::{Config, RouteConfig},
};
use teeport_policy::{AdmissionAuthority, ExecutionLease, InstalledPolicy, RouteTarget};
use teeport_runtime::{RequestPermit, Runtime};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use zeroize::Zeroizing;

struct Route {
    config: RouteConfig,
    target: RouteTarget,
    trust: Vec<u8>,
    evidence: VeniceEndpoint,
}

pub struct Service {
    config: Config,
    runtime: Runtime,
    aliases: ModelAliases,
    routes: Vec<Route>,
    engine: Option<Engine>,
    ready: AtomicBool,
}
struct Engine {
    authority: AdmissionAuthority,
    transport: Transport,
    verifiers: Arc<Verifiers>,
    worker: Arc<Semaphore>,
}
struct AbortBlocking(tokio::task::AbortHandle);
impl Drop for AbortBlocking {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn runtime_error(error: teeport_runtime::Error) -> Error {
    use teeport_runtime::Error as R;
    match error {
        R::Capacity | R::QueueTimeout => Error::CapacityExceeded,
        R::Shutdown => Error::NotReady,
        R::BodyTimeout => Error::RequestTimeout,
        R::Deadline | R::PhaseTimeout => Error::DeadlineExceeded,
        R::TimeUntrusted | R::Invalidated => Error::AdmissionDenied,
        _ => Error::InternalError,
    }
}

impl Service {
    /// Complete public configuration, artifact, policy/floor and clock validation
    /// precedes listener construction. No upstream account probe occurs here.
    pub fn load(config: Config) -> Result<Arc<Self>, &'static str> {
        let inventory = Inventory::load(&config)?;
        inventory.check(&config)?;
        let installed = InstalledPolicy::load(
            &config.policy_file,
            config.policy_sha256,
            &config.policy_epoch_floor_file,
            &inventory.artifacts,
        )
        .map_err(|_| "policy_unavailable")?;
        let authority = AdmissionAuthority::new(installed);
        let mut routes = Vec::new();
        let mut trust_bytes = 0usize;
        for route in &config.routes {
            let target = authority
                .target(route.policy_route.as_str())
                .map_err(|_| "route_invalid")?;
            let trust = inventory.trust_bundle(target.trust_bundle)?;
            trust_bytes = trust_bytes
                .checked_add(trust.len())
                .ok_or("resource_limit")?;
            if trust_bytes > 16 * 1024 * 1024 {
                return Err("resource_limit");
            }
            let roots =
                teeport_acquisition::tls_roots(&trust).map_err(|_| "trust_bundle_invalid")?;
            let origin = Origin::<Venice>::from_admin(&target.origin, &roots)
                .map_err(|_| "origin_invalid")?;
            let path = ExactPath::from_admin(&target.evidence_path).map_err(|_| "path_invalid")?;
            routes.push(Route {
                config: route.clone(),
                target,
                trust,
                evidence: VeniceEndpoint::from_admin(origin, path),
            });
        }
        let aliases = ModelAliases::from_policy_eligible(
            routes
                .iter()
                .map(|route| route.config.alias.as_str().to_owned())
                .collect(),
        )
        .map_err(|_| "route_invalid")?;
        let verifiers = inventory.verifiers()?;
        for route in &routes {
            authority
                .check_worker(
                    route.config.policy_route.as_str(),
                    verifiers.boot.identity(),
                )
                .map_err(|_| "worker_manifest_invalid")?;
        }
        let runtime = Runtime::new(
            config.limits.clone(),
            config.memory_budget_bytes,
            config.memory_headroom_bytes,
        )
        .map_err(|_| "runtime_invalid")?;
        let transport = Transport::new(config.limits.clone()).map_err(|_| "transport_invalid")?;
        Ok(Arc::new(Self {
            config,
            runtime,
            aliases,
            routes,
            engine: Some(Engine {
                authority,
                transport,
                verifiers,
                worker: Arc::new(Semaphore::new(1)),
            }),
            ready: AtomicBool::new(true),
        }))
    }

    fn validate_request(&self, request: &mut ValidatedRequest) -> Result<&Route, Error> {
        self.aliases.require(request.model())?;
        let route = self
            .routes
            .iter()
            .find(|route| route.config.alias.as_str() == request.model())
            .ok_or(Error::ModelNotAvailable)?;
        request
            .limit_output(route.config.output_tokens)
            .map_err(|_| Error::ContextLengthExceeded)?;
        let output = request.controls().max_tokens;
        let input = (request.encoded_bytes() as u64)
            .checked_add(1024)
            .ok_or(Error::ContextLengthExceeded)?;
        // The versioned estimator uses one token per UTF-8 byte, including all
        // codec framing and tool schemas. This conservative bound is not a count.
        if route.config.token_estimator.as_str() != "utf8-bytes-v1"
            || output > route.config.output_tokens
            || input > route.config.input_tokens
            || input
                .checked_add(output)
                .is_none_or(|sum| sum > route.config.context_tokens)
        {
            return Err(Error::ContextLengthExceeded);
        }
        Ok(route)
    }

    async fn completion(
        &self,
        mut request: ValidatedRequest,
        credential: teeport_api::Credential,
        permit: &RequestPermit,
    ) -> Result<(PreparedResponse, ExecutionLease), Error> {
        let route = self.validate_request(&mut request)?;
        let engine = self.engine.as_ref().ok_or(Error::AdmissionDenied)?;
        let stream = request.local_options().stream;
        let include_usage = request.local_options().include_usage;
        let key = credential.with_venice_credential(|bytes| {
            let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidCredential)?;
            Credential::new(value.to_owned()).map_err(|_| Error::InvalidCredential)
        })?;
        drop(credential);
        let cancelled = Arc::new(AtomicBool::new(false));
        struct Cancel(Arc<AtomicBool>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _cancel = Cancel(cancelled.clone());
        let (context, admitted, transcript) = permit
            .run_phase(teeport_runtime::Phase::Verification, async {
                let acquisition = engine
                    .authority
                    .begin(permit, route.config.policy_route.as_str())
                    .map_err(|_| Error::AdmissionDenied)?;
                let mut context = engine
                    .transport
                    .start_for_admission(key, acquisition)
                    .map_err(|_| Error::VerificationUnavailable)?;
                let acquired = engine
                    .transport
                    .venice(
                        &context,
                        &route.evidence,
                        &Segment::new(&route.target.model).map_err(|_| Error::AdmissionDenied)?,
                    )
                    .await
                    .map_err(|error| match error {
                        teeport_acquisition::Error::Authentication => {
                            Error::UpstreamAuthenticationFailed
                        }
                        teeport_acquisition::Error::RateLimited => Error::UpstreamRateLimited,
                        _ => Error::VerificationUnavailable,
                    })?;
                let evidence =
                    evidence::parse(&acquired.bytes, &route.target.model, context.nonce())?;
                let sample = sample_clock().map_err(|_| Error::AdmissionDenied)?;
                let health = sample.assess(None).map_err(|_| Error::AdmissionDenied)?;
                let lower = health.earliest_utc().as_secs();
                let upper = health
                    .latest_utc()
                    .as_secs()
                    .checked_add(1)
                    .ok_or(Error::AdmissionDenied)?;
                // One worker slot bounds blocking schema/QVL work even after a caller
                // cancels. The closure owns the reservation until it actually returns.
                let worker_slot = engine
                    .worker
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| Error::NotReady)?;
                let verifiers = engine.verifiers.clone();
                let cancelled = cancelled.clone();
                let quote = evidence.quote;
                let event_log = evidence.event_log;
                let vm_config = evidence.vm_config;
                let identity = *context.identity();
                let task = tokio::task::spawn_blocking(move || {
                    let _slot = worker_slot;
                    let (cpu, measurements) = verifiers
                        .boot
                        .verify(
                            &quote,
                            &event_log,
                            &vm_config,
                            [lower, upper],
                            identity,
                            &cancelled,
                        )
                        .map_err(|_| Error::AdmissionDenied)?;
                    let transcript = request
                        .prepare_cancellable(&verifiers.schema, &cancelled)
                        .map_err(Error::from)?;
                    Ok::<_, Error>((cpu, measurements, transcript))
                });
                let _abort = AbortBlocking(task.abort_handle());
                let (cpu, measurements, transcript) =
                    task.await.map_err(|_| Error::InternalError)??;
                let admitted = context
                    .admit(
                        &engine.authority,
                        permit,
                        (route.config.policy_route.as_str(), &transcript),
                        &cpu,
                        &measurements,
                        evidence.key,
                    )
                    .map_err(|_| Error::AdmissionDenied)?;
                Ok::<_, Error>((context, admitted, transcript))
            })
            .await
            .map_err(runtime_error)??;
        let mut pending = teeport_provider::prepare(
            transcript,
            admitted.key(),
            &route.target.model,
            self.config.limits.clone(),
            teeport_provider::ReasoningChannel::Disabled,
        )
        .map_err(|_| Error::InvalidConversation)?;
        let (completed, lease) = engine
            .transport
            .infer(&context, admitted, permit, &mut pending, &route.trust)
            .await
            .map_err(|error| match error {
                teeport_acquisition::InferenceError::Admission => Error::AdmissionDenied,
                teeport_acquisition::InferenceError::Authentication => {
                    Error::UpstreamAuthenticationFailed
                }
                teeport_acquisition::InferenceError::RateLimited => Error::UpstreamRateLimited,
                teeport_acquisition::InferenceError::Invalid => Error::InvalidCompletion,
                teeport_acquisition::InferenceError::Limit => Error::ResponseTooLarge,
                teeport_acquisition::InferenceError::Deadline => Error::DeadlineExceeded,
                _ => Error::UpstreamFailed,
            })?;
        let worker_slot = engine
            .worker
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::NotReady)?;
        let cancelled = cancelled.clone();
        let task = tokio::task::spawn_blocking(move || {
            let _slot = worker_slot;
            pending
                .complete_cancellable(completed, &cancelled)
                .map_err(|_| Error::InvalidCompletion)
        });
        let _abort = AbortBlocking(task.abort_handle());
        let completion = task.await.map_err(|_| Error::InternalError)??;
        let response = encode_completion(&completion, stream, include_usage, &self.config.limits)?;
        Ok((response, lease))
    }

    async fn connection(&self, mut socket: TcpStream, peer: SocketAddr) {
        let limits = &self.config.limits;
        let listener = match socket.local_addr() {
            Ok(address) => address,
            Err(_) => return,
        };
        let head = match timeout(
            Duration::from_millis(limits.header_ms),
            read_head(&mut socket, limits.header_bytes as usize),
        )
        .await
        {
            Ok(Ok(head)) => head,
            Ok(Err(error)) => {
                let _ = write_error(&mut socket, error, None, limits).await;
                return;
            }
            Err(_) => {
                let _ = write_error(&mut socket, Error::RequestTimeout, None, limits).await;
                return;
            }
        };
        let endpoint = std::str::from_utf8(&head).ok().and_then(|head| {
            head.lines()
                .next()?
                .split(' ')
                .nth(1)
                .and_then(Endpoint::for_path)
        });
        let mut audit = match validate_head(&head, listener, peer, limits) {
            Ok(audit) => audit,
            Err(error) => {
                let _ = write_error(&mut socket, error, endpoint, limits).await;
                return;
            }
        };
        drop(head);
        let response = match audit.endpoint() {
            Endpoint::Health => PreparedResponse::health(limits),
            Endpoint::Ready => PreparedResponse::ready(self.ready.load(Ordering::Acquire), limits),
            Endpoint::Models => PreparedResponse::models(&self.aliases, limits),
            Endpoint::Chat => {
                let pending = match self.runtime.reserve() {
                    Ok(pending) => pending,
                    Err(error) => {
                        let _ =
                            write_error(&mut socket, runtime_error(error), endpoint, limits).await;
                        return;
                    }
                };
                let length = audit.content_length() as usize;
                let body = pending
                    .during_body(async {
                        let mut body = Zeroizing::new(vec![0u8; length]);
                        socket
                            .read_exact(&mut body)
                            .await
                            .map_err(|_| Error::InvalidRequest)?;
                        RequestBody::new(std::mem::take(&mut *body), limits)
                    })
                    .await;
                let body = match body {
                    Ok(Ok(body)) => body,
                    Ok(Err(error)) => {
                        let _ = write_error(&mut socket, error, endpoint, limits).await;
                        return;
                    }
                    Err(error) => {
                        let _ =
                            write_error(&mut socket, runtime_error(error), endpoint, limits).await;
                        return;
                    }
                };
                let pending = match pending.body_received() {
                    Ok(pending) => pending,
                    Err(error) => {
                        let _ =
                            write_error(&mut socket, runtime_error(error), endpoint, limits).await;
                        return;
                    }
                };
                let mut request = match audit.parse_chat(body, limits.clone()) {
                    Ok(request) => request,
                    Err(error) => {
                        let _ = write_error(&mut socket, error, endpoint, limits).await;
                        return;
                    }
                };
                if let Err(error) = self.validate_request(&mut request) {
                    let _ = write_error(&mut socket, error, endpoint, limits).await;
                    return;
                }
                let Some(credential) = audit.take_credential() else {
                    return;
                };
                let cancellation = pending.cancellation();
                let operation = async {
                    let permit = pending.acquire().await.map_err(runtime_error)?;
                    let (response, lease) = permit
                        .run(self.completion(request, credential, &permit))
                        .await
                        .map_err(runtime_error)??;
                    Ok::<_, Error>((permit, response, lease))
                };
                let mut unexpected = [0u8; 1];
                let result = tokio::select! {
                    biased;
                    _ = socket.read(&mut unexpected) => { cancellation.cancel(); return; },
                    result = operation => result,
                };
                match result {
                    Ok((permit, response, lease)) => {
                        let started = AtomicBool::new(false);
                        let result = permit
                            .run_phase(
                                teeport_runtime::Phase::Release,
                                write_admitted(&mut socket, &response, &permit, lease, &started),
                            )
                            .await;
                        let error = match result {
                            Ok(Ok(())) => None,
                            Ok(Err(error)) => Some(error),
                            Err(error) => Some(runtime_error(error)),
                        };
                        if !started.load(Ordering::Acquire) {
                            if let Some(error) = error {
                                let _ = write_error(&mut socket, error, endpoint, limits).await;
                            }
                        }
                        return;
                    }
                    Err(error) => Err(error),
                }
            }
        };
        match response {
            Ok(response) => {
                let _ = timeout(
                    Duration::from_millis(limits.release_ms),
                    write_response(&mut socket, &response),
                )
                .await;
            }
            Err(error) => {
                let _ = write_error(&mut socket, error, endpoint, limits).await;
            }
        }
    }
}

async fn read_head(socket: &mut TcpStream, maximum: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(maximum.min(4096)));
    // Read no body byte before Runtime::reserve.
    loop {
        if bytes.len() == maximum {
            return Err(Error::HeadersTooLarge);
        }
        let mut byte = [0u8; 1];
        if socket
            .read(&mut byte)
            .await
            .map_err(|_| Error::InvalidRequest)?
            == 0
        {
            return Err(Error::InvalidRequest);
        }
        bytes.push(byte[0]);
        if bytes.ends_with(b"\r\n\r\n") {
            return Ok(bytes);
        }
    }
}

async fn write_response(
    socket: &mut TcpStream,
    response: &PreparedResponse,
) -> std::io::Result<()> {
    let mut headers = format!(
        "HTTP/1.1 {} Teeport\r\nConnection: close\r\n",
        response.status()
    );
    for (name, value) in response.headers() {
        headers.push_str(name);
        headers.push_str(": ");
        headers.push_str(&value);
        headers.push_str("\r\n");
    }
    headers.push_str("\r\n");
    socket.write_all(headers.as_bytes()).await?;
    socket.write_all(response.body().as_bytes()).await?;
    socket.shutdown().await
}

async fn write_admitted(
    socket: &mut TcpStream,
    response: &PreparedResponse,
    permit: &RequestPermit,
    lease: ExecutionLease,
    started: &AtomicBool,
) -> Result<(), Error> {
    let binding = response.request_binding().ok_or(Error::AdmissionDenied)?;
    let mut headers = format!(
        "HTTP/1.1 {} Teeport\r\nConnection: close\r\n",
        response.status()
    );
    for (name, value) in response.headers() {
        headers.push_str(name);
        headers.push_str(": ");
        headers.push_str(&value);
        headers.push_str("\r\n");
    }
    headers.push_str("\r\n");
    for bytes in [headers.as_bytes(), response.body().as_bytes()] {
        let mut sent = 0usize;
        while sent < bytes.len() {
            let written = std::future::poll_fn(|cx| {
                // Rechecked on every socket poll, including wakeups after a
                // blocked write. No reusable release boolean spans an await.
                if let Err(error) = permit.check() {
                    return std::task::Poll::Ready(Err(runtime_error(error)));
                }
                if lease.check_response(permit, binding).is_err() {
                    return std::task::Poll::Ready(Err(Error::AdmissionDenied));
                }
                Pin::new(&mut *socket)
                    .poll_write(cx, &bytes[sent..])
                    .map(|result| {
                        result
                            .inspect(|&count| {
                                if count > 0 {
                                    started.store(true, Ordering::Release);
                                }
                            })
                            .map_err(|_| Error::InternalError)
                    })
            })
            .await?;
            if written == 0 {
                return Err(Error::InternalError);
            }
            sent += written;
        }
    }
    lease
        .release(permit, binding)
        .map_err(|_| Error::AdmissionDenied)?;
    socket.shutdown().await.map_err(|_| Error::InternalError)
}

async fn write_error(
    socket: &mut TcpStream,
    error: Error,
    endpoint: Option<Endpoint>,
    limits: &teeport_foundation::limits::Limits,
) -> Result<(), ()> {
    let response = PreparedResponse::error(error, endpoint, limits).map_err(|_| ())?;
    timeout(
        Duration::from_millis(limits.release_ms),
        write_response(socket, &response),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}

/// All listeners bind successfully before any accept task begins. No wildcard
/// fallback or partial listener configuration is served.
pub async fn serve(service: Arc<Service>) -> Result<(), &'static str> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|_| "signal_failed")?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|_| "signal_failed")?;
    let mut listeners = Vec::new();
    for address in service.config.listeners().map_err(|_| "listener_invalid")? {
        listeners.push(bind_listener(address)?);
    }
    let slots = Arc::new(Semaphore::new(service.config.limits.connections as usize));
    let mut tasks = JoinSet::new();
    for listener in listeners {
        let service = service.clone();
        let slots = slots.clone();
        tasks.spawn(async move { accept(listener, service, slots).await });
    }
    let watch_service = service.clone();
    tasks.spawn(async move {
        let mut ticks = tokio::time::interval(Duration::from_millis(100));
        loop {
            ticks.tick().await;
            if watch_service
                .engine
                .as_ref()
                .is_some_and(|engine| engine.authority.recheck().is_err())
            {
                let _ = watch_service.runtime.invalidate();
            }
        }
    });
    tokio::select! {
        _ = interrupt.recv() => {},
        _ = term.recv() => {},
        _ = tasks.join_next() => {},
    }
    service.ready.store(false, Ordering::Release);
    let shutdown_deadline =
        tokio::time::Instant::now() + Duration::from_millis(service.config.limits.shutdown_ms);
    service.runtime.shutdown().map_err(|_| "shutdown_failed")?;
    // Accept futures own their connection JoinSets. Dropping them closes every
    // local socket and drops the corresponding owned upstream exchange future.
    tasks.abort_all();
    let cleanup = async {
        while tasks.join_next().await.is_some() {}
        if let Some(engine) = &service.engine {
            // A cancelled blocking caller retains this slot until the actual
            // helper is killed/reaped, not merely until request task teardown.
            let _slot = engine
                .worker
                .acquire()
                .await
                .map_err(|_| "shutdown_failed")?;
        }
        service.runtime.drain().await.map_err(|_| "shutdown_failed")
    };
    tokio::time::timeout_at(shutdown_deadline, cleanup)
        .await
        .map_err(|_| "shutdown_failed")?
}

fn bind_listener(address: SocketAddr) -> Result<TcpListener, &'static str> {
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|_| "listener_failed")?;
    if address.is_ipv6() {
        socket.set_only_v6(true).map_err(|_| "listener_failed")?;
    }
    socket
        .set_nonblocking(true)
        .map_err(|_| "listener_failed")?;
    socket
        .bind(&address.into())
        .map_err(|_| "listener_failed")?;
    socket.listen(128).map_err(|_| "listener_failed")?;
    TcpListener::from_std(socket.into()).map_err(|_| "listener_failed")
}

async fn accept(listener: TcpListener, service: Arc<Service>, slots: Arc<Semaphore>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let Ok((socket, peer)) = result else { return };
                let Ok(slot) = slots.clone().try_acquire_owned() else { drop(socket); continue };
                let service = service.clone();
                connections.spawn(async move {
                    let _slot = slot; service.connection(socket, peer).await;
                });
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_service() -> Arc<Service> {
        let source = format!(
            r#"
schema_version = 1
policy_file = "/etc/teeport/policy.json"
policy_sha256 = "{}"
[limits]
header_ms = 100
body_ms = 100
"#,
            "1".repeat(64)
        );
        let config = Config::parse(source.as_bytes()).unwrap();
        let runtime = Runtime::new(
            config.limits.clone(),
            config.memory_budget_bytes,
            config.memory_headroom_bytes,
        )
        .unwrap();
        // This is only an HTTP-boundary fixture: it creates no policy, evidence,
        // completion or admission object, and has no inference engine.
        Arc::new(Service {
            config,
            runtime,
            aliases: ModelAliases::default(),
            routes: Vec::new(),
            engine: None,
            ready: AtomicBool::new(true),
        })
    }

    async fn exchange(service: Arc<Service>, path: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        exchange_on(service, path, headers, body, "127.0.0.1:0".parse().unwrap()).await
    }
    async fn exchange_on(
        service: Arc<Service>,
        path: &str,
        headers: &str,
        body: &[u8],
        bind: SocketAddr,
    ) -> Vec<u8> {
        let listener = bind_listener(bind).unwrap();
        if bind.is_ipv6() {
            assert!(socket2::SockRef::from(&listener).only_v6().unwrap());
        }
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, peer) = listener.accept().await.unwrap();
            service.connection(socket, peer).await;
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        let request = format!("{path}\r\nHost: {address}\r\n{headers}\r\n");
        // Real fragmented original-byte reception, not a normalized HeaderMap.
        for bytes in request.as_bytes().chunks(3) {
            client.write_all(bytes).await.unwrap();
        }
        client.write_all(body).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
        response
    }
    fn status(bytes: &[u8]) -> u16 {
        std::str::from_utf8(bytes)
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    }
    #[tokio::test]
    async fn real_listener_audits_original_bytes_and_sanitizes_every_failure() {
        let service = local_service();
        for (path, headers, body, expected) in [
            ("GET /healthz HTTP/1.1", "", &b""[..], 200),
            ("GET /readyz HTTP/1.1", "", &b""[..], 200),
            ("GET /v1/models HTTP/1.1", "", &b""[..], 401),
            ("GET /v1/models HTTP/1.1", "Authorization: Bearer synthetic-key\r\n", &b""[..], 200),
            ("GET /v1/models HTTP/1.1", "Authorization: Bearer a\r\nAuthorization: Bearer b\r\n", &b""[..], 401),
            ("GET /v1/models HTTP/1.1", "Origin: null\r\nAuthorization: Bearer secret_canary\r\n", &b""[..], 403),
            ("OPTIONS /v1/models HTTP/1.1", "", &b""[..], 405),
            ("GET /unknown HTTP/1.1", "", &b""[..], 404),
            ("GET /healthz?key=secret_canary HTTP/1.1", "", &b""[..], 400),
            ("GET http://localhost/healthz HTTP/1.1", "", &b""[..], 400),
            ("POST /v1/chat/completions HTTP/1.1", "Content-Type: application/json\r\nContent-Length: 0\r\nContent-Length: 0\r\n", &b""[..], 400),
            ("POST /v1/chat/completions HTTP/1.1", "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\nAuthorization: Bearer a\r\n", &b""[..], 400),
            ("POST /v1/chat/completions HTTP/1.1", "Content-Type: text/plain\r\nContent-Length: 0\r\n", &b""[..], 415),
            ("POST /v1/chat/completions HTTP/1.1", "Content-Type: application/json\r\nContent-Length: 2\r\nAuthorization: Bearer secret_canary\r\n", &b"{}"[..], 400),
            ("POST /v1/chat/completions HTTP/1.1", "Content-Type: application/json\r\nContent-Length: 10\r\nAuthorization: Bearer secret_canary\r\n", &b""[..], 408),
        ] {
            let response = exchange(service.clone(), path, headers, body).await;
            assert_eq!(status(&response), expected, "{path}");
            let response = std::str::from_utf8(&response).unwrap();
            assert!(!response.contains("secret_canary"));
            assert!(response.contains("Cache-Control: no-store\r\n"));
            if expected >= 400 { assert!(response.contains("X-Should-Retry: false\r\n")); }
            if expected == 405 { assert!(response.contains("Allow: GET\r\n")); }
        }
        service.ready.store(false, Ordering::Release);
        let response = exchange(service.clone(), "GET /readyz HTTP/1.1", "", b"").await;
        assert_eq!(status(&response), 503);
        assert!(std::str::from_utf8(&response)
            .unwrap()
            .contains("not_ready"));
        let response = exchange_on(
            service.clone(),
            "GET /healthz HTTP/1.1",
            "",
            b"",
            "[::1]:0".parse().unwrap(),
        )
        .await;
        assert_eq!(status(&response), 200);
        service.runtime.shutdown().unwrap();
        service.runtime.drain().await.unwrap();
    }
}
