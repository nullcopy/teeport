use crate::{
    cli::Failure,
    production::{runtime_error, Production},
};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use teeport_api::{Endpoint, Error, ModelAliases, PreparedResponse, RequestBody};
use teeport_foundation::{config::Config, limits::Limits};
use teeport_runtime::{RequestPermit, Runtime};
use teeport_schema::SchemaWorker;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{tcp::OwnedWriteHalf, TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

pub(crate) enum Backend {
    Production(Box<Production>),
    #[cfg(test)]
    Fixture(crate::socket_fixture::FixtureBackend),
}
pub(crate) struct Service {
    pub config: Config,
    pub runtime: Runtime,
    pub aliases: ModelAliases,
    pub schema: Option<SchemaWorker>,
    pub backend: Backend,
    pub ready: AtomicBool,
}
enum Lease {
    Production(Arc<teeport_policy::InFlightLease>, [u8; 32]),
    #[cfg(test)]
    Fixture,
}
impl Service {
    fn check_release(&self, lease: &Lease, permit: &RequestPermit) -> Result<(), Error> {
        permit.check().map_err(runtime_error)?;
        match (&self.backend, lease) {
            (Backend::Production(p), Lease::Production(lease, context)) => p
                .installed
                .lock()
                .map_err(|_| Error::InternalError)?
                .release(lease, permit, context)
                .map_err(|_| Error::AdmissionDenied),
            #[cfg(test)]
            (Backend::Fixture(_), Lease::Fixture) => Ok(()),
            #[cfg(test)]
            _ => Err(Error::InternalError),
        }
    }
    async fn chat(
        &self,
        mut head: teeport_api::AuditedHead,
        body: Vec<u8>,
        pending: teeport_runtime::PendingRequest,
        writer: &mut OwnedWriteHalf,
        progress: &AtomicBool,
    ) -> Result<(), Error> {
        // The first parse selects only a trusted alias. Reparse the same bounded
        // bytes under that route's stricter output/context limits.
        let initial = teeport_codec::ValidatedRequest::parse(&body, self.config.limits.clone())
            .map_err(Error::from)?;
        self.aliases.require(initial.model())?;
        let route = self
            .config
            .routes
            .iter()
            .find(|r| r.alias.as_str() == initial.model())
            .ok_or(Error::ModelNotAvailable)?
            .clone();
        drop(initial);
        let (request, limits) = parse_route_request(&head, body, &route, &self.config.limits)?;
        let options = teeport_codec::LocalOptions {
            stream: request.local_options().stream,
            include_usage: request.local_options().include_usage,
        };
        let credential = head.take_credential().ok_or(Error::MissingCredential)?;
        let permit = pending.acquire().await.map_err(runtime_error)?;
        let worker = self.schema.clone().ok_or(Error::VerificationUnavailable)?;
        let (permit, transcript) = permit
            .blocking(move |_, cancelled| {
                request
                    .prepare_cancellable(&worker, cancelled)
                    .map_err(Error::from)
            })
            .await
            .map_err(runtime_error)?;
        let transcript = transcript?;
        let (permit, completion, lease) = match &self.backend {
            Backend::Production(p) => {
                let (permit, completion, lease, context) = p
                    .infer(
                        route.policy_route.as_str(),
                        transcript,
                        credential,
                        permit,
                        limits.clone(),
                    )
                    .await?;
                (permit, completion, Lease::Production(lease, context))
            }
            #[cfg(test)]
            Backend::Fixture(fixture) => {
                let (permit, completion) = fixture
                    .infer(transcript, credential, permit, limits.clone())
                    .await?;
                (permit, completion, Lease::Fixture)
            }
        };
        let response = teeport_api::encode_completion(
            &completion,
            options.stream,
            options.include_usage,
            &limits,
        )?;
        self.check_release(&lease, &permit)?;
        let deadline = match &lease {
            Lease::Production(lease, _) => lease.deadline().map_err(|_| Error::DeadlineExceeded)?,
            #[cfg(test)]
            Lease::Fixture => permit.deadline(),
        };
        let write_error = std::sync::Mutex::new(None);
        let release = async {
            let header = response_head(&response);
            let mut guarded = crate::release::GuardedWriter {
                inner: writer,
                check: Box::new(|| self.check_release(&lease, &permit)),
                started: progress,
                failure: &write_error,
            };
            let error = || {
                write_error
                    .lock()
                    .ok()
                    .and_then(|e| *e)
                    .unwrap_or(Error::InternalError)
            };
            guarded
                .write_all(header.as_bytes())
                .await
                .map_err(|_| error())?;
            for chunk in response
                .body()
                .as_bytes()
                .chunks(limits.replay_chunk_bytes as usize)
            {
                guarded.write_all(chunk).await.map_err(|_| error())?;
            }
            guarded.shutdown().await.map_err(|_| error())
        };
        // The resource permit and fixed policy lease remain owned for all writes.
        let result = tokio::time::timeout_at(
            deadline,
            permit.run_phase(teeport_runtime::Phase::Release, release),
        )
        .await
        .map_err(|_| Error::DeadlineExceeded)?
        .map_err(runtime_error)?;
        #[cfg(test)]
        if result.is_ok() {
            if let Backend::Fixture(fixture) = &self.backend {
                fixture.released();
            }
        }
        result
    }
}

fn parse_route_request(
    head: &teeport_api::AuditedHead,
    body: Vec<u8>,
    route: &teeport_foundation::config::RouteConfig,
    configured_limits: &Limits,
) -> Result<(teeport_codec::ValidatedRequest, Limits), Error> {
    let mut limits = configured_limits.clone();
    limits.output_tokens = limits.output_tokens.min(route.output_tokens);
    limits.default_output_tokens = limits.default_output_tokens.min(limits.output_tokens);
    limits.context_tokens = limits.context_tokens.min(route.context_tokens);
    let request = head.parse_chat(RequestBody::new(body, &limits)?, limits.clone())?;
    teeport_foundation::tokens::check_budget(
        u64::try_from(request.encoded_bytes()).map_err(|_| Error::ContextLengthExceeded)?,
        request.controls().max_tokens,
        limits.context_tokens,
        route.input_tokens,
        limits.output_tokens,
    )
    .map_err(|_| Error::ContextLengthExceeded)?;
    Ok((request, limits))
}

pub async fn serve(config: Config) -> Result<(), Failure> {
    crate::config::check(&config)?;
    let production = Production::new(&config)?;
    let schema = if config.routes.is_empty() {
        None
    } else {
        Some(crate::config::schema(&config)?)
    };
    let aliases = ModelAliases::from_policy_eligible(
        config
            .routes
            .iter()
            .map(|r| r.alias.as_str().to_owned())
            .collect(),
    )
    .map_err(|_| Failure::Config)?;
    let runtime = Runtime::new(
        config.limits.clone(),
        config.memory_budget_bytes,
        config.memory_headroom_bytes,
    )
    .map_err(|_| Failure::Runtime)?;
    let listeners = bind_all(&config.listen)?;
    let service = Arc::new(Service {
        config,
        runtime,
        aliases,
        schema,
        backend: Backend::Production(Box::new(production)),
        ready: AtomicBool::new(true),
    });
    run(service, listeners, shutdown_signal()).await
}

pub(crate) fn bind_all(addresses: &[SocketAddr]) -> Result<Vec<TcpListener>, Failure> {
    let mut result = Vec::new();
    for address in addresses {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(*address),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|_| Failure::Runtime)?;
        if address.is_ipv6() {
            socket.set_only_v6(true).map_err(|_| Failure::Runtime)?;
        }
        socket
            .set_reuse_address(true)
            .map_err(|_| Failure::Runtime)?;
        socket.set_nonblocking(true).map_err(|_| Failure::Runtime)?;
        socket
            .bind(&(*address).into())
            .map_err(|_| Failure::Runtime)?;
        socket.listen(128).map_err(|_| Failure::Runtime)?;
        let listener: std::net::TcpListener = socket.into();
        result.push(TcpListener::from_std(listener).map_err(|_| Failure::Runtime)?);
    }
    Ok(result)
}
pub(crate) async fn shutdown_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => (),
        _ = async { match &mut term { Some(s) => { s.recv().await; }, None => std::future::pending().await } } => (),
    }
}

pub(crate) async fn run(
    service: Arc<Service>,
    listeners: Vec<TcpListener>,
    stop: impl std::future::Future<Output = ()>,
) -> Result<(), Failure> {
    let slots = Arc::new(Semaphore::new(service.config.limits.connections as usize));
    let mut acceptors = JoinSet::new();
    let mut connections = JoinSet::new();
    let (accepted, mut intake) =
        tokio::sync::mpsc::channel(service.config.limits.connections as usize);
    for listener in listeners {
        let accepted = accepted.clone();
        let slots = slots.clone();
        acceptors.spawn(async move {
            loop {
                // The socket is accepted only while a complete pre-auth connection
                // reservation exists. The kernel backlog is finite.
                let slot = slots.clone().acquire_owned().await.map_err(|_| ())?;
                let (socket, peer) = listener.accept().await.map_err(|_| ())?;
                accepted.send((socket, peer, slot)).await.map_err(|_| ())?;
            }
            #[allow(unreachable_code)]
            Ok::<(), ()>(())
        });
    }
    drop(accepted);
    tokio::pin!(stop);
    let mut boundary = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => break,
            result = acceptors.join_next() => {
                if result.is_some() { break; }
            }
            _ = boundary.tick() => {
                match &service.backend {
                    Backend::Production(p) => {
                        if p.installed.lock().map_err(|_| Failure::Runtime)?.recheck().is_err() {
                            service.runtime.invalidate().map_err(|_| Failure::Runtime)?;
                        }
                    }
                    #[cfg(test)]
                    Backend::Fixture(_) => (),
                }
            }
            socket = intake.recv() => {
                let Some((socket, peer, slot)) = socket else { break; };
                let service = service.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    connection(service, socket, peer).await;
                });
            }
            _ = connections.join_next(), if !connections.is_empty() => (),
        }
    }
    service.ready.store(false, Ordering::Release);
    service.runtime.shutdown().map_err(|_| Failure::Runtime)?;
    acceptors.abort_all();
    connections.abort_all();
    while acceptors.join_next().await.is_some() {}
    while connections.join_next().await.is_some() {}
    service.runtime.drain().await.map_err(|_| Failure::Runtime)
}

async fn connection(service: Arc<Service>, socket: TcpStream, peer: SocketAddr) {
    let Ok(listener) = socket.local_addr() else {
        return;
    };
    let limits = service.config.limits.clone();
    let (mut reader, mut writer) = socket.into_split();
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    let reception = async {
        // Exact original-head bytes; no HTTP parser can normalize duplicates or
        // capture an unauthenticated request body ahead of reservation.
        loop {
            if raw.len() as u64 >= limits.header_bytes {
                return Err(Error::HeadersTooLarge);
            }
            let mut byte = [0u8; 1];
            if reader
                .read(&mut byte)
                .await
                .map_err(|_| Error::InvalidRequest)?
                != 1
            {
                return Err(Error::InvalidRequest);
            }
            raw.push(byte[0]);
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        teeport_api::validate_head(&raw, listener, peer, &limits)
    };
    let endpoint = |raw: &[u8]| {
        std::str::from_utf8(raw)
            .ok()
            .and_then(|s| s.lines().next().and_then(|s| s.split(' ').nth(1)))
            .and_then(Endpoint::for_path)
    };
    let audited = timeout(Duration::from_millis(limits.header_ms), reception).await;
    let head = match audited {
        Ok(Ok(head)) => head,
        other => {
            let error = match other {
                Ok(Err(e)) => e,
                _ => Error::RequestTimeout,
            };
            if let Ok(response) = PreparedResponse::error(error, endpoint(&raw), &limits) {
                let _ = write_fixed(&mut writer, &response, &limits).await;
            }
            return;
        }
    };
    drop(raw);
    if head.endpoint() != Endpoint::Chat {
        let response = match head.endpoint() {
            Endpoint::Health => PreparedResponse::health(&limits),
            Endpoint::Ready => {
                PreparedResponse::ready(service.ready.load(Ordering::Acquire), &limits)
            }
            Endpoint::Models => PreparedResponse::models(&service.aliases, &limits),
            Endpoint::Chat => unreachable!(),
        };
        if let Ok(response) = response {
            let _ = write_fixed(&mut writer, &response, &limits).await;
        }
        return;
    }
    let pending = match service.runtime.reserve() {
        Ok(p) => p,
        Err(e) => {
            if let Ok(response) =
                PreparedResponse::error(runtime_error(e), Some(Endpoint::Chat), &limits)
            {
                let _ = write_fixed(&mut writer, &response, &limits).await;
            }
            return;
        }
    };
    let mut body = zeroize::Zeroizing::new(vec![0; head.content_length() as usize]);
    match pending.during_body(reader.read_exact(&mut body)).await {
        Ok(Ok(_)) => (),
        _ => {
            if let Ok(response) =
                PreparedResponse::error(Error::RequestTimeout, Some(Endpoint::Chat), &limits)
            {
                let _ = write_fixed(&mut writer, &response, &limits).await;
            }
            return;
        }
    }
    let pending = match pending.body_received() {
        Ok(pending) => pending,
        Err(error) => {
            if let Ok(response) =
                PreparedResponse::error(runtime_error(error), Some(Endpoint::Chat), &limits)
            {
                let _ = write_fixed(&mut writer, &response, &limits).await;
            }
            return;
        }
    };
    let cancellation = pending.cancellation();
    let progress = AtomicBool::new(false);
    let operation = service.chat(
        head,
        std::mem::take(&mut *body),
        pending,
        &mut writer,
        &progress,
    );
    let result = {
        tokio::pin!(operation);
        tokio::select! {
            biased;
            _ = async { let mut byte = [0; 1]; let _ = reader.read(&mut byte).await; } => {
                // EOF, read errors and pipelining all cancel this single request.
                cancellation.cancel();
                return;
            }
            result = &mut operation => result,
        }
    };
    if let Err(error) = result {
        // Only actual accepted socket bytes mark a response as started.
        if !progress.load(Ordering::Acquire) {
            if let Ok(response) = PreparedResponse::error(error, Some(Endpoint::Chat), &limits) {
                let _ = write_fixed(&mut writer, &response, &limits).await;
                #[cfg(test)]
                if let Backend::Fixture(fixture) = &service.backend {
                    fixture.failed_response();
                }
            }
        }
    }
}

fn response_head(response: &PreparedResponse) -> String {
    let mut header = format!(
        "HTTP/1.1 {} {}\r\nConnection: close\r\n",
        response.status(),
        match response.status() {
            200 => "OK",
            _ => "Error",
        }
    );
    for (name, value) in response.headers() {
        header.push_str(name);
        header.push_str(": ");
        header.push_str(&value);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    header
}
async fn write_fixed(
    writer: &mut OwnedWriteHalf,
    response: &PreparedResponse,
    limits: &Limits,
) -> Result<(), Error> {
    timeout(Duration::from_millis(limits.release_ms), async {
        writer.write_all(response_head(response).as_bytes()).await?;
        writer.write_all(response.body().as_bytes()).await?;
        writer.shutdown().await
    })
    .await
    .map_err(|_| Error::DeadlineExceeded)?
    .map_err(|_| Error::InternalError)
}

#[cfg(test)]
mod token_tests {
    use super::*;
    use serde_json::json;

    fn config() -> Config {
        Config::parse(
            format!(
                "schema_version=1\npolicy_file=\"/etc/synthetic.json\"\npolicy_sha256=\"{}\"\n\
            [[routes]]\nalias=\"alias\"\nprotocol=\"venice-legacy\"\npolicy_route=\"route\"\n\
            context_tokens=32768\ninput_tokens=24576\noutput_tokens=128\n\
            token_estimator=\"utf8-bytes-v1\"\n",
                "1".repeat(64)
            )
            .as_bytes(),
        )
        .unwrap()
    }
    fn parse(
        value: &serde_json::Value,
        route: &teeport_foundation::config::RouteConfig,
        limits: &Limits,
    ) -> Result<(teeport_codec::ValidatedRequest, Limits), Error> {
        let body = serde_json::to_vec(value).unwrap();
        let head = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\
            Authorization: Bearer synthetic-only\r\nContent-Type: application/json\r\n\
            Content-Length: {}\r\n\r\n",
            body.len()
        );
        let head = teeport_api::validate_head(
            head.as_bytes(),
            "127.0.0.1:8787".parse().unwrap(),
            "127.0.0.1:12345".parse().unwrap(),
            limits,
        )
        .unwrap();
        parse_route_request(&head, body, route, limits)
    }

    #[tokio::test]
    async fn request_boundary_default_explicit_and_context_denials_send_nothing() {
        // The actual route parser gates a real local send oracle. No evidence,
        // route eligibility or hardware authorization is fabricated.
        let config = config();
        let route = &config.routes[0];
        let value = json!({"model":"alias","messages":[{"role":"user","content":"é\n\""}]});
        let (request, _) = parse(&value, route, &config.limits).unwrap();
        assert_eq!(request.controls().max_tokens, 128);
        let input = u64::try_from(request.encoded_bytes()).unwrap() + 256;
        let mut exact = route.clone();
        exact.input_tokens = input;
        exact.context_tokens = input + 128;
        let (request, _) = parse(&value, &exact, &config.limits).unwrap();
        assert_eq!(request.controls().max_tokens, 128);

        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let mut sends = 0;
        for case in 0..4 {
            let mut denied = exact.clone();
            let mut body = value.clone();
            match case {
                0 => denied.input_tokens -= 1,
                1 => denied.context_tokens -= 1, // default output is fully reserved
                2 => body["max_tokens"] = json!(129),
                _ => {
                    denied.context_tokens -= 1;
                    body["max_tokens"] = json!(128);
                }
            }
            let parsed = parse(&body, &denied, &config.limits);
            match parsed {
                Ok(_) => {
                    let mut socket = TcpStream::connect(address).await.unwrap();
                    socket.write_all(b"synthetic-send").await.unwrap();
                    sends += 1;
                }
                Err(error) => {
                    assert_eq!(
                        error,
                        if case == 2 {
                            Error::InvalidRequest
                        } else {
                            Error::ContextLengthExceeded
                        }
                    );
                }
            }
        }
        assert_eq!(sends, 0);
        assert!(timeout(Duration::from_millis(20), upstream.accept())
            .await
            .is_err());

        // A smaller explicit reservation fits where the output default did not.
        let mut narrower = exact;
        narrower.context_tokens -= 1;
        let mut explicit = value;
        explicit["max_tokens"] = json!(127);
        let (request, _) = parse(&explicit, &narrower, &config.limits).unwrap();
        assert_eq!(request.controls().max_tokens, 127);
        let mut socket = TcpStream::connect(address).await.unwrap();
        socket.write_all(b"synthetic-send").await.unwrap();
        sends += 1;
        let (mut accepted, _) = timeout(Duration::from_secs(1), upstream.accept())
            .await
            .unwrap()
            .unwrap();
        let mut bytes = [0; 14];
        accepted.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"synthetic-send");
        assert_eq!(sends, 1);
    }
}
