use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
use std::sync::{atomic::AtomicUsize, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The only destination override is compiled into unit tests. It preserves
/// normal hostname/certificate validation against a synthetic private test CA.
fn fixture_transport(address: SocketAddr, limits: Limits) -> Transport {
    let mut t = Transport::new(limits).unwrap();
    t.address = Some(address);
    t
}

struct Fixture {
    address: SocketAddr,
    root: Vec<u8>,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn new(response: Vec<u8>, stall: bool) -> Self {
        let fragment = response.len().max(1);
        Self::fragmented(response, stall, fragment).await
    }
    async fn fragmented(response: Vec<u8>, stall: bool, fragment: usize) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["acquisition.test".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                loop {
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..pos]);
                        let len = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length: ")
                                    .and_then(|n| n.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if request.len() >= pos + 4 + len {
                            break;
                        }
                    }
                    if request.len() > 9 * 1024 * 1024 {
                        break;
                    }
                }
                captured.lock().unwrap().push(request);
                for bytes in response.chunks(fragment) {
                    if tls.write_all(bytes).await.is_err() {
                        break;
                    }
                    if tls.flush().await.is_err() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                if stall {
                    // Close/drop from the client must promptly terminate this read.
                    let _ = tls.read(&mut buf).await;
                } else {
                    let _ = tls.shutdown().await;
                }
            }
        });
        Self {
            address,
            root: ca.der().to_vec(),
            requests,
            connections,
            task,
        }
    }
    fn venice(&self) -> VeniceEndpoint {
        VeniceEndpoint::from_admin(
            Origin::from_admin("https://acquisition.test", std::slice::from_ref(&self.root))
                .unwrap(),
            ExactPath::from_admin("/api/v1/tee/attestation").unwrap(),
        )
    }
    fn collateral(&self) -> CollateralEndpoint {
        CollateralEndpoint::from_admin(
            Origin::from_admin("https://acquisition.test", std::slice::from_ref(&self.root))
                .unwrap(),
            PathTemplate::from_admin("/collateral/", ".json").unwrap(),
            Media::Json,
        )
    }
    fn nvidia(&self) -> NvidiaEndpoint {
        NvidiaEndpoint::from_admin(
            Origin::from_admin("https://acquisition.test", std::slice::from_ref(&self.root))
                .unwrap(),
            ExactPath::from_admin("/v3/attest/gpu").unwrap(),
        )
    }
    fn nras(&self) -> NrasEndpoint {
        NrasEndpoint::from_admin(
            Origin::from_admin("https://acquisition.test", std::slice::from_ref(&self.root))
                .unwrap(),
            ExactPath::from_admin("/v3/attest/gpu").unwrap(),
        )
    }
    fn transport(&self) -> Transport {
        fixture_transport(self.address, Limits::default())
    }
}
fn response(headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out =
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{headers}\r\n").into_bytes();
    out.extend_from_slice(body);
    out
}
fn small() -> Vec<u8> {
    response("Content-Length: 2\r\n", b"{}")
}
fn segment() -> Segment {
    Segment::new("fixture-model").unwrap()
}

fn policy_transport(fixture: &Fixture) -> Transport {
    let policy = teeport_policy::Policy::parse(include_bytes!(
        "../../teeport-policy/fixtures/resource-policy.json"
    ))
    .unwrap();
    let effective = policy.verification_limits(&Limits::default()).unwrap();
    let mut transport = Transport::with_verification_limits(effective).unwrap();
    transport.address = Some(fixture.address);
    // Isolate byte/time oracles from concurrent tests that occupy all shared
    // slots. Production constructors always retain the process-wide limiter.
    transport.slots = Arc::new(Semaphore::new(4));
    transport
}

#[tokio::test]
async fn policy_body_caps_apply_by_role_before_accepting_bytes_and_no_extra_fetch_starts() {
    for (body, collateral, chunked, accepted) in [
        (32, false, false, true),
        (33, false, false, false),
        (16, true, false, true),
        (17, true, false, false),
        (32, false, true, true),
        (33, false, true, false),
        (16, true, true, true),
        (17, true, true, false),
    ] {
        let bytes = vec![b'x'; body];
        let wire = if chunked {
            response(
                "Transfer-Encoding: chunked\r\n",
                format!("{body:x}\r\n{}\r\n0\r\n\r\n", "x".repeat(body)).as_bytes(),
            )
        } else {
            response(&format!("Content-Length: {body}\r\n"), &bytes)
        };
        let fixture = Fixture::new(wire, false).await;
        let transport = policy_transport(&fixture);
        let context = transport.start().unwrap();
        let result = if collateral {
            transport
                .collateral(&context, &fixture.collateral(), &segment())
                .await
        } else {
            transport
                .venice(&context, &fixture.venice(), &segment())
                .await
        };
        assert_eq!(
            result.is_ok(),
            accepted,
            "body={body} collateral={collateral} chunked={chunked} error={:?}",
            result.as_ref().err()
        );
        if let Ok(acquired) = result {
            assert_eq!(acquired.bytes, bytes);
        }
        assert_eq!(context.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        let _occupied = transport.slots.acquire_many(4).await.unwrap();
        assert!(matches!(
            tokio::time::timeout(
                Duration::from_millis(20),
                transport.venice(&context, &fixture.venice(), &segment()),
            )
            .await
            .expect("exhausted context must not wait for a slot"),
            Err(Error::ResourceLimit)
        ));
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn policy_total_deadline_expires_before_any_dns_connection_or_attempt() {
    let fixture = Fixture::new(small(), false).await;
    let mut transport = policy_transport(&fixture);
    let resolutions = Arc::new(AtomicUsize::new(0));
    let count = resolutions.clone();
    transport.resolver = Some(Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Err(Error::Unavailable)
    }));
    let context = transport.start().unwrap();
    assert_eq!(context.deadline() - Instant::now(), Duration::from_secs(2));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(matches!(
        transport
            .venice(&context, &fixture.venice(), &segment())
            .await,
        Err(Error::Deadline)
    ));
    assert_eq!(context.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(resolutions.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 0);
    assert!(fixture.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn approved_per_fetch_timeout_includes_stalled_headers_and_body_and_post_never_retries() {
    for (post, partial_body) in [(false, false), (false, true), (true, false)] {
        let response = if partial_body {
            response("Content-Length: 8\r\n", b"{")
        } else {
            Vec::new()
        };
        let fixture = Fixture::new(response, true).await;
        let transport = policy_transport(&fixture);
        assert_eq!(transport.fetch_timeout, Duration::from_secs(1));
        let context = transport.start().unwrap();
        let started = Instant::now();
        let result = if post {
            transport
                .nras(&context, &fixture.nras(), b"{}".to_vec())
                .await
        } else {
            transport
                .venice(&context, &fixture.venice(), &segment())
                .await
        };
        assert!(matches!(result, Err(Error::Deadline)));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.requests.lock().unwrap().len(), 1);
        assert_eq!(context.attempts.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn tls_request_scoped_credentials_and_nonce_context_isolation() {
    let f = Fixture::new(small(), false).await;
    let t = f.transport();
    let a = t
        .start_with_credential(Credential::new("ephemeral-canary-a".into()).unwrap())
        .unwrap();
    let b = t
        .start_with_credential(Credential::new("ephemeral-canary-b".into()).unwrap())
        .unwrap();
    assert_ne!(a.nonce(), b.nonce());
    assert_ne!(a.identity(), b.identity());
    let endpoint = f.venice();
    let model = segment();
    let (a_result, b_result) = tokio::join!(
        t.venice(&a, &endpoint, &model),
        t.venice(&b, &endpoint, &model)
    );
    let a_result = a_result.unwrap();
    let b_result = b_result.unwrap();
    assert_eq!(a_result.bytes, b"{}");
    assert_eq!(a_result.nonce, *a.nonce());
    assert_eq!(b_result.context_identity, *b.identity());
    t.collateral(&a, &f.collateral(), &segment()).await.unwrap();
    t.nvidia_keys(&b, &f.nvidia()).await.unwrap();
    t.nras(&b, &f.nras(), b"{}".to_vec()).await.unwrap();
    let requests = f.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    for r in &requests[..2] {
        let r = String::from_utf8_lossy(r);
        assert!(r.starts_with("GET /api/v1/tee/attestation?model=fixture-model&nonce="));
        assert!(r.contains("host: acquisition.test"));
        assert!(r.contains("accept-encoding: identity"));
        let n_a = r.matches("ephemeral-canary-a").count();
        let n_b = r.matches("ephemeral-canary-b").count();
        assert_eq!(n_a + n_b, 1);
        assert!(r.contains(&hex_nonce(if n_a == 1 { a.nonce() } else { b.nonce() })));
    }
    for r in &requests[2..] {
        let r = String::from_utf8_lossy(r).to_ascii_lowercase();
        assert!(!r.contains("authorization") && !r.contains("canary"));
    }
    assert!(requests[4].starts_with(b"POST /v3/attest/gpu HTTP/1.1"));
}

#[tokio::test]
async fn wrong_root_is_rejected_before_http() {
    let f = Fixture::new(small(), false).await;
    let other = Fixture::new(small(), false).await;
    let t = f.transport();
    assert!(t
        .venice(&t.start().unwrap(), &other.venice(), &segment())
        .await
        .is_err());
    assert!(f.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn redirects_never_follow_even_same_origin_and_errors_omit_canaries() {
    for location in [
        "https://other.test/secrets",
        "https://acquisition.test/wrong",
        "http://acquisition.test/",
        "https://user:canary@acquisition.test/",
    ] {
        let wire = format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 17\r\n\r\nerror-body-canary");
        let f = Fixture::new(wire.into_bytes(), false).await;
        let t = f.transport();
        let error = t
            .venice(&t.start().unwrap(), &f.venice(), &segment())
            .await
            .err()
            .unwrap();
        assert_eq!(
            format!("{error:?}:{error}"),
            "Unavailable:verifier_unavailable"
        );
        assert_eq!(f.connections.load(Ordering::SeqCst), 1);
    }
    let f = Fixture::new(
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 17\r\n\r\nerror-body-canary".to_vec(),
        false,
    )
    .await;
    let t = f.transport();
    let error = t
        .venice(&t.start().unwrap(), &f.venice(), &segment())
        .await
        .err()
        .unwrap();
    assert_eq!(error, Error::Unavailable);
    assert!(!format!("{error:?}:{error}").contains("canary"));
}

#[tokio::test]
async fn header_bytes_count_compression_and_large_chunked_body_reject() {
    let cases = [
        response(&format!("X-Huge: {}\r\nContent-Length: 2\r\n", "x".repeat(17000)), b"{}"),
        response(&format!("{}Content-Length: 2\r\n", "X-A: b\r\n".repeat(65)), b"{}"),
        response("Content-Encoding: gzip\r\nContent-Length: 2\r\n", b"{}"),
        response("Content-Length: 8388609\r\n", b""),
        response("Transfer-Encoding: chunked\r\n", &{
            let mut body = b"800001\r\n".to_vec();
            body.extend(vec![b'x'; 8_388_609]); body.extend_from_slice(b"\r\n0\r\n\r\n"); body
        }),
        response("Transfer-Encoding: chunked\r\n", b"1\r\nx\r\n0\r\nX-Trailer: no\r\n\r\n"),
        response("Content-Type: application/json\r\nContent-Length: 2\r\n", b"{}"),
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
    ];
    for wire in cases {
        let f = Fixture::new(wire, false).await;
        let t = f.transport();
        assert!(t
            .venice(&t.start().unwrap(), &f.venice(), &segment())
            .await
            .is_err());
        assert_eq!(f.connections.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn slow_chunked_body_deadline_and_cancel_drop_connection() {
    let f = Fixture::new(
        response("Transfer-Encoding: chunked\r\n", b"1\r\nx\r\n"),
        true,
    )
    .await;
    let t = f.transport();
    let mut c = t.start().unwrap();
    c.deadline = Instant::now() + Duration::from_millis(150);
    assert_eq!(
        t.venice(&c, &f.venice(), &segment()).await.err(),
        Some(Error::Deadline)
    );
    let c = t.start().unwrap();
    let endpoint = f.venice();
    let model = segment();
    let fetch = t.venice(&c, &endpoint, &model);
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.cancel();
    };
    let (result, ()) = tokio::join!(fetch, cancel);
    assert_eq!(result.err(), Some(Error::Cancelled));
    let permits = tokio::time::timeout(Duration::from_secs(2), t.slots.acquire_many(4))
        .await
        .unwrap()
        .unwrap();
    drop(permits);
    let cancelled = t.start().unwrap();
    cancelled.cancel();
    let before = f.connections.load(Ordering::SeqCst);
    assert_eq!(
        t.venice(&cancelled, &endpoint, &model).await.err(),
        Some(Error::Cancelled)
    );
    assert_eq!(before, f.connections.load(Ordering::SeqCst));
}

#[tokio::test]
async fn attempt_aggregate_limits_and_ambiguous_post_never_retry() {
    let f = Fixture::new(small(), false).await;
    let t = f.transport();
    let c = t.start().unwrap();
    c.attempts.store(16, Ordering::SeqCst);
    assert_eq!(
        t.venice(&c, &f.venice(), &segment()).await.err(),
        Some(Error::ResourceLimit)
    );
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
    let mut expired = t.start().unwrap();
    expired.deadline = Instant::now() - Duration::from_millis(1);
    assert_eq!(
        t.venice(&expired, &f.venice(), &segment()).await.err(),
        Some(Error::Deadline)
    );
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
    let c = t.start().unwrap();
    c.bytes.store(16_777_215, Ordering::SeqCst);
    assert!(t.venice(&c, &f.venice(), &segment()).await.is_err());
    let ambiguous = Fixture::new(Vec::new(), false).await;
    let t = ambiguous.transport();
    let c = t.start().unwrap();
    assert!(t.nras(&c, &ambiguous.nras(), b"{}".to_vec()).await.is_err());
    assert_eq!(ambiguous.connections.load(Ordering::SeqCst), 1);
    assert_eq!(c.attempts.load(Ordering::SeqCst), 1);
}

#[test]
fn no_untrusted_url_or_nonpublic_destination() {
    let key = KeyPair::generate().unwrap();
    let ca = CertificateParams::new(vec![])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let roots = [ca.der().to_vec()];
    for origin in [
        "http://acquisition.test",
        "https://user:pass@acquisition.test",
        "https://acquisition.test:444",
        "https://acquisition.test/path",
        "https://acquisition.test?token=x",
        "https://acquisition.test#x",
        "https://127.0.0.1",
        "https://[::1]",
        "https://localhost",
    ] {
        assert!(Origin::<Venice>::from_admin(origin, &roots).is_err());
    }
    for path in [
        "//host/path",
        "/../a",
        "/a/./b",
        "/%2f",
        "/a?x",
        "/a#x",
        "/a\\b",
    ] {
        assert!(ExactPath::from_admin(path).is_err());
    }
    for value in ["..", "//host", "https://host", "x%2fy", "x?token=y", "x@y"] {
        assert!(Segment::new(value).is_err());
    }
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "192.168.0.1",
        "100.64.0.1",
        "224.0.0.1",
        "198.18.0.1",
        "192.0.2.1",
        "::",
        "::1",
        "::ffff:8.8.8.8",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2002:0808:0808::",
        "64:ff9b::808:808",
        "3fff::1",
    ] {
        assert!(!public_ip(ip.parse().unwrap()), "{ip}");
    }
    assert!(public_ip("8.8.8.8".parse().unwrap()));
    assert!(public_ip("2606:4700:4700::1111".parse().unwrap()));
}

#[tokio::test]
async fn evidence_url_exact_path_origin_and_role_do_not_change() {
    let f = Fixture::new(small(), false).await;
    let endpoint = f.collateral();
    let segment = Segment::new("fixture").unwrap();
    endpoint
        .validate_evidence_url("https://acquisition.test/collateral/fixture.json", &segment)
        .unwrap();
    for url in [
        "https://other.test/collateral/fixture.json",
        "https://acquisition.test/collateral/wrong.json",
        "http://acquisition.test/collateral/fixture.json",
        "https://user:token@acquisition.test/collateral/fixture.json",
        "https://acquisition.test/collateral/fixture.json?x=y",
        "https://acquisition.test/collateral/fixture.json#fragment",
    ] {
        assert_eq!(
            endpoint.validate_evidence_url(url, &segment),
            Err(Error::NetworkForbidden)
        );
    }
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
}

#[test]
fn ambient_proxies_are_ignored_in_isolated_process() {
    if std::env::var_os("TEEPORT_ACQUISITION_PROXY_CHILD").is_some() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let f = Fixture::new(small(), false).await;
            let t = f.transport();
            t.venice(&t.start().unwrap(), &f.venice(), &segment())
                .await
                .unwrap();
            assert_eq!(f.requests.lock().unwrap().len(), 1);
        });
        return;
    }
    // No process-global environment mutation in the concurrent test runner.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::ambient_proxies_are_ignored_in_isolated_process",
        ])
        .env("TEEPORT_ACQUISITION_PROXY_CHILD", "1")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env("http_proxy", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("all_proxy", "http://127.0.0.1:9")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .status()
        .unwrap();
    assert!(status.success());
}

#[tokio::test]
async fn hostname_validation_header_deadline_and_no_get_retry() {
    let f = Fixture::new(Vec::new(), true).await;
    let mut t = f.transport();
    t.limits.upstream_header_ms = 100;
    let error = t
        .venice(&t.start().unwrap(), &f.venice(), &segment())
        .await
        .err()
        .unwrap();
    assert_eq!(error, Error::Deadline);
    assert_eq!(f.connections.load(Ordering::SeqCst), 1);
    let permits = tokio::time::timeout(Duration::from_secs(2), t.slots.acquire_many(4))
        .await
        .unwrap()
        .unwrap();
    drop(permits);

    let f = Fixture::new(small(), false).await;
    let t = f.transport();
    let endpoint = VeniceEndpoint::from_admin(
        Origin::from_admin("https://wrong-host.test", std::slice::from_ref(&f.root)).unwrap(),
        ExactPath::from_admin("/evidence").unwrap(),
    );
    assert!(t
        .venice(&t.start().unwrap(), &endpoint, &segment())
        .await
        .is_err());
    assert!(f.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn bounded_tls_handshake_and_queued_cancellation() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let f = Fixture::new(small(), false).await;
    let mut t = fixture_transport(address, Limits::default());
    t.limits.connect_ms = 100;
    let stall = tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    assert_eq!(
        t.venice(&t.start().unwrap(), &f.venice(), &segment())
            .await
            .err(),
        Some(Error::Deadline)
    );
    stall.abort();
    let slots = t.slots.acquire_many(4).await.unwrap();
    let c = t.start().unwrap();
    let endpoint = f.venice();
    let model = segment();
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.cancel();
    };
    let (result, ()) = tokio::join!(t.venice(&c, &endpoint, &model), cancel);
    assert_eq!(result.err(), Some(Error::Cancelled));
    assert_eq!(c.attempts.load(Ordering::SeqCst), 0);
    drop(slots);
}

#[tokio::test]
async fn per_object_and_aggregate_wire_boundaries_are_exact() {
    let wire = response("Content-Length: 2\r\n", b"{}");
    let wire_len = wire.len() as u64;
    for allowance in [wire_len - 1, wire_len, wire_len + 1] {
        let f = Fixture::new(wire.clone(), false).await;
        let t = f.transport();
        let c = t.start().unwrap();
        c.bytes
            .store(t.limits.verification_bytes - allowance, Ordering::SeqCst);
        let result = t.venice(&c, &f.venice(), &segment()).await;
        assert_eq!(result.is_ok(), allowance >= wire_len);
        assert!(c.bytes.load(Ordering::SeqCst) <= t.limits.verification_bytes);
    }
    for body_len in [7, 8, 9] {
        let body = vec![b'x'; body_len];
        let f = Fixture::new(
            response(&format!("Content-Length: {body_len}\r\n"), &body),
            false,
        )
        .await;
        let mut t = f.transport();
        t.limits.evidence_bytes = 8;
        t.limits.collateral_bytes = 8;
        let result = t.venice(&t.start().unwrap(), &f.venice(), &segment()).await;
        assert_eq!(result.is_ok(), body_len <= 8);
    }
}

#[tokio::test]
async fn aggregate_budget_is_reserved_across_concurrent_readers() {
    use crate::wire::Bounded;
    let t = Transport::new(Limits::default()).unwrap();
    let c = t.start().unwrap();
    let data = small();
    let max = (data.len() + 1) as u64;
    let mut first = Bounded::new(data.as_slice(), 16384, 64, 10000, &c, max);
    let mut second = Bounded::new(data.as_slice(), 16384, 64, 10000, &c, max);
    let mut a = Vec::new();
    let mut b = Vec::new();
    let _ = tokio::join!(first.read_to_end(&mut a), second.read_to_end(&mut b));
    assert_eq!(c.bytes.load(Ordering::SeqCst), max);
    assert!(a.len() + b.len() <= max as usize);
}

#[tokio::test]
async fn query_collateral_paths_and_process_wide_concurrency() {
    let f = Fixture::new(small(), false).await;
    let t = f.transport();
    let other = f.transport();
    assert!(Arc::ptr_eq(&t.slots, &other.slots));
    let endpoint = CollateralQueryEndpoint::from_admin(
        Origin::from_admin("https://acquisition.test", std::slice::from_ref(&f.root)).unwrap(),
        ExactPath::from_admin("/tdx/certification/v4/tcb").unwrap(),
        &[("encoding", "der")],
        Some("fmspc"),
        Media::Json,
    )
    .unwrap();
    let fmspc = Segment::new("001122334455").unwrap();
    endpoint
        .validate_evidence_url(
            "https://acquisition.test/tdx/certification/v4/tcb?encoding=der&fmspc=001122334455",
            Some(&fmspc),
        )
        .unwrap();
    assert!(endpoint
        .validate_evidence_url(
            "https://evil.test/tdx/certification/v4/tcb?fmspc=001122334455",
            Some(&fmspc)
        )
        .is_err());
    assert!(t
        .collateral_query(&t.start().unwrap(), &endpoint, None)
        .await
        .is_err());
    let all = t.slots.acquire_many(4).await.unwrap();
    let c = other
        .start_with_credential(Credential::new("must-not-reach-collateral".into()).unwrap())
        .unwrap();
    let result = tokio::time::timeout(
        Duration::from_millis(30),
        other.collateral_query(&c, &endpoint, Some(&fmspc)),
    )
    .await;
    assert!(result.is_err());
    assert_eq!(c.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
    drop(all);
    other
        .collateral_query(&c, &endpoint, Some(&fmspc))
        .await
        .unwrap();
    let requests = f.requests.lock().unwrap();
    assert!(requests[0]
        .starts_with(b"GET /tdx/certification/v4/tcb?encoding=der&fmspc=001122334455 HTTP/1.1"));
    assert!(!String::from_utf8_lossy(&requests[0]).contains("must-not-reach"));
}

#[test]
fn unsupported_limits_fail_closed() {
    for limits in [
        Limits {
            verification_ms: 30_001,
            ..Limits::default()
        },
        Limits {
            verification_fetches: 17,
            ..Limits::default()
        },
        Limits {
            verification_fetch_concurrency: 5,
            ..Limits::default()
        },
        Limits {
            safe_fetch_attempts: 3,
            ..Limits::default()
        },
        Limits {
            header_count: 65,
            ..Limits::default()
        },
        Limits {
            header_bytes: 16_385,
            ..Limits::default()
        },
    ] {
        assert!(Transport::new(limits).is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_contexts_cannot_replenish_stalled_resolver_work() {
    use std::sync::Condvar;
    struct Release(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap() = true;
            self.0 .1.notify_all();
        }
    }
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Release(gate.clone());
    let active = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let f = Fixture::new(small(), false).await;
    let mut t = f.transport();
    t.resolver = Some(Arc::new({
        let active = active.clone();
        let calls = calls.clone();
        move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            active.fetch_add(1, Ordering::SeqCst);
            let mut released = gate.0.lock().unwrap();
            while !*released {
                released = gate.1.wait(released).unwrap();
            }
            active.fetch_sub(1, Ordering::SeqCst);
            Ok(vec!["8.8.8.8:443".parse().unwrap()])
        }
    }));
    let endpoint = f.venice();
    let model = segment();
    // Abandon four actual acquisitions while their blocking closures stay alive.
    for n in 1..=4 {
        let c = t.start().unwrap();
        let cancel = async {
            tokio::time::timeout(Duration::from_secs(2), async {
                while calls.load(Ordering::SeqCst) < n {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            c.cancel();
        };
        let (result, ()) = tokio::join!(t.venice(&c, &endpoint, &model), cancel);
        assert_eq!(result.err(), Some(Error::Cancelled));
    }
    assert_eq!(active.load(Ordering::SeqCst), 4);
    for _ in 0..64 {
        let fresh = t.start().unwrap();
        assert_eq!(
            t.venice(&fresh, &endpoint, &model).await.err(),
            Some(Error::ResourceLimit)
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(active.load(Ordering::SeqCst), 4);
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
    // All allowance returns only after the underlying NSS-equivalent work exits.
    drop(release);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match crate::resolver::lookup(|| Ok(Vec::new())).await {
                Ok(_) => break,
                Err(Error::ResourceLimit) => tokio::task::yield_now().await,
                Err(_) => panic!("unexpected resolver failure"),
            }
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while active.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn raw_ambiguous_or_unsupported_framing_never_acquires() {
    let cases: &[(&str, &[u8])] = &[
        (
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        ("Content-Length: 2\r\nContent-Length: 2\r\n", b"{}"),
        ("Content-Length: 2\r\ncOnTeNt-LeNgTh: 2\r\n", b"{}"),
        ("Content-Length: 2\r\nContent-Length: 3\r\n", b"{}"),
        ("Content-Length: 2, 2\r\n", b"{}"),
        ("Content-Length: 02\r\n", b"{}"),
        ("Content-Length: +2\r\n", b"{}"),
        ("Content-Length: 18446744073709551616\r\n", b"{}"),
        ("Transfer-Encoding: gzip\r\n", b"{}"),
        (
            "Transfer-Encoding: gzip, chunked\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding: chunked, chunked\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        (
            "Transfer-Encoding: chunked; x=y\r\n",
            b"2\r\n{}\r\n0\r\n\r\n",
        ),
        ("", b"{}"),
    ];
    for (headers, body) in cases {
        // Test both coalesced and byte-fragmented TLS response delivery.
        for fragment in [usize::MAX, 1] {
            let f = Fixture::fragmented(response(headers, body), false, fragment).await;
            let t = f.transport();
            assert!(t
                .venice(&t.start().unwrap(), &f.venice(), &segment())
                .await
                .is_err());
            assert_eq!(f.connections.load(Ordering::SeqCst), 1);
        }
    }
    for wire in [
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\nContent-Length: 2\r\n\r\n{}"
            .as_slice(),
    ] {
        let f = Fixture::new(wire.to_vec(), false).await;
        let t = f.transport();
        assert!(t
            .venice(&t.start().unwrap(), &f.venice(), &segment())
            .await
            .is_err());
    }
    for (headers, body) in [
        ("Content-Length: 2\r\n", b"{}".as_slice()),
        (
            "Transfer-Encoding: ChUnKeD\r\n",
            b"2\r\n{}\r\n0\r\n\r\n".as_slice(),
        ),
    ] {
        let f = Fixture::fragmented(response(headers, body), false, 1).await;
        let t = f.transport();
        assert_eq!(
            t.venice(&t.start().unwrap(), &f.venice(), &segment())
                .await
                .unwrap()
                .bytes,
            b"{}"
        );
    }
}

#[tokio::test]
async fn invalid_raw_header_never_reaches_hyper_even_across_every_split() {
    use std::{
        io,
        pin::Pin,
        task::{Context as TaskContext, Poll},
    };
    use tokio::io::{AsyncRead, ReadBuf};
    struct Fragmented<'a>(&'a [u8], usize);
    impl AsyncRead for Fragmented<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            let count = this.0.len().min(this.1).min(out.remaining());
            out.put_slice(&this.0[..count]);
            this.0 = &this.0[count..];
            Poll::Ready(Ok(()))
        }
    }
    let wire = response("Content-Length: 2\r\nContent-Length: 2\r\n", b"{}");
    let t = Transport::new(Limits::default()).unwrap();
    for fragment in 1..=wire.len() {
        let c = t.start().unwrap();
        let mut bounded =
            crate::wire::Bounded::new(Fragmented(&wire, fragment), 16384, 64, 10000, &c, 10000);
        let mut delivered = Vec::new();
        assert!(bounded.read_to_end(&mut delivered).await.is_err());
        assert!(delivered.is_empty());
    }
}

#[tokio::test]
async fn nested_blob_urls_and_oversized_origins_reject_at_input_boundary() {
    let f = Fixture::new(small(), false).await;
    let roots = [f.root.clone()];
    let endpoint = f.collateral();
    let query_endpoint = CollateralQueryEndpoint::from_admin(
        Origin::from_admin("https://acquisition.test", &roots).unwrap(),
        ExactPath::from_admin("/collateral").unwrap(),
        &[],
        Some("artifact"),
        Media::Json,
    )
    .unwrap();
    let segment = Segment::new("fixture").unwrap();
    let mut cases: Vec<String> = [1, 2, 20, 10_000]
        .into_iter()
        .map(|depth| format!("{}https://example.com/", "blob:".repeat(depth)))
        .collect();
    cases.push(format!("https://{}", "a".repeat(2041)));
    cases.push(format!("https://acquisition.test/{}", "a".repeat(4096)));
    for input in cases {
        assert!(!bounded_https(&input, 2048));
        assert!(matches!(
            Origin::<Venice>::from_admin(&input, &roots),
            Err(Error::PolicyInvalid)
        ));
        assert!(matches!(
            Origin::<Collateral>::from_admin(&input, &roots),
            Err(Error::PolicyInvalid)
        ));
        assert!(matches!(
            Origin::<Nvidia>::from_admin(&input, &roots),
            Err(Error::PolicyInvalid)
        ));
        assert_eq!(
            endpoint.validate_evidence_url(&input, &segment),
            Err(Error::NetworkForbidden)
        );
        assert_eq!(
            query_endpoint.validate_evidence_url(&input, Some(&segment)),
            Err(Error::NetworkForbidden)
        );
    }
    // These are byte bounds, including Unicode; no string-boundary slicing panic.
    assert!(!bounded_https("https:/é", 2048));
    assert!(bounded_https(
        &format!("https://{}", "a".repeat(2040)),
        2048
    ));
    assert!(!bounded_https(
        &format!("https://{}", "a".repeat(2041)),
        2048
    ));
    assert_eq!(f.connections.load(Ordering::SeqCst), 0);
}
