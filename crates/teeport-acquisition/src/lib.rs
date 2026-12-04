//! Bounded acquisition of untrusted bytes. This crate cannot admit or dispatch inference.
//!
//! Reqwest builds the closed request. Its public HTTP/1 client builder does not
//! expose parser buffer/header limits. The request is therefore sent over the
//! unmodified Hyper HTTP/1 engine with explicit parser limits and a bounded
//! plaintext IO wrapper, over manually rooted Rustls. There is no connection pool,
//! proxy, redirect, decompressor, cookie store or implicit retry layer.

mod inference;
mod resolver;
mod wire;
mod write_gate;
pub use inference::InferenceError;

use http_body_util::BodyExt;
use hyper::body::Body as _;
use rand_core::{OsRng, RngCore};
use reqwest::{header, Url};
use rustls::{
    pki_types::{CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::Duration,
};
use teeport_foundation::limits::Limits;
use tokio::{
    sync::{Notify, Semaphore},
    time::{timeout_at, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("network_forbidden")]
    NetworkForbidden,
    #[error("policy_invalid")]
    PolicyInvalid,
    #[error("resource_limit")]
    ResourceLimit,
    #[error("verifier_unavailable")]
    Unavailable,
    #[error("evidence_malformed")]
    Malformed,
    #[error("cancelled")]
    Cancelled,
    #[error("admission_expired")]
    Deadline,
}

/// Non-formatting, non-serializing request credential; never stored in a client.
///
/// ```compile_fail
/// let credential = teeport_acquisition::Credential::new("synthetic".into()).unwrap();
/// println!("{credential:?}");
/// ```
pub struct Credential(Zeroizing<String>);
impl Credential {
    pub fn new(token: String) -> Result<Self, Error> {
        let token = Zeroizing::new(token);
        if token.is_empty()
            || token.len() > 4096
            || !token
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b',')
        {
            return Err(Error::Malformed);
        }
        Ok(Self(token))
    }
}

/// These role markers have no inference counterpart.
pub enum Venice {}
pub enum Collateral {}
pub enum Nvidia {}

/// Trusted administrator-selected HTTPS DNS origin. Evidence cannot create one.
/// The caller must authenticate immutable policy/root bytes before construction.
pub struct Origin<R> {
    base: Url,
    tls: Arc<ClientConfig>,
    _role: std::marker::PhantomData<R>,
}
impl<R> Origin<R> {
    pub fn from_admin(origin: &str, roots_der: &[Vec<u8>]) -> Result<Self, Error> {
        if !bounded_https(origin, 2048) {
            return Err(Error::PolicyInvalid);
        }
        let base = Url::parse(origin).map_err(|_| Error::PolicyInvalid)?;
        let host = base.host_str().ok_or(Error::PolicyInvalid)?;
        if base.scheme() != "https"
            || base.port_or_known_default() != Some(443)
            || !base.username().is_empty()
            || base.password().is_some()
            || base.path() != "/"
            || base.query().is_some()
            || base.fragment().is_some()
            || !dns_name(host)
            || roots_der.is_empty()
            || roots_der.len() > 8
        {
            return Err(Error::PolicyInvalid);
        }
        let mut roots = RootCertStore::empty();
        for der in roots_der {
            if der.is_empty() || der.len() > 64 * 1024 {
                return Err(Error::PolicyInvalid);
            }
            roots
                .add(CertificateDer::from(der.clone()))
                .map_err(|_| Error::PolicyInvalid)?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::PolicyInvalid)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            base,
            tls: Arc::new(tls),
            _role: std::marker::PhantomData,
        })
    }
}
// Check scheme and input size before invoking a URL parser. Evidence URL inputs
// are only compared with an already selected endpoint, never parsed for origins.
fn bounded_https(value: &str, max: usize) -> bool {
    value.len() <= max
        && value
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}
fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Exact reviewed origin-form path, with no percent escapes, query or wildcard.
pub struct ExactPath(String);
impl ExactPath {
    pub fn from_admin(path: &str) -> Result<Self, Error> {
        if path.len() > 1024
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.split('/').any(|p| p == "." || p == "..")
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        {
            return Err(Error::PolicyInvalid);
        }
        Ok(Self(path.to_owned()))
    }
}

/// A bounded opaque path segment, not a URL or host.
pub struct Segment(String);
impl Segment {
    pub fn new(value: &str) -> Result<Self, Error> {
        if value.is_empty()
            || value.len() > 256
            || value == "."
            || value == ".."
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::NetworkForbidden);
        }
        Ok(Self(value.to_owned()))
    }
}

/// An approved single-segment path template. Substitutions cannot escape the path.
pub struct PathTemplate {
    prefix: ExactPath,
    suffix: String,
}
impl PathTemplate {
    pub fn from_admin(prefix: &str, suffix: &str) -> Result<Self, Error> {
        let prefix = ExactPath::from_admin(prefix)?;
        if !prefix.0.ends_with('/')
            || suffix.len() > 128
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            || suffix.split('/').any(|p| p == "." || p == "..")
        {
            return Err(Error::PolicyInvalid);
        }
        Ok(Self {
            prefix,
            suffix: suffix.to_owned(),
        })
    }
    fn expand(&self, segment: &Segment) -> String {
        format!("{}{}{}", self.prefix.0, segment.0, self.suffix)
    }
}

pub struct VeniceEndpoint {
    origin: Origin<Venice>,
    path: ExactPath,
}
pub struct CollateralEndpoint {
    origin: Origin<Collateral>,
    path: PathTemplate,
    media: Media,
}
/// Fixed collateral path with administrator-fixed queries and, optionally, one
/// bounded substitution. Supports PCS/PCCS query paths without accepting URLs.
pub struct CollateralQueryEndpoint {
    origin: Origin<Collateral>,
    path: ExactPath,
    fixed: Vec<(String, String)>,
    variable: Option<String>,
    media: Media,
}
pub struct NvidiaEndpoint {
    origin: Origin<Nvidia>,
    path: ExactPath,
}
pub struct NrasEndpoint {
    origin: Origin<Nvidia>,
    path: ExactPath,
}
#[derive(Clone, Copy)]
pub enum Media {
    Json,
    Der,
    Pem,
    OctetStream,
    Jwt,
}
impl Media {
    fn value(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Der => "application/pkix-crl",
            Self::Pem => "application/x-pem-file",
            Self::OctetStream => "application/octet-stream",
            Self::Jwt => "application/jwt",
        }
    }
}
impl VeniceEndpoint {
    pub fn from_admin(origin: Origin<Venice>, path: ExactPath) -> Self {
        Self { origin, path }
    }
}
impl CollateralEndpoint {
    pub fn from_admin(origin: Origin<Collateral>, path: PathTemplate, media: Media) -> Self {
        Self {
            origin,
            path,
            media,
        }
    }
    /// Evidence URLs are compared against a previously selected role/path; they
    /// never select a trust root, network destination, or endpoint role.
    pub fn validate_evidence_url(&self, value: &str, segment: &Segment) -> Result<(), Error> {
        if !bounded_https(value, 4096) {
            return Err(Error::NetworkForbidden);
        }
        let mut expected = self.origin.base.clone();
        expected.set_path(&self.path.expand(segment));
        if value != expected.as_str() {
            return Err(Error::NetworkForbidden);
        }
        Ok(())
    }
}
impl CollateralQueryEndpoint {
    pub fn from_admin(
        origin: Origin<Collateral>,
        path: ExactPath,
        fixed: &[(&str, &str)],
        variable: Option<&str>,
        media: Media,
    ) -> Result<Self, Error> {
        let valid_key = |key: &str| {
            !key.is_empty()
                && key.len() <= 32
                && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if fixed.len() > 8
            || variable.is_some_and(|key| !valid_key(key))
            || fixed.iter().enumerate().any(|(n, (key, value))| {
                !valid_key(key)
                    || Segment::new(value).is_err()
                    || fixed[..n].iter().any(|(other, _)| other == key)
                    || variable == Some(*key)
            })
        {
            return Err(Error::PolicyInvalid);
        }
        Ok(Self {
            origin,
            path,
            fixed: fixed
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            variable: variable.map(str::to_owned),
            media,
        })
    }
    fn url(&self, value: Option<&Segment>) -> Result<Url, Error> {
        if self.variable.is_some() != value.is_some() {
            return Err(Error::NetworkForbidden);
        }
        let mut url = self.origin.base.clone();
        url.set_path(&self.path.0);
        if !self.fixed.is_empty() || self.variable.is_some() {
            let mut query = url.query_pairs_mut();
            for (key, value) in &self.fixed {
                query.append_pair(key, value);
            }
            if let (Some(key), Some(value)) = (&self.variable, value) {
                query.append_pair(key, &value.0);
            }
        }
        Ok(url)
    }
    pub fn validate_evidence_url(&self, url: &str, value: Option<&Segment>) -> Result<(), Error> {
        if !bounded_https(url, 4096) {
            return Err(Error::NetworkForbidden);
        }
        if url != self.url(value)?.as_str() {
            return Err(Error::NetworkForbidden);
        }
        Ok(())
    }
}
impl NvidiaEndpoint {
    pub fn from_admin(origin: Origin<Nvidia>, path: ExactPath) -> Self {
        Self { origin, path }
    }
}
impl NrasEndpoint {
    pub fn from_admin(origin: Origin<Nvidia>, path: ExactPath) -> Self {
        Self { origin, path }
    }
}

/// Request-local challenge and aggregate acquisition accounting. Not an admission.
pub struct Context {
    nonce: [u8; 32],
    identity: [u8; 32],
    deadline: Instant,
    attempts: AtomicU64,
    bytes: AtomicU64,
    cancelled: AtomicBool,
    notify: Notify,
    credential: Option<Credential>,
}
impl Context {
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    fn check(&self) -> Result<(), Error> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub fn identity(&self) -> &[u8; 32] {
        &self.identity
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    async fn cancellation(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.cancelled.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
    fn charge(counter: &AtomicU64, amount: u64, max: u64) -> Result<(), Error> {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                n.checked_add(amount).filter(|n| *n <= max)
            })
            .map(|_| ())
            .map_err(|_| Error::ResourceLimit)
    }
}

/// Bytes remain untrusted; no verification or admission conversion is provided.
pub struct Acquired {
    pub bytes: Vec<u8>,
    pub context_identity: [u8; 32],
    pub nonce: [u8; 32],
}

#[cfg(test)]
type TestResolver = Arc<dyn Fn(&str) -> Result<Vec<SocketAddr>, Error> + Send + Sync>;

pub struct Transport {
    limits: Limits,
    fetch_timeout: Duration,
    slots: Arc<Semaphore>,
    builder: reqwest::Client,
    #[cfg(test)]
    address: Option<SocketAddr>,
    #[cfg(test)]
    resolver: Option<TestResolver>,
}
// Immutable process configuration: constructing another transport cannot create
// an independent concurrency allowance or silently change the installed limit.
static FETCH_SLOTS: OnceLock<(u64, Arc<Semaphore>)> = OnceLock::new();
impl Transport {
    pub fn new(limits: Limits) -> Result<Self, Error> {
        Self::new_inner(limits, Duration::from_secs(20))
    }
    /// Effective bounds come from the policy intersected with local settings.
    /// Attempt ceilings never enable retries: every operation still sends once.
    pub fn with_verification_limits(
        limits: teeport_policy::VerificationLimits,
    ) -> Result<Self, Error> {
        Self::new_inner(limits.limits().clone(), limits.fetch_timeout())
    }
    fn new_inner(limits: Limits, fetch_timeout: Duration) -> Result<Self, Error> {
        limits.validate().map_err(|_| Error::PolicyInvalid)?;
        if limits.verification_ms > 30_000
            || limits.verification_fetches > 16
            || limits.verification_fetch_concurrency > 4
            || limits.safe_fetch_attempts > 2
            || limits.evidence_bytes > 8_388_608
            || limits.collateral_bytes > 8_388_608
            || limits.verification_bytes > 16_777_216
            || limits.header_bytes > 16_384
            || limits.header_count > 64
        {
            return Err(Error::PolicyInvalid);
        }
        // This client only builds requests; it never executes them.
        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .https_only(true)
            .tls_built_in_root_certs(false)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()
            .map_err(|_| Error::PolicyInvalid)?;
        let (concurrency, slots) = FETCH_SLOTS.get_or_init(|| {
            (
                limits.verification_fetch_concurrency,
                Arc::new(Semaphore::new(
                    limits.verification_fetch_concurrency as usize,
                )),
            )
        });
        if *concurrency != limits.verification_fetch_concurrency {
            return Err(Error::PolicyInvalid);
        }
        Ok(Self {
            slots: slots.clone(),
            limits,
            fetch_timeout,
            builder,
            #[cfg(test)]
            address: None,
            #[cfg(test)]
            resolver: None,
        })
    }
    pub fn start(&self) -> Result<Context, Error> {
        self.start_inner(None)
    }
    /// Own the credential for this acquisition only. It cannot be switched by
    /// another fetch, and collateral/NVIDIA operations cannot access it.
    pub fn start_with_credential(&self, credential: Credential) -> Result<Context, Error> {
        self.start_inner(Some(credential))
    }
    /// Bind this credential to a challenge minted by production admission policy.
    /// It cannot be replaced or shared as a client default.
    pub fn start_admission(
        &self,
        challenge: &mut teeport_policy::AdmissionChallenge,
        credential: Credential,
    ) -> Result<Context, Error> {
        self.start_admission_until(challenge, credential, self.new_deadline()?)
    }
    /// The caller's single total-verification deadline is never restarted here.
    pub fn start_admission_until(
        &self,
        challenge: &mut teeport_policy::AdmissionChallenge,
        credential: Credential,
        deadline: Instant,
    ) -> Result<Context, Error> {
        if Instant::now() >= deadline {
            return Err(Error::Deadline);
        }
        let mut context = self.start_inner(Some(credential))?;
        context.deadline = context.deadline.min(deadline);
        context.nonce = challenge.nonce().0;
        context.identity = challenge
            .claim_credential_context()
            .map_err(|_| Error::PolicyInvalid)?;
        Ok(context)
    }
    fn new_deadline(&self) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(Duration::from_millis(self.limits.verification_ms))
            .ok_or(Error::PolicyInvalid)
    }
    fn start_inner(&self, credential: Option<Credential>) -> Result<Context, Error> {
        let mut nonce = [0; 32];
        let mut identity = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Unavailable)?;
        OsRng
            .try_fill_bytes(&mut identity)
            .map_err(|_| Error::Unavailable)?;
        Ok(Context {
            nonce,
            identity,
            deadline: self.new_deadline()?,
            attempts: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
            credential,
        })
    }
    pub async fn venice(
        &self,
        context: &Context,
        endpoint: &VeniceEndpoint,
        model: &Segment,
    ) -> Result<Acquired, Error> {
        let mut url = endpoint.origin.base.clone();
        url.set_path(&endpoint.path.0);
        // These keys are fixed protocol fields, not arbitrary caller query data.
        let nonce = hex_nonce(context.nonce());
        url.query_pairs_mut()
            .append_pair("model", &model.0)
            .append_pair("nonce", &nonce);
        self.fetch(
            context,
            &endpoint.origin,
            url,
            (Media::Json, self.limits.evidence_bytes),
            context.credential.as_ref(),
            None,
        )
        .await
    }
    pub async fn collateral(
        &self,
        context: &Context,
        endpoint: &CollateralEndpoint,
        segment: &Segment,
    ) -> Result<Acquired, Error> {
        let mut url = endpoint.origin.base.clone();
        url.set_path(&endpoint.path.expand(segment));
        self.fetch(
            context,
            &endpoint.origin,
            url,
            (endpoint.media, self.limits.collateral_bytes),
            None,
            None,
        )
        .await
    }
    pub async fn collateral_query(
        &self,
        context: &Context,
        endpoint: &CollateralQueryEndpoint,
        value: Option<&Segment>,
    ) -> Result<Acquired, Error> {
        self.fetch(
            context,
            &endpoint.origin,
            endpoint.url(value)?,
            (endpoint.media, self.limits.collateral_bytes),
            None,
            None,
        )
        .await
    }
    pub async fn nvidia_keys(
        &self,
        context: &Context,
        endpoint: &NvidiaEndpoint,
    ) -> Result<Acquired, Error> {
        let mut url = endpoint.origin.base.clone();
        url.set_path(&endpoint.path.0);
        self.fetch(
            context,
            &endpoint.origin,
            url,
            (Media::Json, self.limits.collateral_bytes),
            None,
            None,
        )
        .await
    }
    /// Explicit non-idempotent operation: exactly one send, never retried even
    /// after an ambiguous transport failure. No caller credential can be supplied.
    pub async fn nras(
        &self,
        context: &Context,
        endpoint: &NrasEndpoint,
        bounded_json: Vec<u8>,
    ) -> Result<Acquired, Error> {
        if bounded_json.len() as u64 > self.limits.evidence_bytes {
            return Err(Error::ResourceLimit);
        }
        let mut url = endpoint.origin.base.clone();
        url.set_path(&endpoint.path.0);
        self.fetch(
            context,
            &endpoint.origin,
            url,
            (Media::Json, self.limits.evidence_bytes),
            None,
            Some(bounded_json),
        )
        .await
    }
    async fn fetch<R>(
        &self,
        context: &Context,
        origin: &Origin<R>,
        url: Url,
        (media, limit): (Media, u64),
        credential: Option<&Credential>,
        post: Option<Vec<u8>>,
    ) -> Result<Acquired, Error> {
        context.check()?;
        // Exhausted contexts do not queue behind unrelated network work. The
        // atomic charge below still arbitrates simultaneous admitted attempts.
        if context.attempts.load(Ordering::SeqCst) >= self.limits.verification_fetches
            || context.bytes.load(Ordering::SeqCst) >= self.limits.verification_bytes
        {
            return Err(Error::ResourceLimit);
        }
        let deadline = context.deadline.min(
            Instant::now()
                .checked_add(self.fetch_timeout)
                .ok_or(Error::PolicyInvalid)?,
        );
        let work = async {
            let _permit = self.slots.acquire().await.map_err(|_| Error::Cancelled)?;
            if Instant::now() >= deadline {
                return Err(Error::Deadline);
            }
            // No automatic retries. One attempt is within the policy maximum,
            // including for GET; callers cannot increase the context's budget.
            Context::charge(&context.attempts, 1, self.limits.verification_fetches)?;
            if context.bytes.load(Ordering::SeqCst) >= self.limits.verification_bytes {
                return Err(Error::ResourceLimit);
            }
            if let Some(body) = &post {
                Context::charge(
                    &context.bytes,
                    body.len() as u64,
                    self.limits.verification_bytes,
                )?;
            }
            let mut request = if let Some(body) = post {
                self.builder
                    .post(url.clone())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_LENGTH, body.len())
                    .body(body)
            } else {
                self.builder.get(url.clone())
            };
            request = request
                .header(header::ACCEPT, media.value())
                .header(header::ACCEPT_ENCODING, "identity")
                .header(header::CONNECTION, "close");
            if let Some(key) = credential {
                if key.0.len() as u64 > self.limits.credential_bytes {
                    return Err(Error::ResourceLimit);
                }
                let mut value = header::HeaderValue::from_str(&format!("Bearer {}", &*key.0))
                    .map_err(|_| Error::Malformed)?;
                value.set_sensitive(true);
                request = request.header(header::AUTHORIZATION, value);
            }
            let request = request.build().map_err(|_| Error::Malformed)?;
            let mut request: http::Request<reqwest::Body> =
                request.try_into().map_err(|_| Error::Malformed)?;
            // The direct connection uses origin-form, never absolute proxy form.
            *request.uri_mut() = request
                .uri()
                .path_and_query()
                .ok_or(Error::Malformed)?
                .as_str()
                .parse()
                .map_err(|_| Error::Malformed)?;
            request.headers_mut().insert(
                header::HOST,
                header::HeaderValue::from_str(url.host_str().ok_or(Error::PolicyInvalid)?)
                    .map_err(|_| Error::PolicyInvalid)?,
            );
            let outgoing_headers = request
                .headers()
                .iter()
                .try_fold(
                    request.uri().to_string().len() + request.method().as_str().len() + 14,
                    |n, (name, value)| n.checked_add(name.as_str().len() + value.len() + 4),
                )
                .ok_or(Error::ResourceLimit)?;
            if outgoing_headers as u64 > self.limits.header_bytes
                || request.headers().len() as u64 > self.limits.header_count
            {
                return Err(Error::ResourceLimit);
            }
            let host = origin.base.host_str().ok_or(Error::PolicyInvalid)?;
            let connect_deadline = deadline
                .min(Instant::now() + Duration::from_millis(self.limits.connect_ms.min(5000)));
            let tls = timeout_at(connect_deadline, async {
                let address = self.resolve(host).await?;
                if Instant::now() >= connect_deadline {
                    return Err(Error::Deadline);
                }
                let socket = tokio::net::TcpStream::connect(address)
                    .await
                    .map_err(|_| Error::Unavailable)?;
                let socket =
                    wire::SocketBound::new(socket, limit + self.limits.header_bytes + 262_144);
                let name =
                    ServerName::try_from(host.to_owned()).map_err(|_| Error::PolicyInvalid)?;
                tokio_rustls::TlsConnector::from(origin.tls.clone())
                    .connect(name, socket)
                    .await
                    .map_err(|_| Error::Unavailable)
            })
            .await
            .map_err(|_| Error::Deadline)??;
            let io = wire::Bounded::new(
                tls,
                self.limits.header_bytes as usize,
                self.limits.header_count as usize,
                limit + self.limits.header_bytes,
                context,
                self.limits.verification_bytes,
            );
            let mut parser = hyper::client::conn::http1::Builder::new();
            parser
                .max_headers(self.limits.header_count as usize)
                .max_buf_size((self.limits.header_bytes as usize).max(8192));
            let (mut sender, connection) = parser
                .handshake(hyper_util::rt::TokioIo::new(io))
                .await
                .map_err(|_| Error::Unavailable)?;
            let exchange = async {
                let header_deadline = deadline
                    .min(Instant::now() + Duration::from_millis(self.limits.upstream_header_ms));
                if context.cancelled.load(Ordering::SeqCst) {
                    return Err(Error::Cancelled);
                }
                if Instant::now() >= header_deadline {
                    return Err(Error::Deadline);
                }
                let response = timeout_at(header_deadline, sender.send_request(request))
                    .await
                    .map_err(|_| Error::Deadline)?
                    .map_err(|_| Error::Unavailable)?;
                if response.status() != http::StatusCode::OK {
                    return Err(Error::Unavailable);
                }
                let headers = response.headers();
                if headers.contains_key(header::CONTENT_ENCODING)
                    && (headers.get_all(header::CONTENT_ENCODING).iter().count() != 1
                        || headers[header::CONTENT_ENCODING] != "identity")
                {
                    return Err(Error::Malformed);
                }
                if headers.contains_key(header::TRAILER) {
                    return Err(Error::Malformed);
                }
                if headers.get_all(header::CONTENT_TYPE).iter().count() != 1 {
                    return Err(Error::Malformed);
                }
                let content_type = headers[header::CONTENT_TYPE]
                    .to_str()
                    .map_err(|_| Error::Malformed)?;
                if content_type != media.value()
                    && !(matches!(media, Media::Json)
                        && content_type.eq_ignore_ascii_case("application/json; charset=utf-8"))
                {
                    return Err(Error::Malformed);
                }
                if response
                    .body()
                    .size_hint()
                    .upper()
                    .is_some_and(|n| n > limit)
                {
                    return Err(Error::ResourceLimit);
                }
                let mut body = response.into_body();
                let mut bytes = Vec::new();
                while let Some(frame) = timeout_at(
                    deadline
                        .min(Instant::now() + Duration::from_millis(self.limits.upstream_idle_ms)),
                    body.frame(),
                )
                .await
                .map_err(|_| Error::Deadline)?
                {
                    let frame = frame.map_err(|_| Error::Unavailable)?;
                    if frame.is_trailers() {
                        return Err(Error::Malformed);
                    }
                    if let Ok(data) = frame.into_data() {
                        if bytes.len() as u64 + data.len() as u64 > limit {
                            return Err(Error::ResourceLimit);
                        }
                        bytes.extend_from_slice(&data);
                    }
                }
                if Instant::now() >= deadline {
                    return Err(Error::Deadline);
                }
                Ok(Acquired {
                    bytes,
                    context_identity: context.identity,
                    nonce: context.nonce,
                })
            };
            tokio::pin!(connection);
            tokio::pin!(exchange);
            tokio::select! {
                result = &mut exchange => result,
                _ = &mut connection => {
                    // Hyper can finish/close the connection after delivering a
                    // complete length-delimited body. Consume the response's own
                    // completion/error signal rather than racing it with EOF.
                    exchange.await
                }
            }
        };
        tokio::select! {
            biased;
            _ = context.cancellation() => Err(Error::Cancelled),
            result = timeout_at(deadline, work) => result.map_err(|_| Error::Deadline)?,
        }
    }
    async fn resolve(&self, host: &str) -> Result<SocketAddr, Error> {
        #[cfg(test)]
        if let Some(operation) = &self.resolver {
            let operation = operation.clone();
            let host = host.to_owned();
            let addresses = resolver::lookup(move || operation(&host)).await?;
            return checked_address(addresses);
        }
        #[cfg(test)]
        if let Some(address) = self.address {
            return Ok(address);
        }
        let host = host.to_owned();
        let addresses = resolver::lookup(move || {
            (host.as_str(), 443)
                .to_socket_addrs()
                .map(|addresses| addresses.take(17).collect())
                .map_err(|_| Error::Unavailable)
        })
        .await?;
        checked_address(addresses)
    }
}
fn checked_address(addresses: Vec<SocketAddr>) -> Result<SocketAddr, Error> {
    // No second resolver runs during connect. Refuse a mixed public/private
    // answer rather than silently selecting the apparently safe member.
    let mut selected = None;
    for (n, address) in addresses.into_iter().enumerate() {
        if n >= 16 || !public_ip(address.ip()) {
            return Err(Error::NetworkForbidden);
        }
        selected.get_or_insert(address);
    }
    selected.ok_or(Error::Unavailable)
}
fn hex_nonce(nonce: &[u8; 32]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    nonce
        .iter()
        .flat_map(|b| {
            [
                HEX[(b >> 4) as usize] as char,
                HEX[(b & 15) as usize] as char,
            ]
        })
        .collect()
}
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99)))
                || (a == 192 && b == 0 && c == 2)
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
                || v == Ipv4Addr::BROADCAST)
        }
        IpAddr::V6(v) => {
            // Only ordinary globally routed unicast space. Deny mapped,
            // translation, transition, documentation and special-purpose ranges.
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests;
