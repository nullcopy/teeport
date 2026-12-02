use crate::{Error, Limits};
use std::net::{IpAddr, SocketAddr};
use teeport_codec::ValidatedRequest;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Health,
    Ready,
    Models,
    Chat,
}

impl Endpoint {
    pub fn for_path(path: &str) -> Option<Self> {
        match path {
            "/healthz" => Some(Self::Health),
            "/readyz" => Some(Self::Ready),
            "/v1/models" => Some(Self::Models),
            "/v1/chat/completions" => Some(Self::Chat),
            _ => None,
        }
    }
    pub fn allow(self) -> &'static str {
        if self == Self::Chat {
            "POST"
        } else {
            "GET"
        }
    }
}

/// Request-scoped token. Only an explicit trusted Venice-client handoff can
/// borrow it; never install it as a shared client's default authorization.
pub struct Credential(Zeroizing<Vec<u8>>);
impl Credential {
    pub fn with_venice_credential<T>(&self, handoff: impl FnOnce(&[u8]) -> T) -> T {
        handoff(&self.0)
    }
}

pub struct RequestBody(Zeroizing<Vec<u8>>);
impl RequestBody {
    /// Reception must already be incrementally bounded and deadline-limited.
    pub fn new(bytes: Vec<u8>, limits: &Limits) -> Result<Self, Error> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() as u64 > limits.body_bytes {
            return Err(Error::RequestTooLarge);
        }
        Ok(Self(bytes))
    }
}

pub struct AuditedHead {
    endpoint: Endpoint,
    credential: Option<Credential>,
    content_length: u64,
    accept: Accept,
}
impl AuditedHead {
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint
    }
    pub fn content_length(&self) -> u64 {
        self.content_length
    }
    pub fn take_credential(&mut self) -> Option<Credential> {
        self.credential.take()
    }

    /// Uses the single authoritative codec parser for all nested forms. Stream
    /// negotiation necessarily follows bounded JSON decoding; no admission occurs.
    pub fn parse_chat(&self, body: RequestBody, limits: Limits) -> Result<ValidatedRequest, Error> {
        if self.endpoint != Endpoint::Chat || body.0.len() as u64 != self.content_length {
            return Err(Error::InvalidRequest);
        }
        let request = ValidatedRequest::parse(&body.0, limits)?;
        let mime = if request.local_options().stream {
            "text/event-stream"
        } else {
            "application/json"
        };
        if !self.accept.allows(mime) {
            return Err(Error::NotAcceptable);
        }
        Ok(request)
    }
}

fn loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback(),
        IpAddr::V6(v) => v == std::net::Ipv6Addr::LOCALHOST,
    }
}

fn local_socket(address: SocketAddr) -> bool {
    loopback(address.ip())
        && match address {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v) => v.scope_id() == 0 && v.flowinfo() == 0,
        }
}

/// The exact numeric listener must come from the accepted socket, not Host or
/// forwarding metadata. IPv6 listeners additionally require IPV6_V6ONLY at bind.
/// Transfer-Encoding is unsupported, including identity: finite Content-Length
/// is the sole accepted POST framing. Broken framing should close the connection.
pub fn validate_head(
    raw: &[u8],
    listener: SocketAddr,
    peer: SocketAddr,
    limits: &Limits,
) -> Result<AuditedHead, Error> {
    limits.validate().map_err(|_| Error::InternalError)?;
    if !local_socket(listener) || listener.port() == 0 || !local_socket(peer) {
        return Err(Error::HostRejected);
    }
    if raw.len() as u64 > limits.header_bytes {
        return Err(Error::HeadersTooLarge);
    }
    if !raw.ends_with(b"\r\n\r\n") || !raw.is_ascii() {
        return Err(Error::InvalidRequest);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error::InvalidRequest)?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let mut request = lines.next().ok_or(Error::InvalidRequest)?.split(' ');
    let method = request.next().ok_or(Error::InvalidRequest)?;
    let target = request.next().ok_or(Error::InvalidRequest)?;
    if request.next() != Some("HTTP/1.1")
        || request.next().is_some()
        || !method.bytes().all(token)
        || method.is_empty()
        || !target.starts_with('/')
        || target.starts_with("//")
        || target
            .bytes()
            .any(|b| b <= 32 || b == 127 || b"?%#\\".contains(&b))
    {
        return Err(Error::InvalidRequest);
    }

    let mut headers = Vec::new();
    for line in lines {
        if headers.len() as u64 >= limits.header_count {
            return Err(Error::HeadersTooLarge);
        }
        let (name, value) = line.split_once(':').ok_or(Error::InvalidRequest)?;
        if name.is_empty()
            || !name.bytes().all(token)
            || value.bytes().any(|b| (b < 32 && b != b'\t') || b == 127)
        {
            return Err(Error::InvalidRequest);
        }
        // OWS is not applied to the raw authorization token's suffix.
        headers.push((name.to_ascii_lowercase(), value.trim_matches([' ', '\t'])));
    }
    let values = |name: &str| {
        headers
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| *v)
            .collect::<Vec<_>>()
    };
    if !values("origin").is_empty() {
        return Err(Error::OriginRejected);
    }
    let host = values("host");
    if host.len() != 1 || host[0] != listener.to_string() {
        return Err(Error::HostRejected);
    }
    for (name, _) in &headers {
        if name == "forwarded"
            || name.starts_with("x-forwarded-")
            || name == "upgrade"
            || name == "trailer"
            || name == "transfer-encoding"
            || name == "expect"
        {
            return Err(Error::InvalidRequest);
        }
    }
    for name in ["content-length", "connection"] {
        if values(name).len() > 1 {
            return Err(Error::InvalidRequest);
        }
    }
    if values("connection")
        .first()
        .is_some_and(|v| !v.eq_ignore_ascii_case("close") && !v.eq_ignore_ascii_case("keep-alive"))
    {
        return Err(Error::InvalidRequest);
    }
    let length = match values("content-length").first() {
        None => 0,
        Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
            v.parse::<u64>().map_err(|_| Error::InvalidRequest)?
        }
        _ => return Err(Error::InvalidRequest),
    };
    if length > limits.body_bytes {
        return Err(Error::RequestTooLarge);
    }
    let endpoint = Endpoint::for_path(target).ok_or(Error::NotFound)?;
    if method != endpoint.allow() {
        return Err(Error::MethodNotAllowed);
    }
    for name in ["content-type", "content-encoding", "accept"] {
        if values(name).len() > 1 {
            return Err(Error::InvalidRequest);
        }
    }
    if endpoint != Endpoint::Chat && length != 0 {
        return Err(Error::InvalidRequest);
    }
    if endpoint == Endpoint::Chat {
        if values("content-length").len() != 1 {
            return Err(Error::InvalidRequest);
        }
        let ct = values("content-type");
        if ct.len() != 1 || !json_type(ct[0]) {
            return Err(Error::UnsupportedMediaType);
        }
    }
    if values("content-encoding")
        .first()
        .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
    {
        return Err(Error::UnsupportedMediaType);
    }
    let accept = Accept::parse(values("accept").first().copied())?;
    if !accept.allows("application/json")
        && (endpoint != Endpoint::Chat || !accept.allows("text/event-stream"))
    {
        return Err(Error::NotAcceptable);
    }
    let auth = values("authorization");
    if auth.len() > 1 {
        return Err(Error::InvalidCredential);
    }
    let credential = if matches!(endpoint, Endpoint::Models | Endpoint::Chat) {
        let value = auth.first().ok_or(Error::MissingCredential)?;
        let (scheme, key) = value.split_once(' ').ok_or(Error::InvalidCredential)?;
        if !scheme.eq_ignore_ascii_case("bearer")
            || key.is_empty()
            || key.len() as u64 > limits.credential_bytes
            || key.bytes().any(|b| !(33..=126).contains(&b) || b == b',')
        {
            return Err(Error::InvalidCredential);
        }
        // Reject trailing whitespace in the original raw value as well.
        let original = text[..text.len() - 4]
            .split("\r\n")
            .skip(1)
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(n, _)| n.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v)
            })
            .ok_or(Error::InvalidCredential)?;
        if original.ends_with([' ', '\t']) {
            return Err(Error::InvalidCredential);
        }
        Some(Credential(Zeroizing::new(key.as_bytes().to_vec())))
    } else {
        None
    };
    Ok(AuditedHead {
        endpoint,
        credential,
        content_length: length,
        accept,
    })
}

#[cfg(test)]
mod tests;

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
fn json_type(value: &str) -> bool {
    let mut parts = value.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|p| p.eq_ignore_ascii_case("application/json"))
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(p) => {
            let valid = p.split_once('=').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("charset")
                    && (v.trim().eq_ignore_ascii_case("utf-8")
                        || v.trim().eq_ignore_ascii_case("\"utf-8\""))
            });
            valid && parts.next().is_none()
        }
    }
}

struct Accept(Vec<(String, u16)>);
impl Accept {
    fn parse(value: Option<&str>) -> Result<Self, Error> {
        let Some(value) = value else {
            return Ok(Self(vec![("*/*".into(), 1000)]));
        };
        let mut ranges = Vec::new();
        for entry in value.split(',') {
            let mut parts = entry.trim().split(';').map(str::trim);
            let range = parts
                .next()
                .ok_or(Error::NotAcceptable)?
                .to_ascii_lowercase();
            let (kind, sub) = range.split_once('/').ok_or(Error::NotAcceptable)?;
            if kind.is_empty()
                || sub.is_empty()
                || !kind.bytes().all(token)
                || !sub.bytes().all(token)
                || (kind == "*" && sub != "*")
                || (kind.contains('*') && kind != "*")
                || (sub.contains('*') && sub != "*")
                || ranges.iter().any(|(r, _)| r == &range)
            {
                return Err(Error::NotAcceptable);
            }
            let mut q = 1000;
            if let Some(param) = parts.next() {
                let (name, value) = param.split_once('=').ok_or(Error::NotAcceptable)?;
                if !name.eq_ignore_ascii_case("q") {
                    return Err(Error::NotAcceptable);
                }
                q = quality(value)?;
            }
            if parts.next().is_some() {
                return Err(Error::NotAcceptable);
            }
            ranges.push((range, q));
        }
        Ok(Self(ranges))
    }
    fn allows(&self, mime: &str) -> bool {
        let kind = mime.split_once('/').unwrap().0;
        let wildcard = format!("{kind}/*");
        [mime, wildcard.as_str(), "*/*"]
            .iter()
            .find_map(|r| self.0.iter().find(|(v, _)| v == r).map(|(_, q)| *q > 0))
            .unwrap_or(false)
    }
}
fn quality(v: &str) -> Result<u16, Error> {
    let (whole, fraction) = v.split_once('.').unwrap_or((v, ""));
    if !matches!(whole, "0" | "1")
        || fraction.len() > 3
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || (whole == "1" && fraction.bytes().any(|b| b != b'0'))
    {
        return Err(Error::NotAcceptable);
    }
    let n = fraction.parse::<u16>().unwrap_or(0);
    Ok(if whole == "1" {
        1000
    } else {
        n * 10u16.pow(3 - fraction.len() as u32)
    })
}

/// Administrator-provided aliases already reviewed for policy eligibility.
/// Catalog results and fresh admission results do not populate this list.
#[derive(Default)]
pub struct ModelAliases(Vec<String>);
impl ModelAliases {
    pub fn from_policy_eligible(aliases: Vec<String>) -> Result<Self, Error> {
        if aliases.len() > 1024 {
            return Err(Error::InvalidRequest);
        }
        for (i, a) in aliases.iter().enumerate() {
            if a.is_empty()
                || a.len() > 128
                || !a
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || aliases[..i].contains(a)
            {
                return Err(Error::InvalidRequest);
            }
        }
        Ok(Self(aliases))
    }
    pub fn require(&self, alias: &str) -> Result<(), Error> {
        if self.0.iter().any(|a| a == alias) {
            Ok(())
        } else {
            Err(Error::ModelNotAvailable)
        }
    }
    pub(crate) fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}
