//! Pure Venice legacy request preparation, not admission or network dispatch.
//!
//! The recipient input is explicitly unauthenticated. Canonical curve encoding,
//! encrypted payload preparation and syntactic transport completeness establish
//! no evidence trust, serving-chain scope, response origin or permission to infer.
//! Legacy encryption assumes Venice does not actively tamper with traffic.
//!
//! Only a real protected transcript can enter preparation:
//! ```compile_fail
//! # use teeport_provider::prepare;
//! prepare("unchecked plaintext", &todo!(), "model", Default::default(), todo!());
//! ```
//! Preparation is a DTO, not a network operation:
//! ```compile_fail
//! # use teeport_provider::PreparedLegacyRequest;
//! fn send(request: PreparedLegacyRequest) { request.dispatch(); }
//! ```
//! There is no public completion/proof constructor:
//! ```compile_fail
//! # use teeport_provider::CompletedGeneration;
//! let generation = CompletedGeneration::new("unchecked");
//! ```
//! The request pair cannot be cloned or completed twice:
//! ```compile_fail
//! # use teeport_provider::PendingGeneration;
//! fn copy(request: PendingGeneration) { let other = request.clone(); }
//! ```
//! ```compile_fail
//! # use teeport_provider::{PendingGeneration, CompletedGeneration};
//! fn twice(p: PendingGeneration, a: CompletedGeneration, b: CompletedGeneration) {
//!     p.complete(a);
//!     p.complete(b);
//! }
//! ```
//! Private buffers and public key wrappers resist accidental formatting:
//! ```compile_fail
//! # use teeport_provider::PrivateBody;
//! fn log(body: PrivateBody) { println!("{body:?}"); }
//! ```
//! ```compile_fail
//! # use teeport_provider::PublicHeaders;
//! fn log(headers: PublicHeaders) { println!("{headers:?}"); }
//! ```
#![forbid(unsafe_code)]

mod body;

use teeport_codec::{ProtectedTranscript, ValidatedCompletion};
use teeport_crypto::{CanonicalPublicKey, FieldLimits, ReplyKey};
pub use teeport_foundation::limits::Limits;
pub use teeport_wire::ReasoningChannel;
use teeport_wire::{EncryptedGeneration, Parser};

pub use body::PrivateBody;

/// Fixed content-free categories; never retain or format nested errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Limit,
    Randomness,
    Encryption,
    Protocol,
    Incomplete,
    PairMismatch,
    InvalidCompletion,
}

/// Fixed legacy headers only. No credentials, challenge, nonce or version.
/// Public key encodings are available solely through an explicit wire handoff.
pub struct PublicHeaders {
    recipient: CanonicalPublicKey,
    reply: CanonicalPublicKey,
    recipient_hex: String,
    reply_hex: String,
}
impl PublicHeaders {
    pub fn fields(&self) -> [(&'static str, &str); 5] {
        [
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
            ("X-Venice-TEE-Client-Pub-Key", &self.reply_hex),
            ("X-Venice-TEE-Model-Pub-Key", &self.recipient_hex),
            ("X-Venice-TEE-Signing-Algo", "ecdsa"),
        ]
    }
    pub fn unauthenticated_recipient(&self) -> &CanonicalPublicKey {
        &self.recipient
    }
    pub fn reply_public_key(&self) -> &CanonicalPublicKey {
        &self.reply
    }
}

/// Bounded encrypted body and fixed public headers, not an admitted request.
/// No origin, credentials, network client or dispatch capability is present.
pub struct PreparedLegacyRequest {
    body: PrivateBody,
    headers: PublicHeaders,
    wire_model: String,
    request_binding: teeport_codec::RequestBinding,
}
impl PreparedLegacyRequest {
    pub fn request_binding(&self) -> &teeport_codec::RequestBinding {
        &self.request_binding
    }
    pub fn wire_model(&self) -> &str {
        &self.wire_model
    }
    pub fn method(&self) -> &'static str {
        "POST"
    }
    pub fn path(&self) -> &'static str {
        "/chat/completions"
    }
    pub fn headers(&self) -> &PublicHeaders {
        &self.headers
    }
    pub fn body(&self) -> &PrivateBody {
        &self.body
    }
}

/// Non-cloneable ownership of one private request context and its fresh reply
/// key. Dropping on cancellation/failure drops the context and secret scalar.
pub struct PendingGeneration {
    request: PreparedLegacyRequest,
    transcript: ProtectedTranscript,
    reply: ReplyKey,
    response: ResponseLimits,
    reasoning: ReasoningChannel,
    parser_started: bool,
}

/// Prepare only the exact two encrypted fields and frozen public whitelist.
/// `unauthenticated_recipient` is not verified or admitted by this operation.
/// `wire_model` is trusted administrator/route resolution, never a caller URL.
/// The caller must independently enforce tokenizer/context and qualified route
/// parameter caps before preparation/dispatch; no limits imply route eligibility.
/// Construct the protected transcript under the same effective codec limits;
/// its private schema/history context retains those bounds. This operation
/// enforces transport/reply limits and does not reparse that context.
pub fn prepare(
    transcript: ProtectedTranscript,
    unauthenticated_recipient: &CanonicalPublicKey,
    wire_model: &str,
    limits: Limits,
    reasoning: ReasoningChannel,
) -> Result<PendingGeneration, Error> {
    limits.validate().map_err(|_| Error::Configuration)?;
    check_model(wire_model)?;
    let response = ResponseLimits::new(&limits)?;
    let controls = transcript.controls();
    if controls.max_tokens == 0 || controls.max_tokens > limits.output_tokens {
        return Err(Error::Limit);
    }
    if transcript.encoded_bytes() as u64 > limits.transcript_bytes {
        return Err(Error::Limit);
    }
    let (body, reply) = body::seal_body(
        transcript.system_plaintext(),
        transcript.user_plaintext(),
        controls,
        unauthenticated_recipient,
        wire_model,
        limits.upstream_bytes,
    )?;
    let reply_public = reply.public_key();
    let headers = PublicHeaders {
        recipient_hex: unauthenticated_recipient.to_hex(),
        reply_hex: reply_public.to_hex(),
        recipient: unauthenticated_recipient.clone(),
        reply: reply_public,
    };
    Ok(PendingGeneration {
        request: PreparedLegacyRequest {
            body,
            headers,
            wire_model: wire_model.to_owned(),
            request_binding: transcript.request_binding(),
        },
        transcript,
        reply,
        response,
        reasoning,
        parser_started: false,
    })
}

fn check_model(model: &str) -> Result<(), Error> {
    if model.is_empty() || model.len() > 256 || model.chars().any(char::is_control) {
        return Err(Error::Configuration);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ResponseLimits {
    transport: teeport_wire::Limits,
    frame: usize,
    field: FieldLimits,
    plaintext: usize,
    envelopes: usize,
}
impl ResponseLimits {
    fn new(limits: &Limits) -> Result<Self, Error> {
        // Every choice event can carry content and either reasoning alias.
        // The selected decryption mode rejects the other reasoning alias.
        let envelopes = limits
            .sse_events
            .checked_mul(2)
            .ok_or(Error::Configuration)?;
        Ok(Self {
            transport: teeport_wire::Limits {
                body_bytes: limits.upstream_bytes as usize,
                line_bytes: limits.sse_line_bytes as usize,
                event_bytes: limits.sse_event_bytes as usize,
                records: limits.sse_events as usize,
            },
            frame: limits.http_frame_bytes as usize,
            field: FieldLimits::new(limits.sse_event_bytes as usize)
                .map_err(|_| Error::Configuration)?,
            plaintext: limits.plaintext_bytes as usize,
            envelopes: usize::try_from(envelopes).map_err(|_| Error::Configuration)?,
        })
    }
}

impl PendingGeneration {
    pub fn request(&self) -> &PreparedLegacyRequest {
        &self.request
    }

    /// The trusted HTTP adapter must first enforce status 200, exactly one SSE
    /// content type (optional UTF-8 charset), identity content encoding and valid
    /// transport framing. Call `finish` only after clean actual HTTP EOF.
    /// This pure parser has no access to a socket, status line or HTTP headers.
    /// Only one response parser may be started for a pending generation.
    pub fn response_parser(&mut self) -> Result<GenerationParser, Error> {
        if self.parser_started {
            return Err(Error::Protocol);
        }
        let parser = GenerationParser::new(
            self.reply.public_key(),
            self.response_model(),
            self.response,
        )?;
        self.parser_started = true;
        Ok(parser)
    }

    fn response_model(&self) -> &str {
        &self.request.wire_model
    }

    /// Consume exactly this request's private reply key and codec context.
    /// The completed generation is available only through this component's
    /// bounded response parser. No raw plaintext/unchecked completion enters.
    /// Success still requires runtime admission-lease checks before release.
    pub fn complete(self, completed: CompletedGeneration) -> Result<ValidatedCompletion, Error> {
        self.complete_inner(completed, None)
    }

    pub fn complete_cancellable(
        self,
        completed: CompletedGeneration,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<ValidatedCompletion, Error> {
        self.complete_inner(completed, Some(cancelled))
    }

    fn complete_inner(
        self,
        completed: CompletedGeneration,
        cancelled: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<ValidatedCompletion, Error> {
        let decrypted = open_completed(&self.reply, self.response, self.reasoning, completed)?;
        let result = match cancelled {
            Some(flag) => self.transcript.validate_cancellable(decrypted, flag),
            None => self.transcript.validate(decrypted),
        };
        result.map_err(|e| match e {
            teeport_codec::Error::Randomness => Error::Randomness,
            _ => Error::InvalidCompletion,
        })
    }
}

fn open_completed(
    reply: &ReplyKey,
    limits: ResponseLimits,
    reasoning: ReasoningChannel,
    completed: CompletedGeneration,
) -> Result<teeport_wire::DecryptedGeneration, Error> {
    if completed.reply != reply.public_key() {
        return Err(Error::PairMismatch);
    }
    completed
        .encrypted
        .decrypt(
            reply,
            limits.field,
            limits.plaintext,
            limits.envelopes,
            reasoning,
        )
        .map_err(|_| Error::InvalidCompletion)
}

/// No partial generation is exposed. The transport owner supplies bytes under
/// its deadlines and may not interpret `finish` as authenticated finality.
pub struct GenerationParser {
    parser: Option<Parser>,
    reply: CanonicalPublicKey,
    frame: usize,
}
impl GenerationParser {
    fn new(reply: CanonicalPublicKey, model: &str, limits: ResponseLimits) -> Result<Self, Error> {
        Ok(Self {
            parser: Some(Parser::new(model, limits.transport).map_err(map_wire)?),
            reply,
            frame: limits.frame,
        })
    }
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.frame {
            self.parser = None;
            return Err(Error::Limit);
        }
        let result = self
            .parser
            .as_mut()
            .ok_or(Error::Protocol)?
            .feed(bytes)
            .map_err(map_wire);
        if result.is_err() {
            self.parser = None;
        }
        result
    }
    pub fn finish(self) -> Result<CompletedGeneration, Error> {
        Ok(CompletedGeneration {
            encrypted: self
                .parser
                .ok_or(Error::Incomplete)?
                .finish()
                .map_err(map_wire)?,
            reply: self.reply,
        })
    }
}

/// Syntactically completed bounded ciphertext paired to a pending request.
/// Not verified evidence, admission, decrypted output or a validated completion.
pub struct CompletedGeneration {
    encrypted: EncryptedGeneration,
    reply: CanonicalPublicKey,
}
fn map_wire(error: teeport_wire::Error) -> Error {
    match error {
        teeport_wire::Error::Protocol => Error::Protocol,
        teeport_wire::Error::Incomplete => Error::Incomplete,
        teeport_wire::Error::Limit => Error::Limit,
    }
}

#[cfg(test)]
mod tests;
