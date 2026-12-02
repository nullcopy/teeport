use crate::Error;
use serde::Serialize;
use std::io::{self, Write};
use teeport_codec::PublicControls;
use teeport_crypto::{seal_field, CanonicalPublicKey, CryptoError, FieldLimits, ReplyKey};
use zeroize::Zeroizing;

/// Owned zeroizing ciphertext-body bytes, with no formatting or Clone.
/// Explicitly borrowing the bytes is a trusted HTTP adapter handoff, not dispatch.
pub struct PrivateBody(Zeroizing<Vec<u8>>);
impl PrivateBody {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}
#[derive(Serialize)]
struct VeniceParameters {
    include_venice_system_prompt: bool,
    enable_web_search: &'static str,
    enable_e2ee: bool,
}
#[derive(Serialize)]
struct Body<'a> {
    model: &'a str,
    messages: [Message<'a>; 2],
    stream: bool,
    max_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<&'a serde_json::Value>,
    venice_parameters: VeniceParameters,
}
impl<'a> Body<'a> {
    fn new(system: &'a str, user: &'a str, controls: &'a PublicControls, model: &'a str) -> Self {
        Self {
            model,
            messages: [
                Message {
                    role: "system",
                    content: system,
                },
                Message {
                    role: "user",
                    content: user,
                },
            ],
            stream: true,
            max_tokens: controls.max_tokens,
            temperature: controls.temperature.as_ref(),
            top_p: controls.top_p.as_ref(),
            venice_parameters: VeniceParameters {
                include_venice_system_prompt: false,
                enable_web_search: "off",
                enable_e2ee: true,
            },
        }
    }
}

fn hex_size(plaintext: usize) -> Result<usize, Error> {
    plaintext
        .checked_add(93)
        .and_then(|n| n.checked_mul(2))
        .ok_or(Error::Limit)
}

// Count exact serialized public-field escaping with empty ciphertext slots.
// Actual sealed hex is ASCII [0-9a-f] and adds exactly its character count.
fn preflight(
    system: &str,
    user: &str,
    controls: &PublicControls,
    model: &str,
    limit: usize,
) -> Result<(usize, usize, usize), Error> {
    let system_hex = hex_size(system.len())?;
    let user_hex = hex_size(user.len())?;
    let mut counter = Counter { count: 0, limit };
    serde_json::to_writer(&mut counter, &Body::new("", "", controls, model))
        .map_err(|_| Error::Limit)?;
    let exact = counter
        .count
        .checked_add(system_hex)
        .and_then(|n| n.checked_add(user_hex))
        .filter(|n| *n <= limit)
        .ok_or(Error::Limit)?;
    Ok((exact, system_hex, user_hex))
}

/// Private sealing seam. Only `prepare(ProtectedTranscript, ...)` is public.
/// Unit fixtures at this seam establish serialization/crypto behavior, not trust.
pub(super) fn seal_body(
    system: &str,
    user: &str,
    controls: &PublicControls,
    recipient: &CanonicalPublicKey,
    model: &str,
    limit: u64,
) -> Result<(PrivateBody, ReplyKey), Error> {
    let limit = usize::try_from(limit).map_err(|_| Error::Configuration)?;
    if limit == 0 || limit > isize::MAX as usize {
        return Err(Error::Configuration);
    }
    // No sealed field or body allocation occurs until the entire escaped body fits.
    let (exact, system_hex, user_hex) = preflight(system, user, controls, model, limit)?;
    let reply = ReplyKey::generate().map_err(map_crypto)?;
    let system = Zeroizing::new(
        seal_field(
            recipient,
            system,
            FieldLimits::new(system_hex).map_err(map_crypto)?,
        )
        .map_err(map_crypto)?,
    );
    let user = Zeroizing::new(
        seal_field(
            recipient,
            user,
            FieldLimits::new(user_hex).map_err(map_crypto)?,
        )
        .map_err(map_crypto)?,
    );
    // Reject a repeated (ephemeral point, nonce) even between the two request fields.
    if system[..154] == user[..154] {
        return Err(Error::Encryption);
    }
    let mut writer = BoundedWriter {
        bytes: Zeroizing::new(Vec::new()),
        limit: exact,
    };
    serde_json::to_writer(&mut writer, &Body::new(&system, &user, controls, model))
        .map_err(|_| Error::Limit)?;
    if writer.bytes.len() != exact {
        return Err(Error::Encryption);
    }
    Ok((PrivateBody(writer.bytes), reply))
}

fn map_crypto(error: CryptoError) -> Error {
    match error {
        CryptoError::Randomness => Error::Randomness,
        CryptoError::FieldLimit | CryptoError::InvalidLimit => Error::Limit,
        _ => Error::Encryption,
    }
}

struct Counter {
    count: usize,
    limit: usize,
}
impl Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.count = checked_length(self.count, bytes.len(), self.limit)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn checked_length(current: usize, additional: usize, limit: usize) -> io::Result<usize> {
    current
        .checked_add(additional)
        .filter(|n| *n <= limit)
        .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))
}
struct BoundedWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}
impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = checked_length(self.bytes.len(), bytes.len(), self.limit)?;
        if length > self.bytes.capacity() {
            let capacity = length
                .max(self.bytes.capacity().saturating_mul(2))
                .max(256)
                .min(self.limit);
            let additional = capacity - self.bytes.len();
            self.bytes
                .try_reserve_exact(additional)
                .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
