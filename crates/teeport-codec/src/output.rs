use crate::input::{check_cancelled, Choice};
use crate::json::*;
use crate::{Error, ProtectedTranscript};
use rand_core::{OsRng, RngCore};
use std::sync::atomic::AtomicBool;
use teeport_wire::{DecryptedGeneration, Usage};
use zeroize::Zeroize;

/// Borrowed views are released only from a validated completion. These types
/// cannot be converted back into a completion.
pub enum AssistantResult {
    Text {
        text: String,
    },
    Call {
        id: String,
        name: String,
        arguments: String,
    },
}

impl Drop for AssistantResult {
    fn drop(&mut self) {
        match self {
            Self::Text { text } => text.zeroize(),
            Self::Call {
                id,
                name,
                arguments,
            } => {
                id.zeroize();
                name.zeroize();
                arguments.zeroize();
            }
        }
    }
}

/// Not publicly constructible or deserializable. No content-bearing Debug.
/// Runtime admission-lease and response-size checks are still required.
pub struct ValidatedCompletion {
    request_binding: crate::RequestBinding,
    generation: DecryptedGeneration,
    result: AssistantResult,
    model: String,
    id: String,
    created: u64,
}

impl ProtectedTranscript {
    /// Consume this request's private choice/schema/ID context and a generation
    /// that has passed actual wire termination and decryption. Raw plaintext
    /// cannot enter this API. Never retry inference after this operation fails.
    pub fn validate(self, generation: DecryptedGeneration) -> Result<ValidatedCompletion, Error> {
        self.validate_with(generation, None)
    }

    pub fn validate_cancellable(
        self,
        generation: DecryptedGeneration,
        cancelled: &AtomicBool,
    ) -> Result<ValidatedCompletion, Error> {
        self.validate_with(generation, Some(cancelled))
    }

    fn validate_with(
        self,
        generation: DecryptedGeneration,
        cancelled: Option<&AtomicBool>,
    ) -> Result<ValidatedCompletion, Error> {
        check_cancelled(cancelled)?;
        if generation
            .content()
            .len()
            .checked_add(generation.reasoning().len())
            .is_none_or(|n| n as u64 > self.request.limits.plaintext_bytes)
        {
            return Err(Error::Completion);
        }
        let result = self.output(generation.content(), cancelled).map_err(|e| {
            if e == Error::Randomness {
                e
            } else {
                Error::Completion
            }
        })?;
        let id = call_id(&std::collections::BTreeSet::new(), |bytes| {
            OsRng.try_fill_bytes(bytes).map_err(|_| Error::Randomness)
        })?
        .replacen("call_tp_", "chatcmpl_tp_", 1);
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Completion)?
            .as_secs();
        if created > (1 << 53) - 1 {
            return Err(Error::Completion);
        }
        check_cancelled(cancelled)?;
        let request_binding = self.request_binding();
        Ok(ValidatedCompletion {
            request_binding,
            generation,
            result,
            model: self.request.model,
            id,
            created,
        })
    }

    fn output(&self, text: &str, cancelled: Option<&AtomicBool>) -> Result<AssistantResult, Error> {
        let l = &self.request.limits;
        envelope(text.as_bytes(), l.plaintext_bytes, l.json_depth)?;
        let mut object = Object::parse(text)?;
        let kind: String = decode(object.required("kind")?.get())?;
        match kind.as_str() {
            "text" => {
                if !matches!(self.request.choice, Choice::None | Choice::Auto) {
                    return Err(Error::Completion);
                }
                let text: String = decode(object.required("text")?.get())?;
                object.finish()?;
                Ok(AssistantResult::Text { text })
            }
            "call" => {
                let name: String = decode(object.required("name")?.get())?;
                identifier(&name, 64)?;
                match &self.request.choice {
                    Choice::None => return Err(Error::Completion),
                    Choice::Named(required) if required != &name => return Err(Error::Completion),
                    _ => {}
                }
                let schema = self.validators.get(&name).ok_or(Error::Completion)?;
                let arguments = object.required("arguments")?;
                object.finish()?;
                let parsed = argument(arguments.get(), l)?;
                if !schema.is_valid(arguments.get().as_bytes(), argument_limits(l), cancelled)? {
                    return Err(Error::Completion);
                }
                let arguments = canonical(parsed.value(), l.argument_bytes as usize)?;
                let id = call_id(&self.request.ids, |bytes| {
                    OsRng.try_fill_bytes(bytes).map_err(|_| Error::Randomness)
                })?;
                Ok(AssistantResult::Call {
                    id,
                    name,
                    arguments,
                })
            }
            _ => Err(Error::Completion),
        }
    }
}

fn call_id(
    history: &std::collections::BTreeSet<String>,
    mut random: impl FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<String, Error> {
    // A faulty RNG cannot create an unbounded local loop.
    for _ in 0..16 {
        let mut bytes = [0u8; 16];
        random(&mut bytes)?;
        let mut id = String::with_capacity(40);
        id.push_str("call_tp_");
        for byte in bytes {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            id.push(HEX[(byte >> 4) as usize] as char);
            id.push(HEX[(byte & 15) as usize] as char);
        }
        if !history.contains(&id) {
            return Ok(id);
        }
    }
    Err(Error::Randomness)
}

impl ValidatedCompletion {
    pub fn request_binding(&self) -> &crate::RequestBinding {
        &self.request_binding
    }
    pub fn result(&self) -> &AssistantResult {
        &self.result
    }
    pub fn reasoning(&self) -> Option<&str> {
        let reasoning = self.generation.reasoning();
        if reasoning.is_empty() {
            None
        } else {
            Some(reasoning)
        }
    }
    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn created(&self) -> u64 {
        self.created
    }
    /// Untrusted provider accounting, not locally inferred exact token counts.
    pub fn usage(&self) -> Option<&Usage> {
        self.generation.usage()
    }
    pub fn finish_reason(&self) -> &'static str {
        match self.result {
            AssistantResult::Text { .. } => "stop",
            AssistantResult::Call { .. } => "tool_calls",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn ids_use_exact_format_and_retry_only_local_collisions() {
        let first = call_id(&BTreeSet::new(), |b| {
            b.fill(0);
            Ok(())
        })
        .unwrap();
        assert_eq!(first, "call_tp_00000000000000000000000000000000");
        let history = BTreeSet::from([first]);
        let mut calls = 0;
        let id = call_id(&history, |b| {
            b.fill(calls);
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(id, "call_tp_01010101010101010101010101010101");
        assert_eq!(
            call_id(&history, |b| {
                b.fill(0);
                Ok(())
            }),
            Err(Error::Randomness)
        );
        assert_eq!(
            call_id(&history, |_| Err(Error::Randomness)),
            Err(Error::Randomness)
        );
    }
}
