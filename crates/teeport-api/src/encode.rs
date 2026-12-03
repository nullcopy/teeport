use crate::{Endpoint, Error, Limits, ModelAliases};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use std::io::{self, Write};
use teeport_codec::{AssistantResult, ValidatedCompletion};
use zeroize::Zeroizing;

/// Independently generated, never taken from caller or upstream headers.
pub struct RequestId(String);
impl RequestId {
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = [0; 16];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| Error::InternalError)?;
        let mut value = String::with_capacity(32);
        for b in bytes {
            const HEX: &[u8] = b"0123456789abcdef";
            value.push(HEX[(b >> 4) as usize] as char);
            value.push(HEX[(b & 15) as usize] as char);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Owned, zeroized response bytes with no formatting implementation.
pub struct PrivateBody(Zeroizing<Vec<u8>>);
impl PrivateBody {
    /// Explicit local network handoff; callers must not log or persist bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Fully serialized response, not an admission/release capability. Construction
/// failures return no response and therefore cannot cause partial HTTP headers.
pub struct PreparedResponse {
    status: u16,
    mime: &'static str,
    request_id: RequestId,
    allow: Option<&'static str>,
    body: PrivateBody,
    request_binding: Option<teeport_codec::RequestBinding>,
}
impl PreparedResponse {
    pub fn request_binding(&self) -> Option<&teeport_codec::RequestBinding> {
        self.request_binding.as_ref()
    }
    pub fn status(&self) -> u16 {
        self.status
    }
    pub fn body(&self) -> &PrivateBody {
        &self.body
    }
    /// Only local fixed values and local CSPRNG output are used in headers.
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        let mut result = vec![
            ("Content-Type", self.mime.to_owned()),
            ("Cache-Control", "no-store".into()),
            ("X-Content-Type-Options", "nosniff".into()),
            ("X-Request-ID", self.request_id.0.clone()),
            ("Content-Length", self.body.0.len().to_string()),
        ];
        if self.status >= 400 {
            result.push(("X-Should-Retry", "false".into()));
        }
        if self.status == 401 {
            result.push(("WWW-Authenticate", "Bearer".into()));
        }
        if let Some(allow) = self.allow {
            result.push(("Allow", allow.into()));
        }
        result
    }
    pub fn error(error: Error, endpoint: Option<Endpoint>, limits: &Limits) -> Result<Self, Error> {
        let allow = if error == Error::MethodNotAllowed {
            Some(endpoint.ok_or(Error::InternalError)?.allow())
        } else {
            None
        };
        #[derive(Serialize)]
        struct Detail {
            message: &'static str,
            r#type: &'static str,
            code: &'static str,
            param: Option<()>,
        }
        #[derive(Serialize)]
        struct Envelope {
            error: Detail,
        }
        let value = Envelope {
            error: Detail {
                message: error.message(),
                r#type: "teeport_error",
                code: error.code(),
                param: None,
            },
        };
        let body = json_body(&value, limits)?;
        Self::new(error.status(), "application/json", allow, body)
    }
    /// No credential, upstream client, policy or admission input is accepted.
    pub fn health(limits: &Limits) -> Result<Self, Error> {
        Self::fixed_status("ok", 200, limits)
    }
    /// Readiness is initialized resource state, not route admission.
    pub fn ready(initialized: bool, limits: &Limits) -> Result<Self, Error> {
        Self::fixed_status(
            if initialized { "ready" } else { "not_ready" },
            if initialized { 200 } else { 503 },
            limits,
        )
    }
    fn fixed_status(status: &'static str, code: u16, limits: &Limits) -> Result<Self, Error> {
        #[derive(Serialize)]
        struct Status {
            status: &'static str,
        }
        Self::new(
            code,
            "application/json",
            None,
            json_body(&Status { status }, limits)?,
        )
    }
    /// Call only after protected-endpoint syntax validation. No account probe.
    pub fn models(aliases: &ModelAliases, limits: &Limits) -> Result<Self, Error> {
        #[derive(Serialize)]
        struct Model<'a> {
            id: &'a str,
            object: &'static str,
            created: u64,
            owned_by: &'static str,
        }
        #[derive(Serialize)]
        struct List<'a> {
            object: &'static str,
            data: Vec<Model<'a>>,
        }
        let list = List {
            object: "list",
            data: aliases
                .iter()
                .map(|id| Model {
                    id,
                    object: "model",
                    created: 0,
                    owned_by: "teeport",
                })
                .collect(),
        };
        Self::new(200, "application/json", None, json_body(&list, limits)?)
    }
    fn new(
        status: u16,
        mime: &'static str,
        allow: Option<&'static str>,
        body: PrivateBody,
    ) -> Result<Self, Error> {
        Ok(Self {
            status,
            mime,
            allow,
            body,
            request_id: RequestId::generate()?,
            request_binding: None,
        })
    }
}

/// A per-write checked sink, including serde's escaped strings and framing.
/// No complete event/string is serialized to an intermediate unbounded buffer.
struct FiniteReplayWriter {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}
impl FiniteReplayWriter {
    fn new(limit: u64) -> Result<Self, Error> {
        let limit = usize::try_from(limit).map_err(|_| Error::InternalError)?;
        if limit == 0 || limit > isize::MAX as usize {
            return Err(Error::InternalError);
        }
        Ok(Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
        })
    }
    fn finish(self) -> PrivateBody {
        PrivateBody(self.bytes)
    }
    fn json(&mut self, value: &impl Serialize) -> Result<(), Error> {
        serde_json::to_writer(self, value).map_err(|_| Error::ResponseTooLarge)
    }
    fn literal(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.write_all(bytes).map_err(|_| Error::ResponseTooLarge)
    }
}
impl Write for FiniteReplayWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = self
            .bytes
            .len()
            .checked_add(bytes.len())
            .filter(|n| *n <= self.limit)
            .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
        // Check before reserve/copy, including a single oversized write.
        if len > self.bytes.capacity() {
            let capacity = len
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
fn json_body(value: &impl Serialize, limits: &Limits) -> Result<PrivateBody, Error> {
    limits.validate().map_err(|_| Error::InternalError)?;
    let mut writer = FiniteReplayWriter::new(limits.local_response_bytes)?;
    writer.json(value)?;
    Ok(writer.finish())
}

#[derive(Serialize)]
struct Function<'a> {
    name: &'a str,
    arguments: &'a str,
}
#[derive(Serialize)]
struct Call<'a> {
    id: &'a str,
    r#type: &'static str,
    function: Function<'a>,
}
#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<[Call<'a>; 1]>,
}
#[derive(Serialize)]
struct Usage {
    prompt_tokens: u64,
    completion_tokens: u64,
    total_tokens: u64,
}
#[derive(Serialize)]
struct JsonChoice<'a> {
    index: u8,
    message: Message<'a>,
    finish_reason: &'static str,
}
#[derive(Serialize)]
struct Completion<'a> {
    id: &'a str,
    object: &'static str,
    created: u64,
    model: &'a str,
    choices: [JsonChoice<'a>; 1],
    usage: Option<&'a Usage>,
}

// This view has no public constructor and cannot create a ValidatedCompletion.
struct View<'a> {
    result: &'a AssistantResult,
    reasoning: Option<&'a str>,
    id: &'a str,
    created: u64,
    model: &'a str,
    usage: Option<Usage>,
}
impl View<'_> {
    fn finish(&self) -> &'static str {
        match self.result {
            AssistantResult::Text { .. } => "stop",
            AssistantResult::Call { .. } => "tool_calls",
        }
    }
}

/// Only completely validated codec output can enter the public encoder.
/// `stream` and `include_usage` are request-local options, not upstream fields.
pub fn encode_completion(
    completion: &ValidatedCompletion,
    stream: bool,
    include_usage: bool,
    limits: &Limits,
) -> Result<PreparedResponse, Error> {
    let view = View {
        result: completion.result(),
        reasoning: completion.reasoning(),
        id: completion.id(),
        created: completion.created(),
        model: completion.model(),
        usage: completion.usage().map(|u| Usage {
            prompt_tokens: u.prompt_tokens,
            completion_tokens: u.completion_tokens,
            total_tokens: u.total_tokens,
        }),
    };
    let body = encode(&view, stream, include_usage, limits)?;
    let mut response = PreparedResponse::new(
        200,
        if stream {
            "text/event-stream"
        } else {
            "application/json"
        },
        None,
        body,
    )?;
    response.request_binding = Some(*completion.request_binding());
    Ok(response)
}

fn encode(
    view: &View<'_>,
    stream: bool,
    include_usage: bool,
    limits: &Limits,
) -> Result<PrivateBody, Error> {
    limits.validate().map_err(|_| Error::InternalError)?;
    if !stream && include_usage {
        return Err(Error::InvalidRequest);
    }
    if !stream {
        let (content, calls) = match view.result {
            AssistantResult::Text { text } => (Some(text.as_str()), None),
            AssistantResult::Call {
                id,
                name,
                arguments,
            } => (
                None,
                Some([Call {
                    id,
                    r#type: "function",
                    function: Function { name, arguments },
                }]),
            ),
        };
        return json_body(
            &Completion {
                id: view.id,
                object: "chat.completion",
                created: view.created,
                model: view.model,
                choices: [JsonChoice {
                    index: 0,
                    message: Message {
                        role: "assistant",
                        content,
                        reasoning_content: view.reasoning,
                        tool_calls: calls,
                    },
                    finish_reason: view.finish(),
                }],
                usage: view.usage.as_ref(),
            },
            limits,
        );
    }
    let mut replay = Replay {
        writer: FiniteReplayWriter::new(limits.local_response_bytes)?,
        events: 0,
        limits,
    };
    replay.event(
        view,
        Some(Delta {
            role: Some("assistant"),
            ..Delta::default()
        }),
        None,
        None,
    )?;
    if let Some(reasoning) = view.reasoning {
        for fragment in fragments(reasoning, limits.replay_chunk_bytes as usize)? {
            replay.event(
                view,
                Some(Delta {
                    reasoning_content: Some(fragment),
                    ..Delta::default()
                }),
                None,
                None,
            )?;
        }
    }
    match view.result {
        AssistantResult::Text { text } => {
            for fragment in fragments(text, limits.replay_chunk_bytes as usize)? {
                replay.event(
                    view,
                    Some(Delta {
                        content: Some(fragment),
                        ..Delta::default()
                    }),
                    None,
                    None,
                )?;
            }
        }
        AssistantResult::Call {
            id,
            name,
            arguments,
        } => {
            replay.event(
                view,
                Some(Delta {
                    tool_calls: Some([CallDelta {
                        index: 0,
                        id: Some(id),
                        r#type: Some("function"),
                        function: FunctionDelta {
                            name: Some(name),
                            arguments: Some(""),
                        },
                    }]),
                    ..Delta::default()
                }),
                None,
                None,
            )?;
            for fragment in fragments(arguments, limits.replay_chunk_bytes as usize)? {
                replay.event(
                    view,
                    Some(Delta {
                        tool_calls: Some([CallDelta {
                            index: 0,
                            id: None,
                            r#type: None,
                            function: FunctionDelta {
                                name: None,
                                arguments: Some(fragment),
                            },
                        }]),
                        ..Delta::default()
                    }),
                    None,
                    None,
                )?;
            }
        }
    }
    replay.event(view, Some(Delta::default()), Some(view.finish()), None)?;
    if include_usage {
        replay.event(view, None, None, view.usage.as_ref())?;
    }
    replay.charge_event()?;
    replay.writer.literal(b"data: [DONE]\n\n")?;
    Ok(replay.writer.finish())
}

#[derive(Default, Serialize)]
struct Delta<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_content: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<[CallDelta<'a>; 1]>,
}
#[derive(Serialize)]
struct CallDelta<'a> {
    index: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    r#type: Option<&'static str>,
    function: FunctionDelta<'a>,
}
#[derive(Serialize)]
struct FunctionDelta<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a str>,
}
#[derive(Serialize)]
struct ChunkChoice<'a> {
    index: u8,
    delta: Delta<'a>,
    finish_reason: Option<&'static str>,
}
#[derive(Serialize)]
struct Chunk<'a> {
    id: &'a str,
    object: &'static str,
    created: u64,
    model: &'a str,
    choices: Vec<ChunkChoice<'a>>,
    usage: Option<&'a Usage>,
}
struct Replay<'a> {
    writer: FiniteReplayWriter,
    events: u64,
    limits: &'a Limits,
}
impl Replay<'_> {
    fn charge_event(&mut self) -> Result<(), Error> {
        self.events = self
            .events
            .checked_add(1)
            .filter(|n| *n <= self.limits.sse_events)
            .ok_or(Error::ResponseTooLarge)?;
        Ok(())
    }
    fn event(
        &mut self,
        view: &View<'_>,
        delta: Option<Delta<'_>>,
        finish_reason: Option<&'static str>,
        usage: Option<&Usage>,
    ) -> Result<(), Error> {
        self.charge_event()?;
        let start = self.writer.bytes.len();
        let total_limit = self.writer.limit;
        let event_limit = self
            .limits
            .sse_event_bytes
            .min(self.limits.sse_line_bytes.saturating_add(2));
        self.writer.limit = total_limit.min(
            start
                .checked_add(event_limit as usize)
                .ok_or(Error::ResponseTooLarge)?,
        );
        self.writer.literal(b"data: ")?;
        self.writer.json(&Chunk {
            id: view.id,
            object: "chat.completion.chunk",
            created: view.created,
            model: view.model,
            choices: delta
                .into_iter()
                .map(|delta| ChunkChoice {
                    index: 0,
                    delta,
                    finish_reason,
                })
                .collect(),
            usage,
        })?;
        self.writer.literal(b"\n\n")?;
        self.writer.limit = total_limit;
        let size = (self.writer.bytes.len() - start) as u64;
        if size > self.limits.sse_event_bytes || size - 2 > self.limits.sse_line_bytes {
            return Err(Error::ResponseTooLarge);
        }
        Ok(())
    }
}

fn fragments(text: &str, limit: usize) -> Result<impl Iterator<Item = &str>, Error> {
    if limit == 0 {
        return Err(Error::InternalError);
    }
    if text.chars().any(|c| c.len_utf8() > limit) {
        return Err(Error::ResponseTooLarge);
    }
    Ok(Fragments { text, limit })
}
struct Fragments<'a> {
    text: &'a str,
    limit: usize,
}
impl<'a> Iterator for Fragments<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<Self::Item> {
        if self.text.is_empty() {
            return None;
        }
        let mut n = self.limit.min(self.text.len());
        while !self.text.is_char_boundary(n) {
            n -= 1;
        }
        let (fragment, rest) = self.text.split_at(n);
        self.text = rest;
        Some(fragment)
    }
}

#[cfg(test)]
mod tests;
