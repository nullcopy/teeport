use crate::json::*;
use crate::{Error, Limits, SYSTEM_INSTRUCTION, VERSION};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use teeport_schema::{check_aggregate, preflight, IsolatedSchema, PreparedSchema, SchemaWorker};
use zeroize::Zeroizing;

/// Opaque request-object identity, never serialized, logged or used as evidence.
/// Only successful bounded request parsing constructs one.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RequestBinding([u8; 32]);

/// Public generation controls only. No conversation-bearing values are present.
pub struct PublicControls {
    pub max_tokens: u64,
    pub temperature: Option<Value>,
    pub top_p: Option<Value>,
}

/// Local encoding options, never included in upstream plaintext or controls.
pub struct LocalOptions {
    pub stream: bool,
    pub include_usage: bool,
}

pub(crate) enum Choice {
    None,
    Auto,
    Required,
    Named(String),
}

struct Tool {
    name: String,
    original: Raw,
}

/// Pure parsing/preflight success, not compiled tools or an admitted request.
/// No Debug/serialization implementation can accidentally expose content.
pub struct ValidatedRequest {
    binding: RequestBinding,
    pub(crate) limits: Limits,
    pub(crate) model: String,
    pub(crate) ids: BTreeSet<String>,
    pub(crate) choice: Choice,
    transcript: Zeroizing<String>,
    controls: PublicControls,
    explicit_output_budget: bool,
    local: LocalOptions,
    tools: Vec<Tool>,
}

/// An inseparable normalized transcript and private current-tool validation
/// context. Only isolated compilation can create this type.
pub struct ProtectedTranscript {
    pub(crate) request: ValidatedRequest,
    pub(crate) validators: BTreeMap<String, Validator>,
}

pub(crate) enum Validator {
    Isolated(IsolatedSchema),
    #[cfg(test)]
    TestOnly(teeport_schema::BoundedValidator),
}

impl Validator {
    pub(crate) fn is_valid(
        &self,
        input: &[u8],
        limits: teeport_schema::JsonLimits,
        cancelled: Option<&AtomicBool>,
    ) -> Result<bool, teeport_schema::Error> {
        match self {
            Self::Isolated(schema) => match cancelled {
                Some(flag) => schema.is_valid_cancellable(input, limits, flag),
                None => schema.is_valid(input, limits),
            },
            #[cfg(test)]
            Self::TestOnly(schema) => schema.is_valid(input, limits),
        }
    }
}

impl ValidatedRequest {
    /// Reject all unsupported fields, malformed histories and schema preflight
    /// failures before any compiler process is started.
    pub fn parse(input: &[u8], limits: Limits) -> Result<Self, Error> {
        limits.validate().map_err(|_| Error::Limit)?;
        // The HTTP-body ceiling may be configurable above the serial profile;
        // this codec never increases its versioned allocation envelope.
        let raw = envelope(
            input,
            limits.body_bytes.min(Limits::default().body_bytes),
            limits.json_depth,
        )?;
        let mut root = Object::parse(raw)?;
        let model: String = decode(root.required("model")?.get())?;
        if model.is_empty() || model.len() > 256 {
            return Err(Error::Request);
        }
        let (controls, explicit_output_budget) = controls(&mut root, &limits)?;
        let local = local(&mut root)?;
        if let Some(raw) = root.take("n") {
            scalar_number(raw.get(), &limits)?;
            if decode::<u64>(raw.get())? != 1 {
                return Err(Error::Request);
            }
        }
        if let Some(raw) = root.take("parallel_tool_calls") {
            if decode::<bool>(raw.get())? {
                return Err(Error::Conversation);
            }
        }
        let (tools, tool_values) = tools(root.take("tools"), &limits)?;
        let (choice, choice_value) = choice(root.take("tool_choice"), &tools)?;
        let (messages, ids) = messages(root.required("messages")?.get(), &limits)?;
        root.finish()?;
        let transcript_limit = (limits.transcript_bytes as usize)
            .checked_sub(SYSTEM_INSTRUCTION.len())
            .ok_or(Error::Limit)?;
        let transcript = canonical(
            &json!({
                "codec": VERSION, "messages": messages,
                "tools": tool_values, "tool_choice": choice_value
            }),
            transcript_limit,
        )?;
        let mut binding = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut binding)
            .map_err(|_| Error::Randomness)?;
        Ok(Self {
            binding: RequestBinding(binding),
            limits,
            model,
            ids,
            choice,
            transcript: Zeroizing::new(transcript),
            controls,
            explicit_output_budget,
            local,
            tools,
        })
    }

    /// Cold compile every tool using the actual supervised worker. A failed
    /// compilation/resource reservation drops the entire request.
    pub fn prepare(self, worker: &SchemaWorker) -> Result<ProtectedTranscript, Error> {
        self.prepare_with(worker, None)
    }

    /// A text-only request has no schema to compile or evaluate. This path still
    /// retains the actual parser's transcript, history and validation context.
    pub fn prepare_without_tools(self) -> Result<ProtectedTranscript, Error> {
        if !self.tools.is_empty() {
            return Err(Error::Conversation);
        }
        Ok(ProtectedTranscript {
            request: self,
            validators: BTreeMap::new(),
        })
    }

    pub fn prepare_cancellable(
        self,
        worker: &SchemaWorker,
        cancelled: &AtomicBool,
    ) -> Result<ProtectedTranscript, Error> {
        self.prepare_with(worker, Some(cancelled))
    }

    fn prepare_with(
        self,
        worker: &SchemaWorker,
        cancelled: Option<&AtomicBool>,
    ) -> Result<ProtectedTranscript, Error> {
        check_cancelled(cancelled)?;
        let mut validators = BTreeMap::new();
        for tool in &self.tools {
            let schema = match cancelled {
                Some(flag) => worker.prepare_cancellable(
                    tool.original.get().as_bytes(),
                    schema_limits(&self.limits),
                    flag,
                )?,
                None => {
                    worker.prepare(tool.original.get().as_bytes(), schema_limits(&self.limits))?
                }
            };
            validators.insert(tool.name.clone(), Validator::Isolated(schema));
        }
        check_cancelled(cancelled)?;
        Ok(ProtectedTranscript {
            request: self,
            validators,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }
    pub fn controls(&self) -> &PublicControls {
        &self.controls
    }
    /// Route caps can lower an omitted local default, never silently truncate an
    /// explicitly requested output allowance.
    pub fn limit_output(&mut self, maximum: u64) -> Result<(), Error> {
        if maximum == 0 || (self.explicit_output_budget && self.controls.max_tokens > maximum) {
            return Err(Error::Request);
        }
        self.controls.max_tokens = self.controls.max_tokens.min(maximum);
        Ok(())
    }
    pub fn local_options(&self) -> &LocalOptions {
        &self.local
    }
    pub fn encoded_bytes(&self) -> usize {
        SYSTEM_INSTRUCTION.len() + self.transcript.len()
    }

    /// Unit-test semantic oracle only; absent from production artifacts.
    #[cfg(test)]
    pub(crate) fn prepare_test(self) -> ProtectedTranscript {
        let validators = self
            .tools
            .iter()
            .map(|tool| {
                let schema = preflight(tool.original.get().as_bytes(), schema_limits(&self.limits))
                    .unwrap()
                    .compile()
                    .unwrap();
                (tool.name.clone(), Validator::TestOnly(schema))
            })
            .collect();
        ProtectedTranscript {
            request: self,
            validators,
        }
    }
}

pub(crate) fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), Error> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
        Err(Error::Limit)
    } else {
        Ok(())
    }
}

impl ProtectedTranscript {
    pub fn request_binding(&self) -> RequestBinding {
        self.request.binding
    }
    pub fn system_plaintext(&self) -> &'static str {
        SYSTEM_INSTRUCTION
    }
    pub fn user_plaintext(&self) -> &str {
        &self.request.transcript
    }
    pub fn model(&self) -> &str {
        self.request.model()
    }
    pub fn controls(&self) -> &PublicControls {
        self.request.controls()
    }
    pub fn local_options(&self) -> &LocalOptions {
        self.request.local_options()
    }
    pub fn encoded_bytes(&self) -> usize {
        self.request.encoded_bytes()
    }

    /// Exact ciphertext-field byte growth, excluding outer public HTTP/JSON
    /// framing. This is not a tokenizer or context admission estimate.
    pub fn encrypted_field_bytes(&self) -> Result<usize, Error> {
        self.encoded_bytes()
            .checked_mul(2)
            .and_then(|v| v.checked_add(372))
            .ok_or(Error::Limit)
    }
}

fn controls(root: &mut Object, l: &Limits) -> Result<(PublicControls, bool), Error> {
    let raw_maximum = root.take("max_tokens");
    let explicit = raw_maximum.is_some();
    let max_tokens = match raw_maximum {
        Some(v) => {
            scalar_number(v.get(), l)?;
            decode::<u64>(v.get())?
        }
        None => l.default_output_tokens,
    };
    if max_tokens == 0 || max_tokens > l.output_tokens || max_tokens > (1 << 53) - 1 {
        return Err(Error::Request);
    }
    let mut number = |name, low: f64, high: f64, exclusive| -> Result<Option<Value>, Error> {
        root.take(name)
            .map(|v| {
                let value = scalar_number(v.get(), l)?;
                let n = value.as_f64().ok_or(Error::Request)?;
                if n < low || n > high || (exclusive && n == low) {
                    return Err(Error::Request);
                }
                Ok(value)
            })
            .transpose()
    };
    Ok((
        PublicControls {
            max_tokens,
            temperature: number("temperature", 0.0, 2.0, false)?,
            top_p: number("top_p", 0.0, 1.0, true)?,
        },
        explicit,
    ))
}

fn local(root: &mut Object) -> Result<LocalOptions, Error> {
    let stream = root
        .take("stream")
        .map(|v| decode::<bool>(v.get()))
        .transpose()?
        .unwrap_or(false);
    let include_usage = if let Some(raw) = root.take("stream_options") {
        if !stream {
            return Err(Error::Request);
        }
        let mut object = Object::parse(raw.get())?;
        let usage = decode::<bool>(object.required("include_usage")?.get())?;
        object.finish()?;
        usage
    } else {
        false
    };
    Ok(LocalOptions {
        stream,
        include_usage,
    })
}

fn tools(raw: Option<Raw>, l: &Limits) -> Result<(Vec<Tool>, Vec<Value>), Error> {
    let Some(raw) = raw else {
        return Ok((vec![], vec![]));
    };
    if raw.get().len() as u64 > l.tool_definitions_bytes {
        return Err(Error::Limit);
    }
    let entries: Vec<Raw> = decode(raw.get())?;
    if entries.len() as u64 > l.tools {
        return Err(Error::Limit);
    }
    let mut sorted = BTreeMap::new();
    let mut preflights: Vec<PreparedSchema> = Vec::new();
    for entry in entries {
        let mut object = Object::parse(entry.get())?;
        if decode::<String>(object.required("type")?.get())? != "function" {
            return Err(Error::Field);
        }
        let mut function = Object::parse(object.required("function")?.get())?;
        object.finish()?;
        let name: String = decode(function.required("name")?.get())?;
        identifier(&name, 64)?;
        let description = function
            .take("description")
            .map(|v| decode::<String>(v.get()))
            .transpose()?
            .unwrap_or_default();
        let strict = function
            .take("strict")
            .map(|v| decode::<bool>(v.get()))
            .transpose()?
            .unwrap_or(false);
        let original = function.required("parameters")?;
        function.finish()?;
        let prepared = preflight(original.get().as_bytes(), schema_limits(l))?;
        // Keep original tokens for worker compilation, not the JCS spelling.
        let parsed = teeport_schema::parse(original.get().as_bytes(), schema_limits(l).json)?;
        let value = json!({"name": name, "description": description, "strict": strict,
            "parameters": parsed.value()});
        preflights.push(prepared);
        if sorted
            .insert(name.clone(), (Tool { name, original }, value))
            .is_some()
        {
            return Err(Error::Conversation);
        }
    }
    check_aggregate(&preflights, l.schema_nodes)?;
    // Bound canonical definitions as well as caller spelling.
    let values: Vec<Value> = sorted.values().map(|(_, v)| v.clone()).collect();
    canonical(
        &Value::Array(values.clone()),
        l.tool_definitions_bytes as usize,
    )?;
    Ok((sorted.into_values().map(|(t, _)| t).collect(), values))
}

fn choice(raw: Option<Raw>, tools: &[Tool]) -> Result<(Choice, Value), Error> {
    let mode = if let Some(raw) = raw {
        if raw.get().trim_start().starts_with('"') {
            decode::<String>(raw.get())?
        } else {
            let mut object = Object::parse(raw.get())?;
            if decode::<String>(object.required("type")?.get())? != "function" {
                return Err(Error::Request);
            }
            let mut function = Object::parse(object.required("function")?.get())?;
            object.finish()?;
            let name: String = decode(function.required("name")?.get())?;
            function.finish()?;
            if !tools.iter().any(|t| t.name == name) {
                return Err(Error::Conversation);
            }
            return Ok((
                Choice::Named(name.clone()),
                json!({"mode":"named","name":name}),
            ));
        }
    } else if tools.is_empty() {
        "none".into()
    } else {
        "auto".into()
    };
    let choice = match mode.as_str() {
        "none" => Choice::None,
        "auto" if !tools.is_empty() => Choice::Auto,
        "required" if !tools.is_empty() => Choice::Required,
        _ => return Err(Error::Conversation),
    };
    Ok((choice, json!({"mode": mode})))
}

fn content(raw: &str, l: &Limits) -> Result<String, Error> {
    let result = if raw.trim_start().starts_with('"') {
        decode::<String>(raw)?
    } else {
        let parts: Vec<Raw> = decode(raw)?;
        let mut text = String::new();
        for part in parts {
            let mut object = Object::parse(part.get())?;
            if decode::<String>(object.required("type")?.get())? != "text" {
                return Err(Error::Field);
            }
            let value: String = decode(object.required("text")?.get())?;
            object.finish()?;
            if value.len() > (l.message_bytes as usize).saturating_sub(text.len()) {
                return Err(Error::Limit);
            }
            text.try_reserve(value.len()).map_err(|_| Error::Limit)?;
            text.push_str(&value);
        }
        text
    };
    if result.len() as u64 > l.message_bytes {
        return Err(Error::Limit);
    }
    Ok(result)
}

fn messages(raw: &str, l: &Limits) -> Result<(Vec<Value>, BTreeSet<String>), Error> {
    let entries: Vec<Raw> = decode(raw)?;
    if entries.is_empty() || entries.len() as u64 > l.messages {
        return Err(Error::Limit);
    }
    let mut result = Vec::new();
    let mut ids = BTreeSet::new();
    let mut pending: Option<String> = None;
    for entry in entries {
        // Includes reasoning, calls and escaped arguments, not only content.
        if entry.get().len() as u64 > l.message_bytes {
            return Err(Error::Limit);
        }
        let mut object = Object::parse(entry.get())?;
        let role: String = decode(object.required("role")?.get())?;
        if !["system", "developer", "user", "assistant", "tool"].contains(&role.as_str()) {
            return Err(Error::Conversation);
        }
        if pending.is_some() && role != "tool" {
            return Err(Error::Conversation);
        }
        let mut message = json!({"role": role});
        if role != "tool" {
            if let Some(raw) = object.take("name") {
                let name: String = decode(raw.get())?;
                identifier(&name, 64)?;
                message["name"] = json!(name);
            }
        }
        let mut has_call = false;
        if role == "assistant" {
            if let Some(raw) = object.take("reasoning_content") {
                message["reasoning"] = json!(decode::<String>(raw.get())?);
            }
            if let Some(raw) = object.take("tool_calls") {
                let calls: Vec<Raw> = decode(raw.get())?;
                if calls.len() != 1 {
                    return Err(Error::Conversation);
                }
                let mut call = Object::parse(calls[0].get())?;
                let id: String = decode(call.required("id")?.get())?;
                identifier(&id, 128)?;
                if !ids.insert(id.clone()) {
                    return Err(Error::Conversation);
                }
                if decode::<String>(call.required("type")?.get())? != "function" {
                    return Err(Error::Field);
                }
                let mut function = Object::parse(call.required("function")?.get())?;
                call.finish()?;
                let name: String = decode(function.required("name")?.get())?;
                identifier(&name, 64)?;
                let arguments: String = decode(function.required("arguments")?.get())?;
                function.finish()?;
                let parsed = argument(&arguments, l)?;
                message["calls"] = json!([{"id": id, "name":name, "arguments":parsed.value()}]);
                pending = Some(id);
                has_call = true;
            }
        } else if role == "tool" {
            let id: String = decode(object.required("tool_call_id")?.get())?;
            identifier(&id, 128)?;
            if pending.as_deref() != Some(&id) {
                return Err(Error::Conversation);
            }
            pending = None;
            message["call_id"] = json!(id);
        }
        message["content"] = match object.take("content") {
            None if has_call => Value::Null,
            Some(raw) if has_call && raw.get() == "null" => Value::Null,
            Some(raw) => json!(content(raw.get(), l)?),
            None => return Err(Error::Conversation),
        };
        object.finish()?;
        // Concatenated text has no new separators; canonical escaping is bounded
        // before this normalized message joins the complete transcript.
        canonical(&message, l.message_bytes as usize)?;
        result.push(message);
    }
    if pending.is_some() {
        return Err(Error::Conversation);
    }
    Ok((result, ids))
}
