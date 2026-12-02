//! Bounded legacy SSE framing. A complete transport is not authenticated origin.

use serde::Deserialize;
use teeport_crypto::{open_field, EnvelopeSet, FieldLimits, ReplyKey};
use thiserror::Error;
use zeroize::Zeroizing;

const SAFE_INTEGER: u64 = (1 << 53) - 1;

fn present_nonnull<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum Error {
    #[error("upstream protocol rejected")]
    Protocol,
    #[error("upstream generation incomplete")]
    Incomplete,
    #[error("upstream resource limit exceeded")]
    Limit,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub body_bytes: usize,
    pub line_bytes: usize,
    pub event_bytes: usize,
    pub records: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body_bytes: 16 * 1024 * 1024,
            line_bytes: 2 * 1024 * 1024,
            event_bytes: 2 * 1024 * 1024,
            records: 16384,
        }
    }
}

/// Encrypted fields remain untrusted until every envelope and the codec pass.
pub struct EncryptedGeneration {
    fragments: Vec<EncryptedFragment>,
    usage: Option<Usage>,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum DecryptionError {
    #[error("encrypted generation rejected")]
    Invalid,
    #[error("generation resource limit exceeded")]
    Limit,
    #[error("unqualified reasoning channel")]
    ReasoningChannel,
}

/// Exactly one reasoning wire name is selected by route qualification.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ReasoningChannel {
    Disabled,
    Reasoning,
    ReasoningContent,
}

/// Decrypted channels still require codec, admission-lease and release checks.
/// This type deliberately has no Debug, Display or serialization implementation.
pub struct DecryptedGeneration {
    content: Zeroizing<String>,
    reasoning: Zeroizing<String>,
    usage: Option<Usage>,
}

impl DecryptedGeneration {
    pub fn content(&self) -> &str {
        &self.content
    }

    pub fn reasoning(&self) -> &str {
        &self.reasoning
    }

    pub fn usage(&self) -> Option<&Usage> {
        self.usage.as_ref()
    }
}

impl EncryptedGeneration {
    /// Decrypt only after clean transport EOF. Any field error drops all plaintext.
    pub fn decrypt(
        self,
        reply_key: &ReplyKey,
        field_limits: FieldLimits,
        max_plaintext_bytes: usize,
        max_envelopes: usize,
        reasoning_channel: ReasoningChannel,
    ) -> Result<DecryptedGeneration, DecryptionError> {
        if max_plaintext_bytes == 0 || max_envelopes == 0 {
            return Err(DecryptionError::Limit);
        }
        let mut seen = EnvelopeSet::new(max_envelopes).map_err(|_| DecryptionError::Limit)?;
        let mut content = Zeroizing::new(String::new());
        let mut reasoning = Zeroizing::new(String::new());
        let mut total = 0usize;
        for fragment in self.fragments {
            let target = match (fragment.channel, reasoning_channel) {
                (Channel::Content, _) => &mut content,
                (Channel::Reasoning, ReasoningChannel::Reasoning)
                | (Channel::ReasoningContent, ReasoningChannel::ReasoningContent) => &mut reasoning,
                _ => return Err(DecryptionError::ReasoningChannel),
            };
            let opened = open_field(reply_key, &fragment.envelope, field_limits, &mut seen)
                .map_err(|_| DecryptionError::Invalid)?;
            total = total
                .checked_add(opened.plaintext().len())
                .ok_or(DecryptionError::Limit)?;
            if total > max_plaintext_bytes {
                return Err(DecryptionError::Limit);
            }
            target.push_str(opened.plaintext());
        }
        Ok(DecryptedGeneration {
            content,
            reasoning,
            usage: self.usage,
        })
    }
}

struct EncryptedFragment {
    channel: Channel,
    envelope: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Channel {
    Content,
    Reasoning,
    ReasoningContent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    #[serde(default, deserialize_with = "present_nonnull")]
    pub prompt_tokens_details: Option<PromptDetails>,
    #[serde(default, deserialize_with = "present_nonnull")]
    pub completion_tokens_details: Option<CompletionDetails>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptDetails {
    pub cached_tokens: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionDetails {
    pub reasoning_tokens: u64,
}

impl Usage {
    fn validate(&self) -> Result<(), Error> {
        let values = [
            self.prompt_tokens,
            self.completion_tokens,
            self.total_tokens,
            self.prompt_tokens_details
                .as_ref()
                .map_or(0, |v| v.cached_tokens),
            self.completion_tokens_details
                .as_ref()
                .map_or(0, |v| v.reasoning_tokens),
        ];
        if values.into_iter().any(|v| v > SAFE_INTEGER) {
            return Err(Error::Protocol);
        }
        if self.prompt_tokens.checked_add(self.completion_tokens) != Some(self.total_tokens)
            || self
                .prompt_tokens_details
                .as_ref()
                .is_some_and(|v| v.cached_tokens > self.prompt_tokens)
            || self
                .completion_tokens_details
                .as_ref()
                .is_some_and(|v| v.reasoning_tokens > self.completion_tokens)
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    #[serde(default, deserialize_with = "present_nonnull")]
    id: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    model: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    created: Option<u64>,
    #[serde(default, deserialize_with = "present_nonnull")]
    object: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    system_fingerprint: Option<String>,
    choices: Vec<Choice>,
    #[serde(default, deserialize_with = "present_nonnull")]
    usage: Option<Usage>,
    #[serde(default, deserialize_with = "present_nonnull")]
    cost: Option<Box<serde_json::value::RawValue>>,
    #[serde(default, deserialize_with = "present_nonnull")]
    venice_parameters: Option<VeniceParameters>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VeniceParameters {
    #[serde(default, deserialize_with = "present_nonnull")]
    enable_e2ee: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    enable_web_search: Option<String>,
    #[serde(default, deserialize_with = "present_nonnull")]
    include_venice_system_prompt: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    enable_web_citations: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    enable_web_scraping: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    include_search_results_in_stream: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    return_search_results_as_documents: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    web_search_citations: Option<Vec<EmptyCitation>>,
    #[serde(default, deserialize_with = "present_nonnull")]
    strip_thinking_response: Option<bool>,
    #[serde(default, deserialize_with = "present_nonnull")]
    disable_thinking: Option<bool>,
}

// Nonempty citation arrays are forbidden, regardless of element shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyCitation {}

impl VeniceParameters {
    fn validate(&self) -> Result<(), Error> {
        if self.enable_e2ee == Some(false)
            || self
                .enable_web_search
                .as_deref()
                .is_some_and(|v| v != "off")
            || [
                self.include_venice_system_prompt,
                self.enable_web_citations,
                self.enable_web_scraping,
                self.include_search_results_in_stream,
                self.return_search_results_as_documents,
            ]
            .contains(&Some(true))
            || self
                .web_search_citations
                .as_ref()
                .is_some_and(|v| !v.is_empty())
        {
            return Err(Error::Protocol);
        }
        // These flags are accepted metadata, not proof of reasoning protection.
        let _ = (self.strip_thinking_response, self.disable_thinking);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    index: u64,
    delta: Delta,
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    #[serde(default, deserialize_with = "present_nonnull")]
    role: Option<String>,
    content: Option<String>,
    reasoning: Option<String>,
    reasoning_content: Option<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Choices,
    Terminal,
    Done,
    Failed,
}

/// No fragments are returned until `finish` confirms terminal choice and EOF.
pub struct Parser {
    limits: Limits,
    state: State,
    wire_model: String,
    line: Vec<u8>,
    data: String,
    has_data: bool,
    body_bytes: usize,
    records: usize,
    choice_seen: bool,
    id: Option<String>,
    created: Option<u64>,
    fragments: Vec<EncryptedFragment>,
    usage: Option<Usage>,
}

impl Parser {
    pub fn new(wire_model: &str, limits: Limits) -> Result<Self, Error> {
        if wire_model.is_empty()
            || wire_model.len() > 256
            || [
                limits.body_bytes,
                limits.line_bytes,
                limits.event_bytes,
                limits.records,
            ]
            .contains(&0)
            || limits.line_bytes > limits.body_bytes
            || limits.event_bytes > limits.body_bytes
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            limits,
            state: State::Choices,
            wire_model: wire_model.to_owned(),
            line: Vec::new(),
            data: String::new(),
            has_data: false,
            body_bytes: 0,
            records: 0,
            choice_seen: false,
            id: None,
            created: None,
            fragments: Vec::new(),
            usage: None,
        })
    }

    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.state == State::Failed {
            return Err(Error::Protocol);
        }
        let result = self.feed_inner(bytes);
        if result.is_err() {
            self.state = State::Failed;
            self.fragments.clear();
        }
        result
    }

    fn feed_inner(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.body_bytes = self
            .body_bytes
            .checked_add(bytes.len())
            .ok_or(Error::Limit)?;
        if self.body_bytes > self.limits.body_bytes {
            return Err(Error::Limit);
        }
        for &byte in bytes {
            if byte == 0 {
                return Err(Error::Protocol);
            }
            if byte == b'\n' {
                let mut raw = std::mem::take(&mut self.line);
                if raw.last() == Some(&b'\r') {
                    raw.pop();
                }
                let line = std::str::from_utf8(&raw).map_err(|_| Error::Protocol)?;
                if line.contains('\r') || line.starts_with('\u{feff}') {
                    return Err(Error::Protocol);
                }
                self.process_line(line)?;
            } else {
                if self.line.len() >= self.limits.line_bytes {
                    return Err(Error::Limit);
                }
                self.line.push(byte);
            }
        }
        Ok(())
    }

    fn count_record(&mut self) -> Result<(), Error> {
        self.records = self.records.checked_add(1).ok_or(Error::Limit)?;
        if self.records > self.limits.records {
            return Err(Error::Limit);
        }
        Ok(())
    }

    fn process_line(&mut self, line: &str) -> Result<(), Error> {
        if line.is_empty() {
            self.count_record()?;
            if self.has_data {
                let data = std::mem::take(&mut self.data);
                self.has_data = false;
                self.process_data(&data)?;
            }
        } else if line.starts_with(':') {
            self.count_record()?;
        } else {
            if self.state == State::Done {
                return Err(Error::Protocol);
            }
            let value = line.strip_prefix("data:").ok_or(Error::Protocol)?;
            let value = value.strip_prefix(' ').unwrap_or(value);
            let separator = usize::from(self.has_data);
            let length = self
                .data
                .len()
                .checked_add(separator)
                .and_then(|v| v.checked_add(value.len()))
                .ok_or(Error::Limit)?;
            if length > self.limits.event_bytes {
                return Err(Error::Limit);
            }
            if self.has_data {
                self.data.push('\n');
            }
            self.data.push_str(value);
            self.has_data = true;
        }
        Ok(())
    }

    fn process_data(&mut self, data: &str) -> Result<(), Error> {
        if data == "[DONE]" {
            if self.state != State::Terminal {
                return Err(Error::Protocol);
            }
            self.state = State::Done;
            return Ok(());
        }
        let event: Event = serde_json::from_str(data).map_err(|_| Error::Protocol)?;
        self.metadata(&event)?;
        if let Some(ref usage) = event.usage {
            usage.validate()?;
            if self.usage.is_some() {
                return Err(Error::Protocol);
            }
        }
        if event.choices.is_empty() {
            if self.state != State::Terminal || event.usage.is_none() {
                return Err(Error::Protocol);
            }
            self.usage = event.usage;
            return Ok(());
        }
        if self.state != State::Choices || event.choices.len() != 1 {
            return Err(Error::Protocol);
        }
        let choice = event.choices.into_iter().next().ok_or(Error::Protocol)?;
        if choice.index != 0 {
            return Err(Error::Protocol);
        }
        if let Some(ref role) = choice.delta.role {
            if self.choice_seen || role != "assistant" {
                return Err(Error::Protocol);
            }
        }
        self.choice_seen = true;
        for (channel, value) in [
            (Channel::Content, choice.delta.content),
            (Channel::Reasoning, choice.delta.reasoning),
            (Channel::ReasoningContent, choice.delta.reasoning_content),
        ] {
            if let Some(envelope) = value.filter(|v| !v.is_empty()) {
                if envelope.len() < 186
                    || envelope.len() % 2 != 0
                    || !envelope.bytes().all(|v| v.is_ascii_hexdigit())
                    || !envelope.starts_with("04")
                {
                    return Err(Error::Protocol);
                }
                self.fragments.push(EncryptedFragment { channel, envelope });
            }
        }
        if let Some(reason) = choice.finish_reason {
            if reason != "stop" {
                return Err(Error::Protocol);
            }
            self.state = State::Terminal;
            self.usage = event.usage;
        } else if event.usage.is_some() {
            return Err(Error::Protocol);
        }
        Ok(())
    }

    fn metadata(&mut self, event: &Event) -> Result<(), Error> {
        if let Some(ref id) = event.id {
            if id.is_empty() || id.len() > 256 || self.id.as_ref().is_some_and(|old| old != id) {
                return Err(Error::Protocol);
            }
            self.id = Some(id.clone());
        }
        if event.model.as_ref().is_some_and(|v| v != &self.wire_model)
            || event
                .object
                .as_deref()
                .is_some_and(|v| v != "chat.completion.chunk")
            || event
                .system_fingerprint
                .as_ref()
                .is_some_and(|v| v.len() > 256)
        {
            return Err(Error::Protocol);
        }
        if let Some(created) = event.created {
            if created > SAFE_INTEGER || self.created.is_some_and(|old| old != created) {
                return Err(Error::Protocol);
            }
            self.created = Some(created);
        }
        if let Some(ref cost) = event.cost {
            let literal = cost.get();
            if !literal.starts_with(|c: char| c == '-' || c.is_ascii_digit()) {
                return Err(Error::Protocol);
            }
            let negative_nonzero = literal.starts_with('-')
                && literal
                    .split(['e', 'E'])
                    .next()
                    .unwrap_or("")
                    .bytes()
                    .any(|byte| matches!(byte, b'1'..=b'9'));
            if negative_nonzero || !literal.parse::<f64>().is_ok_and(|value| value.is_finite()) {
                return Err(Error::Protocol);
            }
        }
        if let Some(ref parameters) = event.venice_parameters {
            parameters.validate()?;
        }
        Ok(())
    }

    /// Call only on clean HTTP EOF. Framing errors must discard the parser.
    pub fn finish(self) -> Result<EncryptedGeneration, Error> {
        if self.state != State::Done || !self.line.is_empty() || self.has_data {
            return Err(Error::Incomplete);
        }
        Ok(EncryptedGeneration {
            fragments: self.fragments,
            usage: self.usage,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(data: &str) -> String {
        format!("data: {data}\n\n")
    }

    fn terminal() -> String {
        framed(r#"{"model":"test","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#)
    }

    fn valid() -> String {
        let envelope = format!("04{}", "ab".repeat(92));
        format!(
            "{}{}{}: bounded comment\n\n",
            framed(&format!(
                r#"{{"id":"synthetic","choices":[{{"index":0,"delta":{{"role":"assistant","content":"{envelope}"}},"finish_reason":null}}]}}"#
            )),
            terminal(),
            framed("[DONE]")
        )
    }

    fn parse(data: &[u8]) -> Result<EncryptedGeneration, Error> {
        let mut parser = Parser::new("test", Limits::default())?;
        parser.feed(data)?;
        parser.finish()
    }

    #[test]
    fn all_fragment_boundaries_preserve_generation() {
        let input = valid();
        for split in 0..=input.len() {
            let mut parser = Parser::new("test", Limits::default()).unwrap();
            parser.feed(&input.as_bytes()[..split]).unwrap();
            parser.feed(&input.as_bytes()[split..]).unwrap();
            let result = parser.finish().unwrap();
            assert_eq!(result.fragments.len(), 1);
            assert_eq!(result.fragments[0].channel, Channel::Content);
        }
        let mut parser = Parser::new("test", Limits::default()).unwrap();
        for byte in input.bytes() {
            parser.feed(&[byte]).unwrap();
        }
        assert_eq!(parser.finish().unwrap().fragments.len(), 1);
        assert!(parse(input.replace('\n', "\r\n").as_bytes()).is_ok());
    }

    #[test]
    fn every_truncation_before_done_is_rejected() {
        let input = format!("{}{}", terminal(), framed("[DONE]"));
        for end in 0..input.len() {
            assert!(parse(&input.as_bytes()[..end]).is_err(), "{end}");
        }
        assert!(parse(input.as_bytes()).is_ok());
    }

    #[test]
    fn terminal_rules_fail_closed() {
        let ending = framed("[DONE]");
        for input in [
            ending.clone(),
            terminal(),
            format!("{}{}{}", terminal(), terminal(), ending),
            format!("{}{}{}", terminal(), ending, ending),
            format!("{}{}", terminal().replace("\"stop\"", "\"length\""), ending),
            format!(
                "{}{}",
                terminal().replace("\"stop\"", "\"tool_calls\""),
                ending
            ),
            format!("{}{}{}", terminal(), ending, terminal()),
            format!("{}{}x", terminal(), ending),
        ] {
            assert!(parse(input.as_bytes()).is_err());
        }
    }

    #[test]
    fn duplicate_unknown_and_plaintext_fields_reject() {
        for event in [
            r#"{"choices":[],"choices":[]}"#,
            r#"{"choices":[{"index":0,"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            r#"{"choices":[{"index":0,"delta":{"content":"secret plaintext"}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[]}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"reasoning":"plaintext"}}]}"#,
            r#"{"error":{"message":"synthetic body must not escape"},"choices":[]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"unknown":null}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"venice_parameters":{"enable_e2ee":false}}"#,
        ] {
            assert_eq!(parse(framed(event).as_bytes()).err(), Some(Error::Protocol));
        }
    }

    #[test]
    fn usage_is_bounded_terminal_metadata() {
        let usage = framed(
            r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}"#,
        );
        assert!(parse(format!("{}{}{}", terminal(), usage, framed("[DONE]")).as_bytes()).is_ok());
        assert!(
            parse(format!("{}{}{}{}", terminal(), usage, usage, framed("[DONE]")).as_bytes())
                .is_err()
        );
        assert!(parse(format!("{}{}{}", usage, terminal(), framed("[DONE]")).as_bytes()).is_err());
        assert!(parse(
            format!(
                "{}{}{}",
                terminal(),
                usage.replace(":3", ":9007199254740992"),
                framed("[DONE]")
            )
            .as_bytes()
        )
        .is_err());
    }

    #[test]
    fn literal_costs_cannot_hide_negative_values_or_object_types() {
        for cost in [
            "-1e-9999",
            r#"{"$serde_json::private::Number":"0"}"#,
            r#""0""#,
            "null",
        ] {
            let event = format!(
                r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"stop"}}],"cost":{cost}}}"#
            );
            assert!(parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).is_err());
        }
        for cost in ["0", "-0", "-0.0e10", "0.01", "1e-9999"] {
            let event = format!(
                r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"stop"}}],"cost":{cost}}}"#
            );
            assert!(parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).is_ok());
        }
    }

    #[test]
    fn optional_metadata_is_nonnullable_but_channels_can_be_null() {
        for extra in [
            r#","id":null"#,
            r#","model":null"#,
            r#","object":null"#,
            r#","created":null"#,
            r#","system_fingerprint":null"#,
            r#","usage":null"#,
            r#","venice_parameters":null"#,
            r#","venice_parameters":{"enable_e2ee":null}"#,
        ] {
            let event = format!(
                r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"stop"}}]{extra}}}"#
            );
            assert!(parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).is_err());
        }
        let event = r#"{"choices":[{"index":0,"delta":{"content":null,"reasoning":null,"reasoning_content":null},"finish_reason":"stop"}]}"#;
        assert!(parse(format!("{}{}", framed(event), framed("[DONE]")).as_bytes()).is_ok());
    }

    #[test]
    fn inconsistent_usage_rejects_both_terminal_and_separate_events() {
        for usage in [
            r#"{"prompt_tokens":1,"completion_tokens":2,"total_tokens":99}"#,
            r#"{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3,"prompt_tokens_details":{"cached_tokens":2}}"#,
            r#"{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3,"completion_tokens_details":{"reasoning_tokens":3}}"#,
        ] {
            let separate = format!(r#"{{"choices":[],"usage":{usage}}}"#);
            assert!(parse(
                format!("{}{}{}", terminal(), framed(&separate), framed("[DONE]")).as_bytes()
            )
            .is_err());
            let terminal_usage = format!(
                r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"stop"}}],"usage":{usage}}}"#
            );
            assert!(
                parse(format!("{}{}", framed(&terminal_usage), framed("[DONE]")).as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn metadata_cannot_switch_and_controls_cannot_weaken() {
        let first = framed(r#"{"id":"a","created":1,"choices":[{"index":0,"delta":{}}]}"#);
        for extra in [
            r#"{"id":"b","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            r#"{"created":2,"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            r#"{"model":"other","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#,
            r#"{"choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":"stop"}]}"#,
            r#"{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"venice_parameters":{"enable_web_search":"on"}}"#,
        ] {
            assert!(
                parse(format!("{}{}{}", first, framed(extra), framed("[DONE]")).as_bytes())
                    .is_err()
            );
        }
    }

    #[test]
    fn multiline_data_and_split_utf8_metadata_work() {
        let input = format!(
            "data: {{\"id\":\"é\",\ndata: \"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n{}",
            framed("[DONE]")
        );
        for split in 0..=input.len() {
            let mut parser = Parser::new("test", Limits::default()).unwrap();
            parser.feed(&input.as_bytes()[..split]).unwrap();
            parser.feed(&input.as_bytes()[split..]).unwrap();
            assert!(parser.finish().is_ok());
        }
    }

    #[test]
    fn ciphertext_fragments_remain_channel_separated() {
        let envelope = format!("04{}", "ab".repeat(92));
        let event = format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":"{envelope}","reasoning":"{envelope}","reasoning_content":"{envelope}"}},"finish_reason":"stop"}}]}}"#
        );
        let result = parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).unwrap();
        assert_eq!(result.fragments.len(), 3);
        assert_eq!(result.fragments[0].channel, Channel::Content);
        assert_eq!(result.fragments[1].channel, Channel::Reasoning);
        assert_eq!(result.fragments[2].channel, Channel::ReasoningContent);
        // Envelope replay and channel-alias policy belong to the decrypting adapter.
    }

    #[test]
    fn unsupported_fields_and_invalid_envelopes_never_complete() {
        for channel in ["content", "reasoning", "reasoning_content"] {
            for envelope in ["0x04", "04", "not hex", "00", "04ff "] {
                let event = format!(
                    r#"{{"choices":[{{"index":0,"delta":{{"{channel}":"{envelope}"}},"finish_reason":"stop"}}]}}"#
                );
                assert!(
                    parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).is_err()
                );
            }
        }
        for extra in [
            r#","cost":-1"#,
            r#","cost":1e999999"#,
            r#","created":9007199254740992"#,
            r#","venice_parameters":{"character_slug":"not-supported"}"#,
            r#","venice_parameters":{"web_search_citations":[{}]}"#,
        ] {
            let event = format!(
                r#"{{"choices":[{{"index":0,"delta":{{}},"finish_reason":"stop"}}]{extra}}}"#
            );
            assert!(parse(format!("{}{}", framed(&event), framed("[DONE]")).as_bytes()).is_err());
        }
    }

    #[test]
    fn invalid_sse_and_poisoned_parser_cannot_recover() {
        for prefix in [
            b"\xef\xbb\xbf\n".as_slice(),
            b"id:x\n\n",
            b"data:\xff\n\n",
            b":x\ry\n",
            b"\0",
        ] {
            let mut parser = Parser::new("test", Limits::default()).unwrap();
            assert!(parser.feed(prefix).is_err());
            assert_eq!(parser.feed(valid().as_bytes()), Err(Error::Protocol));
            assert!(parser.finish().is_err());
        }
    }

    #[test]
    fn finite_byte_record_and_event_bounds() {
        let input = valid();
        let limits = Limits {
            body_bytes: input.len(),
            line_bytes: input.len(),
            event_bytes: input.len(),
            records: 10,
        };
        let mut parser = Parser::new("test", limits).unwrap();
        parser.feed(input.as_bytes()).unwrap();
        assert!(parser.finish().is_ok());
        let mut parser = Parser::new("test", limits).unwrap();
        assert_eq!(
            parser.feed(format!("{input}\n").as_bytes()),
            Err(Error::Limit)
        );
        let mut parser = Parser::new(
            "test",
            Limits {
                records: 1,
                ..Limits::default()
            },
        )
        .unwrap();
        assert_eq!(parser.feed(b":a\n:b\n"), Err(Error::Limit));
        let mut parser = Parser::new(
            "test",
            Limits {
                event_bytes: 2,
                ..Limits::default()
            },
        )
        .unwrap();
        assert_eq!(parser.feed(b"data: abc\n\n"), Err(Error::Limit));
        let mut parser = Parser::new(
            "test",
            Limits {
                line_bytes: 2,
                ..Limits::default()
            },
        )
        .unwrap();
        assert_eq!(parser.feed(b"abc"), Err(Error::Limit));
    }

    #[test]
    fn completed_transport_decrypts_independent_fields_and_preserves_reasoning() {
        use teeport_crypto::seal_field;
        let reply = ReplyKey::generate().unwrap();
        let limits = FieldLimits::new(4096).unwrap();
        let content = seal_field(
            &reply.public_key(),
            r#"{"kind":"text","text":"ok"}"#,
            limits,
        )
        .unwrap();
        let reasoning = seal_field(&reply.public_key(), "synthetic reasoning", limits).unwrap();
        let event = format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":"{content}","reasoning_content":"{reasoning}"}},"finish_reason":"stop"}}]}}"#
        );
        let input = format!("{}{}", framed(&event), framed("[DONE]"));
        let generation = parse(input.as_bytes())
            .unwrap()
            .decrypt(&reply, limits, 1024, 4, ReasoningChannel::ReasoningContent)
            .unwrap();
        assert_eq!(generation.content(), r#"{"kind":"text","text":"ok"}"#);
        assert_eq!(generation.reasoning(), "synthetic reasoning");
        assert!(parse(input.as_bytes())
            .unwrap()
            .decrypt(&reply, limits, 1024, 4, ReasoningChannel::Disabled)
            .is_err());
        assert!(parse(input.as_bytes())
            .unwrap()
            .decrypt(&reply, limits, 1, 4, ReasoningChannel::ReasoningContent)
            .is_err());
    }

    #[test]
    fn shared_replay_set_and_late_crypto_failure_reject_the_whole_generation() {
        use teeport_crypto::seal_field;
        let reply = ReplyKey::generate().unwrap();
        let limits = FieldLimits::new(4096).unwrap();
        let envelope = seal_field(&reply.public_key(), "synthetic text", limits).unwrap();
        let replay = format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":"{envelope}","reasoning":"{envelope}"}},"finish_reason":"stop"}}]}}"#
        );
        assert!(
            parse(format!("{}{}", framed(&replay), framed("[DONE]")).as_bytes())
                .unwrap()
                .decrypt(&reply, limits, 1024, 4, ReasoningChannel::Reasoning)
                .is_err()
        );
        let wrong = ReplyKey::generate().unwrap();
        let bad = seal_field(&wrong.public_key(), "cannot authenticate", limits).unwrap();
        let first = format!(r#"{{"choices":[{{"index":0,"delta":{{"content":"{envelope}"}}}}]}}"#);
        let last = format!(
            r#"{{"choices":[{{"index":0,"delta":{{"content":"{bad}"}},"finish_reason":"stop"}}]}}"#
        );
        let input = format!("{}{}{}", framed(&first), framed(&last), framed("[DONE]"));
        assert!(parse(input.as_bytes())
            .unwrap()
            .decrypt(&reply, limits, 1024, 4, ReasoningChannel::Disabled)
            .is_err());
    }
}
