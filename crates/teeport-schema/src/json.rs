use crate::Error;
use serde_json::{Map, Value};

/// Limits may only lower the versioned codec ceilings.
#[derive(Clone, Copy, Debug)]
pub struct JsonLimits {
    pub bytes: usize,
    pub depth: usize,
    pub nodes: usize,
    pub string_bytes: usize,
    pub container_entries: usize,
    pub number_token_bytes: usize,
    pub number_mantissa_digits: usize,
    pub number_exponent_abs: u32,
}

impl JsonLimits {
    pub const fn argument() -> Self {
        Self {
            bytes: 65536,
            depth: 32,
            nodes: 4096,
            string_bytes: 65536,
            container_entries: 128,
            number_token_bytes: 256,
            number_mantissa_digits: 64,
            number_exponent_abs: 64,
        }
    }

    pub const fn schema() -> Self {
        Self {
            nodes: 1024,
            string_bytes: 8192,
            container_entries: 1024,
            ..Self::argument()
        }
    }

    fn valid(self) -> bool {
        let ceiling = Self::argument();
        self.bytes > 0
            && self.bytes <= ceiling.bytes
            && self.depth > 0
            && self.depth <= ceiling.depth
            && self.nodes > 0
            && self.nodes <= ceiling.nodes
            && self.string_bytes > 0
            && self.string_bytes <= ceiling.string_bytes
            && self.container_entries > 0
            && self.container_entries <= 1024
            && self.number_token_bytes > 0
            && self.number_token_bytes <= ceiling.number_token_bytes
            && self.number_mantissa_digits > 0
            && self.number_mantissa_digits <= ceiling.number_mantissa_digits
            && self.number_exponent_abs > 0
            && self.number_exponent_abs <= ceiling.number_exponent_abs
    }
}

/// Values are immutable so callers cannot bypass duplicate/numeric checks.
#[derive(Debug)]
pub struct ParsedJson {
    value: Value,
    nodes: u64,
    pairs: u64,
    number_tokens: Vec<String>,
}

impl ParsedJson {
    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn nodes(&self) -> u64 {
        self.nodes
    }

    /// Original lexical numbers, including exponent case and zero spelling.
    pub fn number_tokens(&self) -> &[String] {
        &self.number_tokens
    }

    pub(crate) fn uniqueness_charge(&self) -> u64 {
        self.pairs
    }

    pub fn canonicalize(&self) -> Result<Vec<u8>, Error> {
        serde_json_canonicalizer::to_vec(&self.value).map_err(|_| Error::NumberDomain)
    }
}

/// The scanner bounds nesting/tokens before serde parses a scalar. Strings use
/// serde's UTF-8/escape/surrogate checks; numbers use its JSON-number grammar.
/// Objects are built explicitly, so the arbitrary-precision serde sentinel is
/// ordinary input data, never a synthetic numeric visitor event.
pub fn parse(input: &[u8], limits: JsonLimits) -> Result<ParsedJson, Error> {
    if !limits.valid() || input.len() > limits.bytes {
        return Err(Error::Limit);
    }
    let text = std::str::from_utf8(input).map_err(|_| Error::Json)?;
    let mut parser = Parser {
        text,
        pos: 0,
        limits,
        nodes: 0,
        pairs: 0,
        tokens: Vec::new(),
    };
    let value = parser.value(1)?;
    parser.whitespace();
    if parser.pos != input.len() {
        return Err(Error::Json);
    }
    Ok(ParsedJson {
        value,
        nodes: parser.nodes,
        pairs: parser.pairs,
        number_tokens: parser.tokens,
    })
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
    limits: JsonLimits,
    nodes: u64,
    pairs: u64,
    tokens: Vec<String>,
}

impl Parser<'_> {
    fn whitespace(&mut self) {
        while self
            .text
            .as_bytes()
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\r' | b'\n' | b'\t'))
        {
            self.pos += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        self.whitespace();
        if self.text.as_bytes().get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        self.whitespace();
        let start = self.pos;
        if !self.take(b'"') {
            return Err(Error::Json);
        }
        let mut escaped = false;
        while let Some(&byte) = self.text.as_bytes().get(self.pos) {
            self.pos += 1;
            if byte == b'"' && !escaped {
                let string: String =
                    serde_json::from_str(&self.text[start..self.pos]).map_err(|_| Error::Json)?;
                return if string.len() <= self.limits.string_bytes {
                    Ok(string)
                } else {
                    Err(Error::Limit)
                };
            }
            escaped = byte == b'\\' && !escaped;
        }
        Err(Error::Json)
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > self.limits.depth || self.nodes >= self.limits.nodes as u64 {
            return Err(Error::Limit);
        }
        self.nodes += 1;
        self.whitespace();
        match self.text.as_bytes().get(self.pos) {
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b'{') => {
                self.pos += 1;
                let mut map = Map::new();
                if self.take(b'}') {
                    return Ok(Value::Object(map));
                }
                loop {
                    if map.len() >= self.limits.container_entries {
                        return Err(Error::Limit);
                    }
                    let key = self.string()?;
                    if map.contains_key(&key) {
                        return Err(Error::DuplicateMember);
                    }
                    if !self.take(b':') {
                        return Err(Error::Json);
                    }
                    map.insert(key, self.value(depth + 1)?);
                    if self.take(b'}') {
                        return Ok(Value::Object(map));
                    }
                    if !self.take(b',') {
                        return Err(Error::Json);
                    }
                }
            }
            Some(b'[') => {
                let before = self.nodes;
                self.pos += 1;
                let mut values = Vec::new();
                if self.take(b']') {
                    return Ok(Value::Array(values));
                }
                loop {
                    if values.len() >= self.limits.container_entries {
                        return Err(Error::Limit);
                    }
                    values.push(self.value(depth + 1)?);
                    if self.take(b']') {
                        break;
                    }
                    if !self.take(b',') {
                        return Err(Error::Json);
                    }
                }
                let len = values.len() as u64;
                let subtree = self.nodes - before + 1;
                let charge = len
                    .checked_mul(len.saturating_sub(1))
                    .and_then(|n| n.checked_div(2))
                    .and_then(|n| n.checked_mul(1 + subtree))
                    .ok_or(Error::Work)?;
                self.pairs = self.pairs.checked_add(charge).ok_or(Error::Work)?;
                Ok(Value::Array(values))
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.pos;
                while self
                    .text
                    .as_bytes()
                    .get(self.pos)
                    .is_some_and(|b| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                {
                    self.pos += 1;
                    if self.pos - start > self.limits.number_token_bytes {
                        return Err(Error::Limit);
                    }
                }
                let token = &self.text[start..self.pos];
                let original = Decimal::parse(token, self.limits)?;
                let number: serde_json::Number = token.parse().map_err(|_| Error::Json)?;
                if original.is_unsafe_integer() {
                    return Err(Error::NumberDomain);
                }
                let canonical =
                    serde_json_canonicalizer::to_vec(&number).map_err(|_| Error::NumberDomain)?;
                let canonical = std::str::from_utf8(&canonical).map_err(|_| Error::NumberDomain)?;
                if original != Decimal::parse(canonical, JsonLimits::argument())? {
                    return Err(Error::NumberDomain);
                }
                self.tokens.push(token.to_owned());
                Ok(Value::Number(number))
            }
            Some(_) => {
                for (literal, value) in [
                    ("null", Value::Null),
                    ("true", Value::Bool(true)),
                    ("false", Value::Bool(false)),
                ] {
                    if self.text[self.pos..].starts_with(literal) {
                        self.pos += literal.len();
                        return Ok(value);
                    }
                }
                Err(Error::Json)
            }
            None => Err(Error::Json),
        }
    }
}

/// Bounded lexical decimal identity, not schema arithmetic or a canonicalizer.
#[derive(Debug, PartialEq, Eq)]
struct Decimal {
    negative: bool,
    coefficient: String,
    exponent: i32,
}

impl Decimal {
    fn parse(token: &str, limits: JsonLimits) -> Result<Self, Error> {
        if token.len() > limits.number_token_bytes {
            return Err(Error::Limit);
        }
        let (mantissa, exp) = token.split_once(['e', 'E']).unwrap_or((token, "0"));
        let unsigned_exp = exp.strip_prefix(['-', '+']).unwrap_or(exp);
        if unsigned_exp.is_empty() || !unsigned_exp.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Json);
        }
        let mut exponent = 0u32;
        for byte in unsigned_exp.bytes() {
            exponent = exponent
                .checked_mul(10)
                .and_then(|n| n.checked_add(u32::from(byte - b'0')))
                .ok_or(Error::Limit)?;
            if exponent > limits.number_exponent_abs {
                return Err(Error::Limit);
            }
        }
        let negative = mantissa.starts_with('-');
        let mantissa = mantissa.strip_prefix('-').unwrap_or(mantissa);
        let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Json);
        }
        if digits.len() > limits.number_mantissa_digits {
            return Err(Error::Limit);
        }
        let fraction = mantissa.split_once('.').map_or(0, |(_, s)| s.len()) as i32;
        let mut coefficient = digits.trim_start_matches('0').to_owned();
        if coefficient.is_empty() {
            return Ok(Self {
                negative: false,
                coefficient,
                exponent: 0,
            });
        }
        let trailing = coefficient.len() - coefficient.trim_end_matches('0').len();
        coefficient.truncate(coefficient.len() - trailing);
        Ok(Self {
            negative,
            coefficient,
            exponent: if exp.starts_with('-') {
                -(exponent as i32)
            } else {
                exponent as i32
            } - fraction
                + trailing as i32,
        })
    }

    fn is_unsafe_integer(&self) -> bool {
        if self.coefficient.is_empty() || self.exponent < 0 {
            return false;
        }
        let len = self.coefficient.len() + self.exponent as usize;
        if len != 16 {
            return len > 16;
        }
        let mut integer = self.coefficient.clone();
        integer.extend(std::iter::repeat_n('0', self.exponent as usize));
        integer.as_str() > "9007199254740991"
    }
}
