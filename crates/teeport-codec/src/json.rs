use crate::{Error, Limits};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{value::RawValue, Value};
use std::{collections::BTreeMap, fmt, io};
use teeport_schema::{parse, JsonLimits, ParsedJson, SchemaLimits};

pub(crate) type Raw = Box<RawValue>;

/// Raw object members preserve original schema/argument number tokens. Each
/// structured boundary consumes its complete key set; arbitrary data is parsed
/// by the schema crate, never through a lossy Value deserialization.
pub(crate) struct Object(BTreeMap<String, Raw>);

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Objects;
        impl<'de> Visitor<'de> for Objects {
            type Value = Object;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut m: M) -> Result<Object, M::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = m.next_entry::<String, Raw>()? {
                    if fields.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate member"));
                    }
                }
                Ok(Object(fields))
            }
        }
        d.deserialize_map(Objects)
    }
}

impl Object {
    pub(crate) fn parse(raw: &str) -> Result<Self, Error> {
        decode(raw)
    }
    pub(crate) fn take(&mut self, name: &str) -> Option<Raw> {
        self.0.remove(name)
    }
    pub(crate) fn required(&mut self, name: &str) -> Result<Raw, Error> {
        self.take(name).ok_or(Error::Request)
    }
    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Field)
        }
    }
}

pub(crate) fn decode<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, Error> {
    serde_json::from_str(raw).map_err(|_| Error::Request)
}

/// Scan nesting before RawValue deserialization or allocation of recursive
/// structures. UTF-8, escape and grammar validation belongs to the JSON parsers.
pub(crate) fn envelope(input: &[u8], bytes: u64, depth: u64) -> Result<&str, Error> {
    if input.len() as u64 > bytes {
        return Err(Error::Limit);
    }
    let mut level = 0u64;
    let mut string = false;
    let mut escape = false;
    for &b in input {
        if string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                string = false;
            }
        } else {
            match b {
                b'"' => string = true,
                b'{' | b'[' => {
                    level = level.checked_add(1).ok_or(Error::Limit)?;
                    if level > depth {
                        return Err(Error::Limit);
                    }
                }
                b'}' | b']' => level = level.checked_sub(1).ok_or(Error::Request)?,
                _ => {}
            }
        }
    }
    std::str::from_utf8(input).map_err(|_| Error::Request)
}

pub(crate) fn argument_limits(l: &Limits) -> JsonLimits {
    JsonLimits {
        bytes: l.argument_bytes as usize,
        depth: l.argument_depth as usize,
        nodes: l.argument_nodes as usize,
        string_bytes: l.argument_string_bytes as usize,
        container_entries: l.argument_container_entries as usize,
        number_token_bytes: l.number_token_bytes as usize,
        number_mantissa_digits: l.number_mantissa_digits as usize,
        number_exponent_abs: l.number_exponent_abs as u32,
    }
}

pub(crate) fn schema_limits(l: &Limits) -> SchemaLimits {
    SchemaLimits {
        json: JsonLimits {
            bytes: l.schema_bytes as usize,
            depth: l.schema_depth as usize,
            nodes: l.schema_nodes_per_tool as usize,
            string_bytes: l.schema_string_bytes as usize,
            container_entries: l.schema_nodes_per_tool as usize,
            ..argument_limits(l)
        },
        depth: l.schema_depth as usize,
        properties: l.schema_properties as usize,
        collection_entries: l.schema_collection_entries as usize,
        reference_edges: l.schema_reference_edges as usize,
        reference_hops: l.schema_reference_hops as usize,
        validation_steps: l.schema_validation_steps,
    }
}

pub(crate) fn argument(raw: &str, l: &Limits) -> Result<ParsedJson, Error> {
    let parsed = parse(raw.as_bytes(), argument_limits(l))?;
    if !parsed.value().is_object() {
        return Err(Error::Conversation);
    }
    Ok(parsed)
}

pub(crate) fn scalar_number(raw: &str, l: &Limits) -> Result<Value, Error> {
    let limits = JsonLimits {
        bytes: l.number_token_bytes as usize,
        depth: 1,
        nodes: 1,
        string_bytes: 1,
        container_entries: 1,
        ..argument_limits(l)
    };
    let parsed = parse(raw.as_bytes(), limits).map_err(|_| Error::Request)?;
    if !parsed.value().is_number() {
        return Err(Error::Request);
    }
    Ok(parsed.value().clone())
}

pub(crate) fn identifier(s: &str, max: usize) -> Result<(), Error> {
    if s.is_empty()
        || s.len() > max
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::Conversation);
    }
    Ok(())
}

struct Bounded {
    bytes: Vec<u8>,
    limit: usize,
}
impl io::Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("limit"));
        }
        self.bytes
            .try_reserve(buf.len())
            .map_err(|_| io::Error::other("limit"))?;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn canonical(value: &Value, limit: usize) -> Result<String, Error> {
    // The selected canonicalizer buffers object members internally. The caller
    // has already bounded input bytes, depth and member counts; escaped strings
    // can grow at most sixfold. The bounded sink additionally caps final output.
    let mut writer = Bounded {
        bytes: Vec::new(),
        limit,
    };
    serde_json_canonicalizer::to_writer(value, &mut writer).map_err(|_| Error::Limit)?;
    String::from_utf8(writer.bytes).map_err(|_| Error::Request)
}
