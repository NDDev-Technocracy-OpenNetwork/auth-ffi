//! Strict JSON, rules J1 to J6 of the contract.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::reason::{Reason, Refused};
use crate::refuse::{refuse, require};

const MAX_DEPTH: usize = 8;
/// 2^53 - 1, the largest integer that every language reads exactly.
pub(crate) const MAX_INTEGER: i64 = 9_007_199_254_740_991;

/// A JSON value that keeps repeated names, so that they can be found.
#[derive(Debug)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    Integer(i64),
    /// Everything that is not an integer of 64 bits. Never accepted.
    Real(f64),
    Text(String),
    List(Vec<Self>),
    Object(Object),
}

#[derive(Debug, Default)]
pub(crate) struct Object(Vec<(String, Json)>);

impl Object {
    pub(crate) fn get(&self, name: &str) -> Option<&Json> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value)
    }

    pub(crate) fn text(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(Json::text)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

impl Json {
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub(crate) fn list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items),
            _ => None,
        }
    }

    pub(crate) fn object(&self) -> Option<&Object> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    /// An integer from 0 to 2^53 - 1.
    pub(crate) fn unsigned(&self) -> Option<i64> {
        match self {
            Self::Integer(n) if (0..=MAX_INTEGER).contains(n) => Some(*n),
            _ => None,
        }
    }

    fn all(&self, check: &impl Fn(&Self) -> bool) -> bool {
        check(self)
            && match self {
                Self::List(items) => items.iter().all(|item| item.all(check)),
                Self::Object(object) => object.0.iter().all(|(_, value)| value.all(check)),
                _ => true,
            }
    }

    fn has_unique_names(&self) -> bool {
        let Self::Object(object) = self else {
            return true;
        };
        let mut seen = BTreeSet::new();
        object.0.iter().all(|(name, _)| seen.insert(name))
    }

    fn is_exact_number(&self) -> bool {
        match self {
            Self::Integer(n) => (-MAX_INTEGER..=MAX_INTEGER).contains(n),
            Self::Real(_) => false,
            _ => true,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.extend_from_slice(b"null"),
            Self::Bool(value) => out.extend_from_slice(value.to_string().as_bytes()),
            Self::Integer(value) => out.extend_from_slice(value.to_string().as_bytes()),
            Self::Real(value) => out.extend_from_slice(value.to_string().as_bytes()),
            Self::Text(text) => write_text(text, out),
            Self::List(items) => {
                out.push(b'[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    item.write(out);
                }
                out.push(b']');
            }
            Self::Object(object) => {
                out.push(b'{');
                for (n, (name, value)) in object.0.iter().enumerate() {
                    if n > 0 {
                        out.push(b',');
                    }
                    write_text(name, out);
                    out.push(b':');
                    value.write(out);
                }
                out.push(b'}');
            }
        }
    }
}

/// `serde_json` escapes exactly what RFC 8785, section 3.2.2.2, asks for.
fn write_text(text: &str, out: &mut Vec<u8>) {
    serde_json::to_writer(out, text).expect("writing text to memory does not fail");
}

/// Parses a header or a payload.
pub(crate) fn parse_compact(bytes: &[u8], reason: Reason) -> Result<Object, Refused> {
    let value = parse(bytes, reason, ["J1", "J3", "J4"])?;
    require(value.all(&Json::is_exact_number), "J6", reason)?;
    let mut compact = Vec::with_capacity(bytes.len());
    value.write(&mut compact);
    require(compact == bytes, "J5", reason)?;
    into_object(value, "J2", reason)
}

/// Parses a key set. Spaces are allowed.
pub(crate) fn parse_loose(bytes: &[u8], reason: Reason) -> Result<Object, Refused> {
    into_object(parse(bytes, reason, ["S1"; 3])?, "S1", reason)
}

fn into_object(value: Json, rule: &'static str, reason: Reason) -> Result<Object, Refused> {
    match value {
        Json::Object(object) => Ok(object),
        _ => refuse(rule, reason, Object::default),
    }
}

fn parse(
    bytes: &[u8],
    reason: Reason,
    [syntax, names, depth]: [&'static str; 3],
) -> Result<Json, Refused> {
    // Before parsing, so that deep nesting never reaches the recursive parser.
    require(nesting(bytes) <= MAX_DEPTH, depth, reason)?;
    let value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(_) => refuse(syntax, reason, || Json::Object(Object::default()))?,
    };
    require(value.all(&Json::has_unique_names), names, reason)?;
    Ok(value)
}

/// How deep objects and lists are nested. Exact for valid JSON.
fn nesting(bytes: &[u8]) -> usize {
    let (mut depth, mut deepest) = (0usize, 0);
    let (mut in_text, mut escaped) = (false, false);
    for byte in bytes {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_text => escaped = true,
            b'"' => in_text = !in_text,
            b'[' | b'{' if !in_text => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' if !in_text => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Json, E> {
        Ok(Json::Integer(value))
    }

    #[allow(clippy::cast_precision_loss)] // Too large in either form, and refused as such.
    fn visit_u64<E>(self, value: u64) -> Result<Json, E> {
        Ok(i64::try_from(value).map_or(Json::Real(value as f64), Json::Integer))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Json, E> {
        if !value.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Ok(Json::Real(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Json, E> {
        Ok(Json::Text(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Json::List(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        Ok(Json::Object(Object(entries)))
    }
}
