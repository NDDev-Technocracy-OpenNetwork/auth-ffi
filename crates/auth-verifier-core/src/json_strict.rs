//! Strict JSON parser that rejects duplicate object keys, excessive nesting depth,
//! trailing data, and distinguishes exact integers from floating-point numbers.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};

use crate::error::JsonStrictError;

/// Default maximum JSON nesting depth.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Strict JSON DOM value preserving exact integer vs float representation
/// and guaranteeing unique keys in every JSON object.
#[derive(Debug, Clone, PartialEq)]
pub enum StrictValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact signed 64-bit integer.
    Int(i64),
    /// Exact unsigned 64-bit integer (used when value > `i64::MAX`).
    Uint(u64),
    /// Floating-point number (never accepted for integer timestamp fields).
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// JSON array.
    Array(Vec<StrictValue>),
    /// JSON object with guaranteed unique keys.
    Object(BTreeMap<String, StrictValue>),
}

impl StrictValue {
    /// Returns the object map if this value is a JSON object.
    pub fn as_object(&self) -> Option<&BTreeMap<String, StrictValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns the string slice if this value is a JSON string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the array slice if this value is a JSON array.
    pub fn as_array(&self) -> Option<&[StrictValue]> {
        match self {
            Self::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    /// Returns the boolean if this value is a JSON boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns an exact `i64` only if the JSON token was an integer within `i64` range.
    pub fn as_i64_exact(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Uint(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    /// Returns an exact `u64` only if the JSON token was a non-negative integer.
    pub fn as_u64_exact(&self) -> Option<u64> {
        match self {
            Self::Uint(v) => Some(*v),
            Self::Int(v) => u64::try_from(*v).ok(),
            _ => None,
        }
    }
}

/// Parses UTF-8 JSON bytes into a [`StrictValue`], rejecting duplicate keys at
/// every nesting level, oversized inputs, excessive nesting depth, and trailing data.
pub fn parse_strict_json(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<StrictValue, JsonStrictError> {
    if bytes.len() > max_bytes {
        return Err(JsonStrictError::InputTooLarge);
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    // Disable serde_json's own default recursion limit only relative to our explicit limit.
    let seed = DepthSeed {
        remaining: max_depth,
    };
    let value = seed.deserialize(&mut de).map_err(|e| map_serde_error(&e))?;
    de.end().map_err(|e| map_serde_error(&e))?;
    Ok(value)
}

const DUP_KEY_PREFIX: &str = "__NDDEV_DUP_KEY__:";
const MAX_DEPTH_MARKER: &str = "__NDDEV_MAX_DEPTH__";

fn map_serde_error(err: &serde_json::Error) -> JsonStrictError {
    let msg = err.to_string();
    if let Some(rest) = msg.strip_prefix(DUP_KEY_PREFIX) {
        // serde_json appends " at line X column Y"
        let key = rest.split(" at line ").next().unwrap_or(rest).to_owned();
        return JsonStrictError::DuplicateKey(key);
    }
    if msg.starts_with(MAX_DEPTH_MARKER) {
        return JsonStrictError::MaxDepthExceeded;
    }
    JsonStrictError::Syntax(msg)
}

struct DepthSeed {
    remaining: usize,
}

impl<'de> DeserializeSeed<'de> for DepthSeed {
    type Value = StrictValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor {
            remaining: self.remaining,
        })
    }
}

struct StrictVisitor {
    remaining: usize,
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue::Int(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if let Ok(i) = i64::try_from(v) {
            Ok(StrictValue::Int(i))
        } else {
            Ok(StrictValue::Uint(v))
        }
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            return Err(de::Error::custom("non-finite JSON number"));
        }
        Ok(StrictValue::Float(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Ok(StrictValue::String(v))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| de::Error::custom(MAX_DEPTH_MARKER))?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(DepthSeed {
            remaining: next_remaining,
        })? {
            items.push(item);
        }
        Ok(StrictValue::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_remaining = self
            .remaining
            .checked_sub(1)
            .ok_or_else(|| de::Error::custom(MAX_DEPTH_MARKER))?;
        let mut entries = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(de::Error::custom(format!("{DUP_KEY_PREFIX}{key}")));
            }
            let val = map.next_value_seed(DepthSeed {
                remaining: next_remaining,
            })?;
            entries.insert(key, val);
        }
        Ok(StrictValue::Object(entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_top_level_key() {
        let err = parse_strict_json(br#"{"a":1,"a":2}"#, 1024, 16).unwrap_err();
        assert_eq!(err, JsonStrictError::DuplicateKey("a".to_owned()));
    }

    #[test]
    fn rejects_duplicate_nested_key() {
        let err =
            parse_strict_json(br#"{"outer":{"k":"v1","k":"v2"}}"#, 1024, 16).unwrap_err();
        assert_eq!(err, JsonStrictError::DuplicateKey("k".to_owned()));
    }

    #[test]
    fn rejects_trailing_data() {
        let err = parse_strict_json(br#"{"a":1} {"b":2}"#, 1024, 16).unwrap_err();
        assert!(matches!(err, JsonStrictError::Syntax(_)));
    }

    #[test]
    fn rejects_excessive_depth() {
        let err = parse_strict_json(br"[[[[[]]]]]", 1024, 3).unwrap_err();
        assert_eq!(err, JsonStrictError::MaxDepthExceeded);
    }

    #[test]
    fn distinguishes_integer_and_float() {
        let val = parse_strict_json(br#"{"i":1700000000,"f":1700000000.0}"#, 1024, 16)
            .expect("valid json");
        let obj = val.as_object().expect("object");
        assert_eq!(obj["i"].as_i64_exact(), Some(1_700_000_000));
        assert_eq!(obj["f"].as_i64_exact(), None);
    }
}
