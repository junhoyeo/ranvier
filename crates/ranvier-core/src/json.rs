//! Strict JSON with the Ranvier canonical profile.
//!
//! The profile matches the Python reference encoder byte for byte:
//! objects are sorted by key, there is no insignificant whitespace, only integers
//! are allowed as numbers, and strings are escaped exactly as Python escapes them
//! when `ensure_ascii` is disabled.

use std::collections::BTreeMap;
use std::fmt;

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonError {
    pub message: String,
    pub position: usize,
}

impl JsonError {
    fn new(message: impl Into<String>, position: usize) -> Self {
        Self {
            message: message.into(),
            position,
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "json error at byte {}: {}",
            self.position, self.message
        )
    }
}

impl std::error::Error for JsonError {}

impl Json {
    pub fn object() -> Self {
        Json::Object(BTreeMap::new())
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&Vec<Json>> {
        match self {
            Json::Array(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Object(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, Json>> {
        match self {
            Json::Object(value) => Some(value),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        self.as_object().and_then(|map| map.get(key))
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Json::Null)
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Json::Null => "null",
            Json::Bool(_) => "boolean",
            Json::Int(_) => "integer",
            Json::Str(_) => "string",
            Json::Array(_) => "array",
            Json::Object(_) => "object",
        }
    }

    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    pub fn encode_bytes(&self) -> Vec<u8> {
        self.encode().into_bytes()
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(value) => out.push_str(&value.to_string()),
            Json::Str(value) => write_string(value, out),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Json::Object(map) => {
                out.push('{');
                for (index, (key, value)) in map.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    value.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_string(value: &str, out: &mut String) {
    out.push('"');
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

// -- parsing ---------------------------------------------------------------

pub fn parse(input: &str) -> Result<Json, JsonError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        position: 0,
    };
    parser.skip_whitespace();
    let value = parser.parse_value()?;
    parser.skip_whitespace();
    if parser.position != parser.bytes.len() {
        return Err(JsonError::new("trailing characters", parser.position));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn skip_whitespace(&mut self) {
        while self.position < self.bytes.len()
            && matches!(self.bytes[self.position], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.position += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), JsonError> {
        if self.peek() == Some(byte) {
            self.position += 1;
            Ok(())
        } else {
            Err(JsonError::new(
                format!("expected '{}'", byte as char),
                self.position,
            ))
        }
    }

    fn parse_value(&mut self) -> Result<Json, JsonError> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => {
                self.parse_literal("true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.parse_literal("false")?;
                Ok(Json::Bool(false))
            }
            Some(b'n') => {
                self.parse_literal("null")?;
                Ok(Json::Null)
            }
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(JsonError::new(
                format!("unexpected character '{}'", other as char),
                self.position,
            )),
            None => Err(JsonError::new("unexpected end of input", self.position)),
        }
    }

    fn parse_literal(&mut self, literal: &str) -> Result<(), JsonError> {
        let end = self.position + literal.len();
        if end <= self.bytes.len() && &self.bytes[self.position..end] == literal.as_bytes() {
            self.position = end;
            Ok(())
        } else {
            Err(JsonError::new(
                format!("expected {}", literal),
                self.position,
            ))
        }
    }

    fn parse_object(&mut self) -> Result<Json, JsonError> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            self.expect(b':')?;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(JsonError::new(
                    format!("duplicate object key '{}'", key),
                    self.position,
                ));
            }
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                }
                Some(b'}') => {
                    self.position += 1;
                    return Ok(Json::Object(map));
                }
                _ => return Err(JsonError::new("expected ',' or '}'", self.position)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, JsonError> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_whitespace();
            match self.peek() {
                Some(b',') => {
                    self.position += 1;
                }
                Some(b']') => {
                    self.position += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(JsonError::new("expected ',' or ']'", self.position)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| JsonError::new("unterminated string", self.position))?;
            match byte {
                b'"' => {
                    self.position += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.position += 1;
                    let escape = self
                        .peek()
                        .ok_or_else(|| JsonError::new("unterminated escape", self.position))?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            let code_point = if (0xD800..0xDC00).contains(&first) {
                                if self.peek() != Some(b'\\') {
                                    return Err(JsonError::new(
                                        "lone high surrogate",
                                        self.position,
                                    ));
                                }
                                self.position += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(JsonError::new(
                                        "lone high surrogate",
                                        self.position,
                                    ));
                                }
                                self.position += 1;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(JsonError::new(
                                        "invalid surrogate pair",
                                        self.position,
                                    ));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            let character = char::from_u32(code_point).ok_or_else(|| {
                                JsonError::new("invalid code point", self.position)
                            })?;
                            out.push(character);
                        }
                        other => {
                            return Err(JsonError::new(
                                format!("invalid escape '\\{}'", other as char),
                                self.position,
                            ))
                        }
                    }
                }
                byte if byte < 0x20 => {
                    return Err(JsonError::new("control character in string", self.position))
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.position..])
                        .map_err(|_| JsonError::new("invalid UTF-8", self.position))?;
                    let character = rest
                        .chars()
                        .next()
                        .ok_or_else(|| JsonError::new("invalid UTF-8", self.position))?;
                    out.push(character);
                    self.position += character.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        if self.position + 4 > self.bytes.len() {
            return Err(JsonError::new("truncated \\u escape", self.position));
        }
        let mut value = 0u32;
        for offset in 0..4 {
            let byte = self.bytes[self.position + offset];
            let digit = (byte as char)
                .to_digit(16)
                .ok_or_else(|| JsonError::new("invalid \\u escape", self.position))?;
            value = (value << 4) | digit;
        }
        self.position += 4;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<Json, JsonError> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        let digit_start = self.position;
        while let Some(byte) = self.peek() {
            match byte {
                b'0'..=b'9' => {
                    if self.position > digit_start && self.bytes[digit_start] == b'0' {
                        return Err(JsonError::new("leading zero in number", digit_start));
                    }
                    self.position += 1;
                }
                b'.' | b'e' | b'E' => {
                    return Err(JsonError::new(
                        "floating point numbers are not canonical; use integer units",
                        self.position,
                    ))
                }
                _ => break,
            }
        }
        if self.position == digit_start {
            return Err(JsonError::new("expected a number", start));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| JsonError::new("invalid number", start))?;
        let value: i64 = text
            .parse()
            .map_err(|_| JsonError::new("integer out of range", start))?;
        if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
            return Err(JsonError::new("integer exceeds the safe JSON range", start));
        }
        Ok(Json::Int(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(pairs: Vec<(&str, Json)>) -> Json {
        let mut map = BTreeMap::new();
        for (key, value) in pairs {
            map.insert(key.to_string(), value);
        }
        Json::Object(map)
    }

    #[test]
    fn canonical_encoding_sorts_keys() {
        let value = object(vec![
            ("b", Json::Int(1)),
            ("a", Json::Array(vec![Json::Int(2), Json::Int(3)])),
        ]);
        assert_eq!(value.encode(), r#"{"a":[2,3],"b":1}"#);
    }

    #[test]
    fn parsing_and_re_encoding_is_stable() {
        let text = r#" { "z" : null , "a" : [ true , false , "x" ] } "#;
        let parsed = parse(text).unwrap();
        assert_eq!(parsed.encode(), r#"{"a":[true,false,"x"],"z":null}"#);
        assert_eq!(parse(&parsed.encode()).unwrap(), parsed);
    }

    #[test]
    fn floats_are_rejected() {
        assert!(parse("1.5").is_err());
        assert!(parse("1e3").is_err());
    }

    #[test]
    fn unsafe_integers_are_rejected() {
        for value in [-MAX_SAFE_INTEGER, 0, MAX_SAFE_INTEGER] {
            assert_eq!(parse(&value.to_string()).unwrap(), Json::Int(value));
        }
        for value in [
            i64::MIN,
            -MAX_SAFE_INTEGER - 1,
            MAX_SAFE_INTEGER + 1,
            i64::MAX,
        ] {
            assert!(parse(&value.to_string()).is_err());
        }
    }

    #[test]
    fn multiple_digits_cannot_start_with_zero() {
        assert_eq!(parse("-0").unwrap(), Json::Int(0));
        assert!(parse("01").is_err());
        assert!(parse("-01").is_err());
    }

    #[test]
    fn strings_are_escaped_like_python() {
        let value =
            Json::Str("quote\" slash\\ newline\n tab\t bell\u{0007} snowman\u{2603}".to_string());
        assert_eq!(
            value.encode(),
            "\"quote\\\" slash\\\\ newline\\n tab\\t bell\\u0007 snowman\u{2603}\""
        );
    }

    #[test]
    fn unicode_escapes_are_decoded_including_surrogates() {
        let parsed = parse(r#""\u2603 \ud83d\ude00""#).unwrap();
        assert_eq!(parsed.as_str().unwrap(), "\u{2603} \u{1F600}");
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        assert!(parse(r#"{"a":1,"a":2}"#).is_err());
    }

    #[test]
    fn syntax_errors_report_positions() {
        let error = parse(r#"{"a" 1}"#).unwrap_err();
        assert!(error.to_string().contains("byte"));
        assert!(parse("[1,]").is_err());
        assert!(parse("{} trailing").is_err());
    }
}
