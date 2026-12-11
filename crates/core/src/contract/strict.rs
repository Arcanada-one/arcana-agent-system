//! The member-only strict reader for the `arcanada-kc2-tools/v1` `tools` member.
//!
//! [`read_tools_member`] mirrors the Knowledge Contract reference reader
//! (`tools/kc2_tools_profile.py`, `read_tools`) check for check and in the same
//! order:
//!
//! 1. at most [`MAX_BODY_BYTES`] bytes, else `CONTRACT_READER_UNSUPPORTED`
//!    (`body_over_capacity`);
//! 2. UTF-8, else `CONTRACT_CANONICAL_INVALID`;
//! 3. a raw-text capacity scan outside strings: a run of more than
//!    [`MAX_INT_DIGITS`] ASCII digits is `CONTRACT_READER_UNSUPPORTED`
//!    (`number_digits_over_capacity`), nesting deeper than [`MAX_DEPTH`] is
//!    `CONTRACT_READER_UNSUPPORTED` (`depth_over_capacity`);
//! 4. a strict parse (duplicate members, non-finite constants, lone surrogate
//!    escapes, a BOM, any grammar error) — `CONTRACT_CANONICAL_INVALID`;
//! 5. the canonical re-rendering must equal the input byte for byte (integers
//!    only, so any fraction or exponent is `CONTRACT_CANONICAL_INVALID`);
//! 6. every integer inside [`INTEGER_DOMAIN`], else
//!    `CONTRACT_READER_UNSUPPORTED` (`integer_out_of_range`);
//! 7. the body is an object, else `CONTRACT_CANONICAL_INVALID`;
//! 8. a `tools` member exists, else `CONTRACT_PROFILE_REQUIRED` (there is no
//!    default policy);
//! 9. the closed member: an object with exactly `allow` and `profile`,
//!    `profile` equal to [`super::STRICT_PROFILE`], `allow` a list of strings
//!    from [`super::TOOL_VOCABULARY`], no repeats, ascending — else
//!    `CONTRACT_PROFILE_INVALID`;
//! 10. an outer dispatch marker (`envelope`), when given, equal to `body.tools`
//!     as a JSON value, else `CONTRACT_PROFILE_INVALID`.
//!
//! Only the `tools` member is read. The other body members follow the contract
//! owner's schema, which has no admitted revision here: they are `NOT_MEASURED`.
//!
//! [`render_canonical`] looks like canonicalisation and is not: it re-renders a
//! parsed value in the canonical form (Python
//! `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)`)
//! purely so the result can be compared with the bytes the digest covered. Its
//! output is never hashed and never adopted; a mismatch is a refusal.
//! Integers are held as their literal digit text, of any length, so nothing is
//! ever rounded through a float or truncated to a machine integer.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{STRICT_PROFILE, TOOL_VOCABULARY};

/// Largest body the reader reads, in bytes.
pub const MAX_BODY_BYTES: usize = 1 << 20;

/// Longest run of ASCII digits, outside strings, the reader reads.
pub const MAX_INT_DIGITS: usize = 640;

/// Deepest array/object nesting the reader reads.
pub const MAX_DEPTH: usize = 64;

/// The integer range this reader supports, inclusive: `[-2^63, 2^64 - 1]`.
///
/// The canonical domain has unbounded integers; a canonical body with an
/// integer outside this range is `CONTRACT_READER_UNSUPPORTED`
/// (`integer_out_of_range`) — a capability limit, never a rounding, a
/// truncation or a relabelling as canonical-invalid.
pub const INTEGER_DOMAIN: (&str, &str) = ("-9223372036854775808", "18446744073709551615");

/// `CONTRACT_PROFILE_REQUIRED`.
pub const PROFILE_REQUIRED: &str = "CONTRACT_PROFILE_REQUIRED";
/// `CONTRACT_PROFILE_INVALID`.
pub const PROFILE_INVALID: &str = "CONTRACT_PROFILE_INVALID";
/// `CONTRACT_CANONICAL_INVALID`.
pub const CANONICAL_INVALID: &str = "CONTRACT_CANONICAL_INVALID";
/// `CONTRACT_POLICY_SOURCE_UNRESOLVED`. The member reader never raises it: a
/// policy source is a producer-side concern, and no admitted native policy
/// source exists.
pub const POLICY_SOURCE_UNRESOLVED: &str = "CONTRACT_POLICY_SOURCE_UNRESOLVED";
/// `CONTRACT_READER_UNSUPPORTED`.
pub const READER_UNSUPPORTED: &str = "CONTRACT_READER_UNSUPPORTED";

/// What a conforming body yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsMember {
    /// `body.tools.allow`, exactly as written (validated, never normalised).
    pub allow: Vec<String>,
    /// sha256 of the body bytes, lowercase hex, no prefix.
    pub body_sha256: String,
}

/// Why the member reader refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsRefusal {
    /// One of the five `CONTRACT_*` codes above.
    pub code: &'static str,
    /// The reference reader's `reason`, when it gives one.
    pub reason: Option<&'static str>,
    /// Human-readable detail.
    pub detail: String,
}

impl ToolsRefusal {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            reason: None,
            detail: detail.into(),
        }
    }
    fn because(code: &'static str, reason: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            reason: Some(reason),
            detail: detail.into(),
        }
    }
}

impl fmt::Display for ToolsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            Some(reason) => write!(f, "{}: reason={reason}: {}", self.code, self.detail),
            None => write!(f, "{}: {}", self.code, self.detail),
        }
    }
}

/// Read the `tools` member out of verified canonical body bytes.
///
/// `envelope` is an outer dispatch marker carried outside the digest; when
/// given it must equal `body.tools` exactly (JSON value equality).
///
/// # Errors
/// Every refusal of the reference reader, with its code and reason.
pub fn read_tools_member(
    body: &[u8],
    envelope: Option<&Value>,
) -> Result<ToolsMember, ToolsRefusal> {
    read_member(body, envelope).map(|(member, _)| member)
}

/// [`read_tools_member`], also returning the parsed body.
pub(super) fn read_member(
    body: &[u8],
    envelope: Option<&Value>,
) -> Result<(ToolsMember, Json), ToolsRefusal> {
    let value = parse_canonical(body)?;
    let Json::Obj(members) = &value else {
        return Err(ToolsRefusal::new(
            CANONICAL_INVALID,
            "body is not a JSON object",
        ));
    };
    let Some((_, tools)) = members.iter().find(|(key, _)| key == "tools") else {
        return Err(ToolsRefusal::new(
            PROFILE_REQUIRED,
            "body has no tools member; there is no default policy",
        ));
    };
    let allow = check_member(tools)?;
    if let Some(shown) = envelope {
        if *shown != tools.to_value() {
            return Err(ToolsRefusal::new(
                PROFILE_INVALID,
                "the outer dispatch marker disagrees with the verified body.tools",
            ));
        }
    }
    let member = ToolsMember {
        allow,
        body_sha256: sha256_hex(body),
    };
    Ok((member, value))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parse bytes that must already be canonical, within the declared capacity
/// and integer range (the reference reader's `parse_canonical`).
///
/// # Errors
/// `CONTRACT_READER_UNSUPPORTED` for a capacity or range limit,
/// `CONTRACT_CANONICAL_INVALID` for everything else.
pub(super) fn parse_canonical(raw: &[u8]) -> Result<Json, ToolsRefusal> {
    if raw.len() > MAX_BODY_BYTES {
        return Err(ToolsRefusal::because(
            READER_UNSUPPORTED,
            "body_over_capacity",
            format!(
                "body is {} bytes; this reader reads at most {MAX_BODY_BYTES}",
                raw.len()
            ),
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|err| ToolsRefusal::new(CANONICAL_INVALID, format!("body is not UTF-8: {err}")))?;
    check_capacity(text)?;
    let value = Parser::new(text).parse_document().map_err(|why| {
        ToolsRefusal::new(CANONICAL_INVALID, format!("body is not strict JSON: {why}"))
    })?;
    let mut rendered = String::with_capacity(text.len());
    value.render(&mut rendered);
    if rendered.as_bytes() != raw {
        return Err(ToolsRefusal::new(
            CANONICAL_INVALID,
            "body bytes are not in canonical form",
        ));
    }
    if let Some(literal) = value.first_integer_outside_domain() {
        return Err(ToolsRefusal::because(
            READER_UNSUPPORTED,
            "integer_out_of_range",
            format!(
                "integer {} is outside this reader's range [{}, {}]",
                abbreviate(literal),
                INTEGER_DOMAIN.0,
                INTEGER_DOMAIN.1
            ),
        ));
    }
    Ok(value)
}

/// Digit runs and nesting depth outside strings, on the raw text, before any
/// parsing (the reference reader's `_check_capacity`). Bytes are scanned rather
/// than chars: every byte that matters here is ASCII, and the bytes of a
/// multi-byte character reset a digit run exactly as the character does.
fn check_capacity(text: &str) -> Result<(), ToolsRefusal> {
    let mut depth: i64 = 0;
    let mut run = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in text.as_bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b.is_ascii_digit() {
            run += 1;
            if run > MAX_INT_DIGITS {
                return Err(ToolsRefusal::because(
                    READER_UNSUPPORTED,
                    "number_digits_over_capacity",
                    format!(
                        "a number has a run of more than {MAX_INT_DIGITS} digits; this reader \
                         does not read it"
                    ),
                ));
            }
            continue;
        }
        run = 0;
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > i64::try_from(MAX_DEPTH).unwrap_or(i64::MAX) {
                    return Err(ToolsRefusal::because(
                        READER_UNSUPPORTED,
                        "depth_over_capacity",
                        format!("nesting is deeper than {MAX_DEPTH}; this reader does not read it"),
                    ));
                }
            }
            b']' | b'}' => depth -= 1,
            _ => {}
        }
    }
    Ok(())
}

/// The closed `tools` member (the reference reader's `check_member`).
fn check_member(member: &Json) -> Result<Vec<String>, ToolsRefusal> {
    let invalid = |detail: String| ToolsRefusal::new(PROFILE_INVALID, detail);
    let Json::Obj(members) = member else {
        return Err(invalid("body.tools is not an object".to_owned()));
    };
    let keys: Vec<&str> = members.iter().map(|(key, _)| key.as_str()).collect();
    if keys.len() != 2 || !keys.contains(&"allow") || !keys.contains(&"profile") {
        return Err(invalid(format!(
            "body.tools members are {keys:?}; exactly [\"allow\", \"profile\"] are required"
        )));
    }
    let get = |name: &str| {
        members
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    match get("profile") {
        Some(Json::Str(profile)) if profile == STRICT_PROFILE => {}
        _ => {
            return Err(invalid(format!(
                "body.tools.profile is not {STRICT_PROFILE}"
            )))
        }
    }
    let Some(Json::Arr(items)) = get("allow") else {
        return Err(invalid(
            "body.tools.allow is not a list of strings".to_owned(),
        ));
    };
    let mut allow = Vec::with_capacity(items.len());
    for item in items {
        let Json::Str(name) = item else {
            return Err(invalid(
                "body.tools.allow is not a list of strings".to_owned(),
            ));
        };
        allow.push(name.clone());
    }
    let mut unknown: Vec<&str> = allow
        .iter()
        .map(String::as_str)
        .filter(|name| !TOOL_VOCABULARY.contains(name))
        .collect();
    if !unknown.is_empty() {
        unknown.sort_unstable();
        unknown.dedup();
        return Err(invalid(format!(
            "body.tools.allow names tools outside the vocabulary: {unknown:?}"
        )));
    }
    let mut sorted = allow.clone();
    sorted.sort();
    let mut unique = sorted.clone();
    unique.dedup();
    if unique.len() != allow.len() {
        return Err(invalid("body.tools.allow repeats a tool".to_owned()));
    }
    if sorted != allow {
        return Err(invalid(
            "body.tools.allow is not in ascending order".to_owned(),
        ));
    }
    Ok(allow)
}

// ---------------------------------------------------------------------------
// The value tree, its strict parser and its canonical rendering
// ---------------------------------------------------------------------------

/// A parsed JSON value. Integers are kept as their literal text; object
/// members in input order (duplicates are refused at parse time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Json {
    Null,
    Bool(bool),
    /// `-?(0|[1-9][0-9]*)`, exactly as written.
    Int(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub(super) fn is_object(&self) -> bool {
        matches!(self, Self::Obj(_))
    }

    /// The canonical rendering, for comparison only.
    fn render(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            // Python renders the integer it parsed, so `-0` becomes `0`.
            Self::Int(literal) if literal == "-0" => out.push('0'),
            Self::Int(literal) => out.push_str(literal),
            Self::Str(text) => render_string(text, out),
            Self::Arr(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.render(out);
                }
                out.push(']');
            }
            Self::Obj(members) => {
                // Code-point order == UTF-8 byte order == `str` ordering.
                let mut sorted: Vec<&(String, Json)> = members.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (index, (key, item)) in sorted.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    render_string(key, out);
                    out.push(':');
                    item.render(out);
                }
                out.push('}');
            }
        }
    }

    /// The first integer, depth-first, outside [`INTEGER_DOMAIN`].
    fn first_integer_outside_domain(&self) -> Option<&str> {
        match self {
            Self::Int(literal) => (!integer_in_domain(literal)).then_some(literal.as_str()),
            Self::Arr(items) => items.iter().find_map(Self::first_integer_outside_domain),
            Self::Obj(members) => members
                .iter()
                .find_map(|(_, item)| item.first_integer_outside_domain()),
            _ => None,
        }
    }

    /// As a `serde_json` value. Only called on values whose integers are in
    /// [`INTEGER_DOMAIN`], which `serde_json` holds exactly.
    pub(super) fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(literal) => literal
                .parse::<i64>()
                .map(Value::from)
                .or_else(|_| literal.parse::<u64>().map(Value::from))
                .unwrap_or_else(|_| Value::String(literal.clone())),
            Self::Str(text) => Value::String(text.clone()),
            Self::Arr(items) => Value::Array(items.iter().map(Self::to_value).collect()),
            Self::Obj(members) => Value::Object(
                members
                    .iter()
                    .map(|(key, item)| (key.clone(), item.to_value()))
                    .collect(),
            ),
        }
    }
}

fn integer_in_domain(literal: &str) -> bool {
    literal.parse::<i64>().is_ok() || literal.parse::<u64>().is_ok()
}

/// A long integer literal shortened for a message.
pub(super) fn abbreviate(literal: &str) -> String {
    if literal.len() <= 40 {
        literal.to_owned()
    } else {
        format!(
            "{}...{} ({} chars)",
            &literal[..20],
            &literal[literal.len() - 10..],
            literal.len()
        )
    }
}

/// `ensure_ascii` string rendering: printable ASCII literal except `"` and
/// `\`, the five short escapes, everything else `\u` + four lowercase hex
/// digits (a surrogate pair above the BMP).
fn render_string(text: &str, out: &mut String) {
    use fmt::Write as _;
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut units = [0u16; 2];
                for unit in ch.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

/// A strict RFC 8259 parser: no duplicate members, no non-finite constants,
/// no raw control characters in strings, no lone surrogate escapes, and no
/// fraction or exponent (the canonical form has integers only). Depth is
/// bounded by [`check_capacity`], which always runs first.
struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            text,
            pos: 0,
        }
    }

    fn parse_document(mut self) -> Result<Json, String> {
        self.skip_ws();
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("trailing data at byte {}", self.pos));
        }
        Ok(value)
    }

    fn skip_ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected `{}` at byte {}", byte as char, self.pos))
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.text[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        match self.bytes.get(self.pos) {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(format!("unexpected character at byte {}", self.pos)),
            None => Err("unexpected end of input".to_owned()),
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut members: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(Json::Obj(members));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(format!("expected a member name at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            if members.iter().any(|(seen, _)| *seen == key) {
                return Err(format!("duplicate member {key:?}"));
            }
            self.skip_ws();
            self.expect(b':')?;
            self.skip_ws();
            let value = self.parse_value()?;
            members.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(members));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "non-integer number at byte {start}; canonical JSON has integers only"
            ));
        }
        Ok(Json::Int(self.text[start..self.pos].to_owned()))
    }

    fn hex4(&self, at: usize) -> Result<u32, String> {
        let digits = self
            .text
            .get(at..at + 4)
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("invalid \\u escape at byte {at}"))?;
        u32::from_str_radix(digits, 16).map_err(|err| err.to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let run_start = self.pos;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.text[run_start..self.pos]);
            match self.bytes.get(self.pos) {
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    let escape = self.bytes.get(self.pos + 1).copied();
                    self.pos += 2;
                    match escape {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'b') => out.push('\u{8}'),
                        Some(b'f') => out.push('\u{c}'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(b'u') => {
                            let unit = self.hex4(self.pos)?;
                            self.pos += 4;
                            let ch = if (0xD800..0xDC00).contains(&unit) {
                                let low = if self.bytes.get(self.pos) == Some(&b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.hex4(self.pos + 2).ok()
                                } else {
                                    None
                                };
                                match low {
                                    Some(low) if (0xDC00..0xE000).contains(&low) => {
                                        self.pos += 6;
                                        char::from_u32(
                                            0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00),
                                        )
                                    }
                                    _ => None,
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                None
                            } else {
                                char::from_u32(unit)
                            };
                            let ch = ch.ok_or_else(|| {
                                format!("isolated surrogate escape before byte {}", self.pos)
                            })?;
                            out.push(ch);
                        }
                        _ => return Err(format!("invalid escape at byte {}", self.pos - 2)),
                    }
                }
                Some(_) => {
                    return Err(format!(
                        "raw control character in a string at byte {}",
                        self.pos
                    ))
                }
                None => return Err("unterminated string".to_owned()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Splitting a preimage, and the legacy route's profile mark
// ---------------------------------------------------------------------------

/// Split `bytes` at the end of the first top-level JSON value, which must be
/// an object or an array starting at byte 0. String-aware and depth-unbounded
/// (it only counts brackets), so capacity limits are left to the member
/// reader. `None` when there is no such value or nothing follows it.
pub(super) fn split_first_value(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if !matches!(bytes.first(), Some(b'{' | b'[')) {
        return None;
    }
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for (index, &b) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let (first, rest) = bytes.split_at(index + 1);
                    return (!rest.is_empty()).then_some((first, rest));
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether verified bytes are marked with a tools profile; `Some(why)` if so.
/// Used by the LEGACY route to refuse such contracts.
///
/// Marked means: the body (the first top-level value) has a `tools` member that
/// is an object with a `profile` member, in ANY occurrence of those keys (a
/// duplicate `tools` or `profile` key cannot hide the mark behind last-wins
/// parsing). Bytes whose body does not parse would otherwise reach the legacy
/// opaque-text route, which takes the DEFAULT tool set; for those the mark is
/// the profile family name appearing anywhere in the text.
pub(super) fn profile_mark(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let parsed = split_first_value(bytes)
        .and_then(|(body, _)| std::str::from_utf8(body).ok())
        .and_then(|body| serde_json::from_str::<BodyMark>(body).ok())
        .map(|mark| mark.0);
    match parsed {
        Some(true) => Some("body.tools carries a `profile` member".to_owned()),
        Some(false) => None,
        None => text
            .contains("arcanada-kc2-tools")
            .then(|| "the unparseable bytes name the arcanada-kc2-tools profile family".to_owned()),
    }
}

/// `true` if the body object has a `tools` member that is an object with a
/// `profile` member.
struct BodyMark(bool);

impl<'de> Deserialize<'de> for BodyMark {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = BodyMark;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<BodyMark, A::Error> {
                let mut marked = false;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "tools" {
                        marked |= map.next_value::<ToolsMark>()?.0;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(BodyMark(marked))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<BodyMark, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(BodyMark(false))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// `true` if the value is an object with a `profile` member.
struct ToolsMark(bool);

impl<'de> Deserialize<'de> for ToolsMark {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ToolsMark;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ToolsMark, A::Error> {
                let mut marked = false;
                while let Some(key) = map.next_key::<String>()? {
                    marked |= key == "profile";
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(ToolsMark(marked))
            }
            fn visit_unit<E: de::Error>(self) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<ToolsMark, E> {
                Ok(ToolsMark(false))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ToolsMark, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(ToolsMark(false))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// First integer literal (outside strings) that is not an `i64` or `u64`, if
/// any. The legacy route holds numbers as `serde_json` does, so an integer
/// outside that domain would be rounded to a float in the projection the model
/// reads; it refuses instead.
pub(super) fn integer_outside_domain(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            match b {
                b'\\' => i += 1,
                b'"' => in_string = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' || b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let integral = !matches!(bytes.get(i), Some(b'.' | b'e' | b'E'));
            let literal = &text[start..i];
            if integral
                && !literal.trim_start_matches('-').is_empty()
                && !integer_in_domain(literal)
            {
                return Some(literal.to_owned());
            }
            continue;
        }
        i += 1;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn canonical(text: &str) -> Result<String, String> {
        let value = Parser::new(text).parse_document()?;
        let mut out = String::new();
        value.render(&mut out);
        Ok(out)
    }

    #[test]
    fn the_rendering_sorts_keys_and_escapes_like_ensure_ascii() {
        assert_eq!(
            canonical(r#"{"b":1,"a":[1,2,{"z":null,"y":true}]}"#).unwrap(),
            r#"{"a":[1,2,{"y":true,"z":null}],"b":1}"#
        );
        assert_eq!(
            canonical("{\"k\":\"\u{e9}\u{7f}\\u0001\\\"\\\\\\n\\t\\r\\b\\f\u{1F600} ~\\/\"}")
                .unwrap(),
            r#"{"k":"\u00e9\u007f\u0001\"\\\n\t\r\b\f\ud83d\ude00 ~/"}"#
        );
        assert_eq!(canonical("-0").unwrap(), "0");
        assert_eq!(
            canonical("123456789012345678901234567890").unwrap(),
            "123456789012345678901234567890"
        );
    }

    #[test]
    fn the_parser_refuses_what_strict_json_refuses() {
        for bad in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":{"b":1,"b":2}}"#,
            "NaN",
            "[Infinity]",
            "[-Infinity]",
            r#"["\ud800"]"#,
            r#"["\udc00"]"#,
            r#"["\ud800\u0041"]"#,
            "[1.0]",
            "[1e2]",
            "[01]",
            "[1,]",
            "{\"a\":\"\u{1}\"}",
            "\u{feff}{}",
            "{} {}",
        ] {
            assert!(Parser::new(bad).parse_document().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_split_is_string_aware() {
        let bytes = br#"{"a":"}{"}{"b":[]}"#;
        let (first, rest) = split_first_value(bytes).unwrap();
        assert_eq!(first, br#"{"a":"}{"}"#);
        assert_eq!(rest, br#"{"b":[]}"#);
        assert!(split_first_value(b"{}").is_none());
        assert!(split_first_value(b"\"x\"{}").is_none());
        assert!(split_first_value(b"{").is_none());
    }
}
