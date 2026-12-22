//! Cache-stable two-zone prompt layout and volatile tail isolation.
//!
//! Prompt caching across model providers (Anthropic `cache_control`, `OpenAI`
//! `prompt_cache_key`) operates on exact byte prefixes. Injecting a unique
//! `task_id`, timestamp, or turn counter before the static instructions or
//! shuffling tool schema order invalidates the entire cached prefix on every
//! run.
//!
//! This module enforces a strict two-zone layout:
//!
//! - **Zone 1 (immutable cacheable prefix):** static system/canon instructions
//!   plus canonically sorted core tool schemas (sorted by tool name, with
//!   lexicographically sorted JSON object keys), paired with explicit
//!   [`CacheControl`] and deterministic `prompt_cache_key` hints.
//! - **Zone 2 (volatile tail):** per-run and per-turn dynamic state (`task_id`,
//!   RFC-3339 timestamps, turn counters, workspace root, dynamic context),
//!   always serialized strictly *after* the Zone 1 boundary.
//!
//! Dynamic tokens (UUIDs, ISO-8601 timestamps, or explicit `task_id=` /
//! `turn_counter=` / `session_id=` / `run_id=` assignments) are rejected when
//! placed in Zone 1 or in `prompt_cache_key`. The combined prompt is checked
//! against the [`crate::prompt_budget`] UTF-16 code-unit ceiling.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::prompt_budget::{fits, utf16_units, MC_FIELD_MAX_UTF16_UNITS};
use crate::tool::Tool;

/// Stable boundary delimiter separating Zone 1 (immutable prefix) from Zone 2
/// (volatile tail).
pub const ZONE_BOUNDARY_DELIMITER: &str = "\n\n--- VOLATILE CONTEXT ---\n";

/// Provider cache-control TTL hint for ephemeral cache breakpoints.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum CacheTtl {
    /// Five-minute ephemeral cache TTL (`"5m"`).
    #[serde(rename = "5m")]
    FiveMinutes,
    /// One-hour extended ephemeral cache TTL (`"1h"`).
    #[serde(rename = "1h")]
    OneHour,
}

/// Explicit cache-control breakpoint hint attached to Zone 1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct CacheControl {
    /// Cache breakpoint kind (e.g. `"ephemeral"`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Optional cache TTL hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<CacheTtl>,
}

impl CacheControl {
    /// Standard ephemeral cache breakpoint (`{"type": "ephemeral"}`).
    #[must_use]
    pub fn ephemeral() -> Self {
        Self {
            kind: "ephemeral".to_owned(),
            ttl: None,
        }
    }

    /// Ephemeral cache breakpoint with an explicit TTL.
    #[must_use]
    pub fn ephemeral_with_ttl(ttl: CacheTtl) -> Self {
        Self {
            kind: "ephemeral".to_owned(),
            ttl: Some(ttl),
        }
    }
}

impl Default for CacheControl {
    fn default() -> Self {
        Self::ephemeral()
    }
}

/// Canonical, provider-neutral representation of a single tool schema for
/// inclusion in Zone 1.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolSchemaEntry {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl ToolSchemaEntry {
    /// Extract a schema entry from any registered [`Tool`].
    #[must_use]
    pub fn from_tool(tool: &dyn Tool) -> Self {
        Self {
            name: tool.name().to_owned(),
            description: tool.description().to_owned(),
            input_schema: canonicalize_json(&tool.input_schema()),
        }
    }

    /// Construct a schema entry directly from name, description, and JSON schema.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: &Value,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            input_schema: canonicalize_json(input_schema),
        }
    }

    /// Render the input schema as deterministic compact JSON with sorted object
    /// keys at every nesting depth.
    #[must_use]
    pub fn canonical_schema_json(&self) -> String {
        let mut out = String::new();
        write_canonical_json(&self.input_schema, &mut out);
        out
    }
}

/// Recursively rebuild a [`serde_json::Value`] with object keys in
/// lexicographical order.
#[must_use]
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonicalize_json(v))).collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Deterministic compact JSON writer that always emits object keys in sorted
/// lexicographical order regardless of `serde_json` map features.
fn write_canonical_json(value: &Value, out: &mut String) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            if let Ok(serialized) = serde_json::to_string(value) {
                out.push_str(&serialized);
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            out.push('{');
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                if let Ok(serialized_key) = serde_json::to_string(key) {
                    out.push_str(&serialized_key);
                }
                out.push(':');
                if let Some(val) = map.get(key) {
                    write_canonical_json(val, out);
                }
            }
            out.push('}');
        }
    }
}

/// Sort a slice of tool schemas canonically by tool name (with description as
/// tie-breaker) and canonicalized JSON schemas.
#[must_use]
pub fn sort_tool_schemas(mut schemas: Vec<ToolSchemaEntry>) -> Vec<ToolSchemaEntry> {
    for schema in &mut schemas {
        schema.input_schema = canonicalize_json(&schema.input_schema);
    }
    schemas.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.description.cmp(&b.description))
    });
    schemas
}

/// Per-run and per-turn dynamic state isolated strictly to Zone 2 (after the
/// static prefix boundary).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VolatileTail {
    /// Unique task or work-item identifier for this run.
    pub task_id: Option<String>,
    /// RFC-3339 / ISO-8601 timestamp for this run or turn.
    pub timestamp_rfc3339: Option<String>,
    /// Monotonic turn counter within the run.
    pub turn_counter: Option<u64>,
    /// Working directory or workspace root path for this run.
    pub workspace_root: Option<String>,
    /// Additional ordered key/value dynamic context entries.
    pub dynamic_context: Vec<(String, String)>,
}

impl VolatileTail {
    /// True when no volatile fields are populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.task_id.is_none()
            && self.timestamp_rfc3339.is_none()
            && self.turn_counter.is_none()
            && self.workspace_root.is_none()
            && self.dynamic_context.is_empty()
    }

    /// Render the volatile tail section (empty string when no fields are set).
    #[must_use]
    pub fn render(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut out = String::from(ZONE_BOUNDARY_DELIMITER);
        if let Some(task_id) = &self.task_id {
            let _ = writeln!(out, "task_id: {task_id}");
        }
        if let Some(ts) = &self.timestamp_rfc3339 {
            let _ = writeln!(out, "timestamp: {ts}");
        }
        if let Some(turn) = self.turn_counter {
            let _ = writeln!(out, "turn_counter: {turn}");
        }
        if let Some(root) = &self.workspace_root {
            let _ = writeln!(out, "workspace_root: {root}");
        }
        for (key, value) in &self.dynamic_context {
            let _ = writeln!(out, "{key}: {value}");
        }
        out
    }
}

/// Errors produced by [`TwoZonePromptBuilder`] or prefix-invariance checks.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PromptPrefixError {
    #[error("static prefix (Zone 1) must not be empty")]
    EmptyStaticPrefix,
    #[error("dynamic token detected in Zone 1 ({kind}): {matched}")]
    DynamicTokenInStaticPrefix { kind: &'static str, matched: String },
    #[error("dynamic token detected in prompt_cache_key ({kind}): {matched}")]
    DynamicTokenInCacheKey { kind: &'static str, matched: String },
    #[error("duplicate tool schema name in Zone 1: {name}")]
    DuplicateToolSchema { name: String },
    #[error("combined prompt ({actual_utf16} UTF-16 units) exceeds budget ({limit_utf16})")]
    BudgetExceeded {
        actual_utf16: usize,
        limit_utf16: usize,
    },
    #[error("Zone 1 prefix drift: expected SHA-256 {expected_sha256}, got {actual_sha256}")]
    PrefixDrift {
        expected_sha256: String,
        actual_sha256: String,
    },
}

/// Builder enforcing a strict two-zone cache-stable prompt layout.
#[derive(Debug, Clone)]
pub struct TwoZonePromptBuilder {
    static_instructions: String,
    tool_schemas: Vec<ToolSchemaEntry>,
    cache_control: CacheControl,
    prompt_cache_key: Option<String>,
    volatile_tail: VolatileTail,
    budget_utf16: usize,
}

impl TwoZonePromptBuilder {
    /// Start building a two-zone prompt from immutable static instructions.
    #[must_use]
    pub fn new(static_instructions: impl Into<String>) -> Self {
        Self {
            static_instructions: static_instructions.into(),
            tool_schemas: Vec::new(),
            cache_control: CacheControl::ephemeral(),
            prompt_cache_key: None,
            volatile_tail: VolatileTail::default(),
            budget_utf16: MC_FIELD_MAX_UTF16_UNITS,
        }
    }

    /// Attach tool schemas to Zone 1. Schemas are canonically sorted on build.
    #[must_use]
    pub fn with_tool_schemas(mut self, schemas: impl IntoIterator<Item = ToolSchemaEntry>) -> Self {
        self.tool_schemas.extend(schemas);
        self
    }

    /// Extract and attach tool schemas from concrete [`Tool`] instances.
    #[must_use]
    pub fn with_tools(mut self, tools: &[Arc<dyn Tool>]) -> Self {
        self.tool_schemas.extend(
            tools
                .iter()
                .map(|tool| ToolSchemaEntry::from_tool(tool.as_ref())),
        );
        self
    }

    /// Set the explicit [`CacheControl`] hint for Zone 1.
    #[must_use]
    pub fn with_cache_control(mut self, cache_control: CacheControl) -> Self {
        self.cache_control = cache_control;
        self
    }

    /// Set an explicit stable `prompt_cache_key` (must not contain dynamic tokens).
    #[must_use]
    pub fn with_prompt_cache_key(mut self, key: impl Into<String>) -> Self {
        self.prompt_cache_key = Some(key.into());
        self
    }

    /// Attach per-run/per-turn volatile state to Zone 2.
    #[must_use]
    pub fn with_volatile_tail(mut self, tail: VolatileTail) -> Self {
        self.volatile_tail = tail;
        self
    }

    /// Override the UTF-16 code-unit ceiling (defaults to
    /// [`MC_FIELD_MAX_UTF16_UNITS`]).
    #[must_use]
    pub const fn with_budget_utf16(mut self, budget_utf16: usize) -> Self {
        self.budget_utf16 = budget_utf16;
        self
    }

    /// Validate Zone 1 invariance, sort tool schemas canonically, render both
    /// zones, compute the Zone 1 SHA-256 digest, and enforce the UTF-16 budget.
    ///
    /// # Errors
    ///
    /// Returns [`PromptPrefixError`] if Zone 1 is empty, contains a dynamic
    /// token, declares duplicate tool names, has a dynamic `prompt_cache_key`,
    /// or if the assembled prompt exceeds the configured UTF-16 ceiling.
    pub fn build(self) -> Result<BuiltTwoZonePrompt, PromptPrefixError> {
        let trimmed = self.static_instructions.trim();
        if trimmed.is_empty() {
            return Err(PromptPrefixError::EmptyStaticPrefix);
        }

        if let Some((kind, matched)) = detect_dynamic_token(&self.static_instructions) {
            return Err(PromptPrefixError::DynamicTokenInStaticPrefix { kind, matched });
        }

        let sorted_schemas = sort_tool_schemas(self.tool_schemas);
        for pair in sorted_schemas.windows(2) {
            if pair[0].name == pair[1].name {
                return Err(PromptPrefixError::DuplicateToolSchema {
                    name: pair[0].name.clone(),
                });
            }
        }

        let mut zone1_prefix = self.static_instructions;
        if !sorted_schemas.is_empty() {
            zone1_prefix.push_str("\n\nCORE TOOL SCHEMAS (CANONICAL):\n");
            for schema in &sorted_schemas {
                let _ = writeln!(
                    zone1_prefix,
                    "- `{}` — {}\n  input_schema: {}",
                    schema.name,
                    schema.description,
                    schema.canonical_schema_json()
                );
            }
        }

        if let Some((kind, matched)) = detect_dynamic_token(&zone1_prefix) {
            return Err(PromptPrefixError::DynamicTokenInStaticPrefix { kind, matched });
        }

        let zone1_sha256 = sha256_hex(zone1_prefix.as_bytes());

        let prompt_cache_key = match self.prompt_cache_key {
            Some(explicit) => {
                if let Some((kind, matched)) = detect_dynamic_token(&explicit) {
                    return Err(PromptPrefixError::DynamicTokenInCacheKey { kind, matched });
                }
                explicit
            }
            None => format!("arcana-z1-{}", &zone1_sha256[..24]),
        };

        let zone2_tail = self.volatile_tail.render();
        let mut full_prompt = String::with_capacity(zone1_prefix.len() + zone2_tail.len());
        full_prompt.push_str(&zone1_prefix);
        full_prompt.push_str(&zone2_tail);

        if !fits(&full_prompt, self.budget_utf16) {
            return Err(PromptPrefixError::BudgetExceeded {
                actual_utf16: utf16_units(&full_prompt),
                limit_utf16: self.budget_utf16,
            });
        }

        let total_utf16_units = utf16_units(&full_prompt);

        Ok(BuiltTwoZonePrompt {
            zone1_prefix,
            zone1_sha256,
            zone2_tail,
            full_prompt,
            cache_control: self.cache_control,
            prompt_cache_key,
            utf16_units: total_utf16_units,
        })
    }
}

/// Immutable, validated two-zone prompt ready for dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltTwoZonePrompt {
    zone1_prefix: String,
    zone1_sha256: String,
    zone2_tail: String,
    full_prompt: String,
    cache_control: CacheControl,
    prompt_cache_key: String,
    utf16_units: usize,
}

impl BuiltTwoZonePrompt {
    /// Immutable Zone 1 cacheable prefix.
    #[must_use]
    pub fn zone1_prefix(&self) -> &str {
        &self.zone1_prefix
    }

    /// Lowercase hex SHA-256 digest of Zone 1 bytes.
    #[must_use]
    pub fn zone1_sha256(&self) -> &str {
        &self.zone1_sha256
    }

    /// Volatile Zone 2 tail (empty if no volatile fields were provided).
    #[must_use]
    pub fn zone2_tail(&self) -> &str {
        &self.zone2_tail
    }

    /// Complete assembled prompt (`zone1_prefix + zone2_tail`).
    #[must_use]
    pub fn full_prompt(&self) -> &str {
        &self.full_prompt
    }

    /// Explicit cache-control breakpoint hint for Zone 1.
    #[must_use]
    pub const fn cache_control(&self) -> &CacheControl {
        &self.cache_control
    }

    /// Stable `prompt_cache_key` bound to Zone 1.
    #[must_use]
    pub fn prompt_cache_key(&self) -> &str {
        &self.prompt_cache_key
    }

    /// Combined length in UTF-16 code units.
    #[must_use]
    pub const fn utf16_units(&self) -> usize {
        self.utf16_units
    }

    /// Verify that another built prompt shares the exact same Zone 1 prefix
    /// byte-for-byte (same SHA-256 digest).
    ///
    /// # Errors
    ///
    /// Returns [`PromptPrefixError::PrefixDrift`] if the Zone 1 SHA-256
    /// digests differ.
    pub fn verify_prefix_invariant(&self, other: &Self) -> Result<(), PromptPrefixError> {
        if self.zone1_sha256 != other.zone1_sha256 {
            return Err(PromptPrefixError::PrefixDrift {
                expected_sha256: self.zone1_sha256.clone(),
                actual_sha256: other.zone1_sha256.clone(),
            });
        }
        Ok(())
    }
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Detect volatile/dynamic tokens forbidden inside Zone 1 or `prompt_cache_key`.
fn detect_dynamic_token(text: &str) -> Option<(&'static str, String)> {
    static ISO_TIMESTAMP_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
    static UUID_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();
    static DYNAMIC_KV_RE: OnceLock<Result<Regex, regex::Error>> = OnceLock::new();

    let ts_re = ISO_TIMESTAMP_RE
        .get_or_init(|| {
            Regex::new(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
        })
        .as_ref()
        .ok()?;
    if let Some(m) = ts_re.find(text) {
        return Some(("iso8601_timestamp", m.as_str().to_owned()));
    }

    let uuid_re = UUID_RE
        .get_or_init(|| {
            Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
        })
        .as_ref()
        .ok()?;
    if let Some(m) = uuid_re.find(text) {
        return Some(("uuid", m.as_str().to_owned()));
    }

    let kv_re = DYNAMIC_KV_RE
        .get_or_init(|| {
            Regex::new(r"(?i)\b(?:task_id|turn_counter|session_id|run_id)\s*[:=]\s*\S+")
        })
        .as_ref()
        .ok()?;
    if let Some(m) = kv_re.find(text) {
        return Some(("volatile_assignment", m.as_str().to_owned()));
    }

    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_tools_a() -> Vec<ToolSchemaEntry> {
        vec![
            ToolSchemaEntry::new(
                "write",
                "Write a file",
                &json!({
                    "type": "object",
                    "required": ["path", "content"],
                    "properties": {
                        "path": { "type": "string" },
                        "content": { "type": "string" }
                    }
                }),
            ),
            ToolSchemaEntry::new(
                "bash",
                "Run a shell command",
                &json!({
                    "properties": {
                        "timeout_seconds": { "type": "integer" },
                        "command": { "type": "string" }
                    },
                    "type": "object",
                    "required": ["command"]
                }),
            ),
            ToolSchemaEntry::new(
                "read",
                "Read a file",
                &json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            ),
        ]
    }

    fn sample_tools_reversed() -> Vec<ToolSchemaEntry> {
        let mut tools = sample_tools_a();
        tools.reverse();
        tools
    }

    #[test]
    fn distinct_runs_with_different_task_ids_and_timestamps_produce_byte_identical_zone1_sha256() {
        let static_instructions = "You are an autonomous coding agent. Follow the canon.";

        let run_a = TwoZonePromptBuilder::new(static_instructions)
            .with_tool_schemas(sample_tools_a())
            .with_cache_control(CacheControl::ephemeral_with_ttl(CacheTtl::FiveMinutes))
            .with_volatile_tail(VolatileTail {
                task_id: Some("6faccfd5-ee81-4598-bac8-6525c97b3c5f".to_owned()),
                timestamp_rfc3339: Some("2026-12-22T09:16:45Z".to_owned()),
                turn_counter: Some(1),
                workspace_root: Some("/tmp/run-a".to_owned()),
                dynamic_context: vec![("branch".to_owned(), "main".to_owned())],
            })
            .build()
            .expect("run A builds cleanly");

        let run_b = TwoZonePromptBuilder::new(static_instructions)
            .with_tool_schemas(sample_tools_reversed())
            .with_cache_control(CacheControl::ephemeral_with_ttl(CacheTtl::FiveMinutes))
            .with_volatile_tail(VolatileTail {
                task_id: Some("b078d932-1cd4-4f15-a8b8-4158d6d9e802".to_owned()),
                timestamp_rfc3339: Some("2026-12-23T14:55:10Z".to_owned()),
                turn_counter: Some(42),
                workspace_root: Some("/tmp/run-b".to_owned()),
                dynamic_context: vec![("note".to_owned(), "different context".to_owned())],
            })
            .build()
            .expect("run B builds cleanly");

        assert_eq!(
            run_a.zone1_prefix().as_bytes(),
            run_b.zone1_prefix().as_bytes()
        );
        assert_eq!(run_a.zone1_sha256(), run_b.zone1_sha256());
        assert_eq!(run_a.zone1_sha256().len(), 64);
        assert_eq!(run_a.prompt_cache_key(), run_b.prompt_cache_key());
        assert!(run_a.verify_prefix_invariant(&run_b).is_ok());

        // Zone 2 must differ and appear strictly after Zone 1.
        assert_ne!(run_a.zone2_tail(), run_b.zone2_tail());
        assert!(run_a.full_prompt().starts_with(run_a.zone1_prefix()));
        assert!(run_a.full_prompt().ends_with(run_a.zone2_tail()));
        assert!(!run_a
            .zone1_prefix()
            .contains("6faccfd5-ee81-4598-bac8-6525c97b3c5f"));
        assert!(!run_a.zone1_prefix().contains("2026-12-22T09:16:45Z"));
        assert!(run_a
            .zone2_tail()
            .contains("task_id: 6faccfd5-ee81-4598-bac8-6525c97b3c5f"));
        assert!(run_b.zone2_tail().contains("turn_counter: 42"));

        // Core tools in Zone 1 are sorted alphabetically: bash < read < write.
        let bash_pos = run_a.zone1_prefix().find("- `bash`").unwrap();
        let read_pos = run_a.zone1_prefix().find("- `read`").unwrap();
        let write_pos = run_a.zone1_prefix().find("- `write`").unwrap();
        assert!(bash_pos < read_pos && read_pos < write_pos);
    }

    #[test]
    fn inserting_dynamic_token_into_zone1_fails_prefix_invariance_and_builder() {
        // Direct rejection: task_id assignment in Zone 1.
        let err_task_id = TwoZonePromptBuilder::new("System prompt. task_id=task-123")
            .build()
            .expect_err("task_id in Zone 1 must be refused");
        assert!(matches!(
            err_task_id,
            PromptPrefixError::DynamicTokenInStaticPrefix {
                kind: "volatile_assignment",
                ..
            }
        ));

        // Direct rejection: ISO-8601 timestamp in Zone 1.
        let err_ts = TwoZonePromptBuilder::new("System prompt at 2026-12-22T09:16:45Z")
            .build()
            .expect_err("timestamp in Zone 1 must be refused");
        assert!(matches!(
            err_ts,
            PromptPrefixError::DynamicTokenInStaticPrefix {
                kind: "iso8601_timestamp",
                ..
            }
        ));

        // Direct rejection: UUID in Zone 1.
        let err_uuid =
            TwoZonePromptBuilder::new("System prompt for 6faccfd5-ee81-4598-bac8-6525c97b3c5f")
                .build()
                .expect_err("UUID in Zone 1 must be refused");
        assert!(matches!(
            err_uuid,
            PromptPrefixError::DynamicTokenInStaticPrefix { kind: "uuid", .. }
        ));

        // Direct rejection: dynamic token in explicit prompt_cache_key.
        let err_key = TwoZonePromptBuilder::new("Static instructions")
            .with_prompt_cache_key("key-2026-12-22T09:16:45Z")
            .build()
            .expect_err("timestamp in prompt_cache_key must be refused");
        assert!(matches!(
            err_key,
            PromptPrefixError::DynamicTokenInCacheKey {
                kind: "iso8601_timestamp",
                ..
            }
        ));

        // Cross-run drift check catches even a subtle static mutation in Zone 1.
        let baseline = TwoZonePromptBuilder::new("Static canon v1")
            .build()
            .unwrap();
        let mutated = TwoZonePromptBuilder::new("Static canon v1 (extra volatile note)")
            .build()
            .unwrap();
        let drift = baseline
            .verify_prefix_invariant(&mutated)
            .expect_err("prefix drift must fail invariance check");
        assert!(matches!(drift, PromptPrefixError::PrefixDrift { .. }));
    }

    #[test]
    fn preserves_prompt_budget_utf16_ceiling() {
        // 50_001 emoji = 100_002 UTF-16 units (> MC_FIELD_MAX_UTF16_UNITS = 100_000).
        let oversized = "\u{1F600}".repeat(50_001);
        let err = TwoZonePromptBuilder::new(oversized)
            .build()
            .expect_err("UTF-16 ceiling must be enforced");
        assert_eq!(
            err,
            PromptPrefixError::BudgetExceeded {
                actual_utf16: 100_002,
                limit_utf16: MC_FIELD_MAX_UTF16_UNITS,
            }
        );

        // Within ceiling: 100 emoji = 200 UTF-16 units.
        let ok = TwoZonePromptBuilder::new("\u{1F600}".repeat(100))
            .with_budget_utf16(200)
            .build()
            .expect("exactly at UTF-16 ceiling must succeed");
        assert_eq!(ok.utf16_units(), 200);
    }

    #[test]
    fn duplicate_tool_schema_names_are_rejected() {
        let err = TwoZonePromptBuilder::new("Static canon")
            .with_tool_schemas(vec![
                ToolSchemaEntry::new("read", "first", &json!({"type": "object"})),
                ToolSchemaEntry::new("read", "second", &json!({"type": "object"})),
            ])
            .build()
            .expect_err("duplicate tool names must be rejected");
        assert_eq!(
            err,
            PromptPrefixError::DuplicateToolSchema {
                name: "read".to_owned()
            }
        );
    }

    #[test]
    fn cache_control_serializes_with_expected_wire_shape() {
        let plain = serde_json::to_value(CacheControl::ephemeral()).unwrap();
        assert_eq!(plain, json!({"type": "ephemeral"}));

        let with_ttl =
            serde_json::to_value(CacheControl::ephemeral_with_ttl(CacheTtl::OneHour)).unwrap();
        assert_eq!(with_ttl, json!({"type": "ephemeral", "ttl": "1h"}));
    }
}
