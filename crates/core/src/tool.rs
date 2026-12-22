//! Tool trait + dispatcher seam.
//!
//! Tools are the only place the agent loop is permitted to perform
//! external I/O. The trait is intentionally minimal in Phase 1: name,
//! human-readable description, JSON-Schema for the input, and an async
//! `execute` step. Built-in tools (Read/Edit/Write/Bash/Grep/WebFetch)
//! land in a subsequent task; the dispatcher here only owns the registry
//! and the lookup path.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::Value;
use thiserror::Error;

/// Successful tool result fed back into the agent loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    pub content: String,
    pub metadata: Option<Value>,
}

/// Recoverable failure surface emitted by a tool implementation.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("execution failed: {0}")]
    ExecutionFailed(String),
    #[error("not implemented")]
    NotImplemented,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
}

/// Trait every concrete tool implements.
#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn input_schema(&self) -> Value;
    async fn execute(&self, invocation: ToolInvocation) -> Result<ToolOutput, ToolError>;

    /// Validate `input` against the JSON Schema returned by [`Tool::input_schema`].
    ///
    /// The default implementation compiles the schema with `jsonschema` and
    /// rejects mismatched payloads as [`ToolError::InvalidInput`]. Concrete
    /// tools rarely override this — they only need a precise `input_schema`.
    ///
    /// Each error names **where** it is as well as what it is. `jsonschema`'s
    /// `Display` is the message alone — `"one" is not of type "integer"` —
    /// and the instance path lives on a separate field. A model reading only
    /// the message has to guess which of its arguments the validator disliked,
    /// and on 2026-09-23 one guessed wrong three times in a row and ended the
    /// run (pilot A2-204c4, `input_hash fe133faf0121151c`). The path is not a
    /// disclosure: the schema it refers to is already in the model's tool list.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ExecutionFailed`] when the schema itself fails
    /// to compile, and [`ToolError::InvalidInput`] when the payload does
    /// not satisfy the schema.
    async fn validate_input(&self, input: &Value) -> Result<(), ToolError> {
        let schema = self.input_schema();
        let validator = jsonschema::validator_for(&schema)
            .map_err(|err| ToolError::ExecutionFailed(format!("schema compile: {err}")))?;
        if validator.is_valid(input) {
            return Ok(());
        }
        let detail = validator
            .iter_errors(input)
            .map(|err| {
                let path = err.instance_path().to_string();
                let shape = quoted_scalar_hint(&err);
                // The root instance has an empty path; `at ` before nothing
                // reads as a truncated sentence, so say which object it is.
                if path.is_empty() {
                    format!("at the top level of `input`: {err}{shape}")
                } else {
                    format!("at `{path}`: {err}{shape}")
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        Err(ToolError::InvalidInput(detail))
    }
}

/// The exact corrected spelling for a scalar the model sent in quotes.
///
/// # The rule this states (A2-253)
///
/// A JSON string where the schema wants an integer is **refused, never
/// coerced.** Turn 52 of pilot A2-240c sent `"timeout_seconds": "400"`
/// (`/home/dev/aup/arc2/wt/A2-240c/.arcana/denied/0010-turn52.json`) and the
/// validator said `at /timeout_seconds: "400" is not of type "integer"`. That
/// correction worked: the very next call the model wrote carried an unquoted
/// `300` (`0011-turn53.json`), and nothing in the remaining 16 turns of the
/// run quoted a number again. One turn is what this class costs, and a runner
/// that silently retyped the value would have bought that turn back by
/// deciding, on the model's behalf, that `"400"` means `400` — a decision the
/// schema exists to make, and one that has to be made again for every future
/// field where the string/number distinction carries meaning.
///
/// What is added instead is the one thing the validator's own sentence does
/// not carry: the corrected text. `"400" is not of type "integer"` names the
/// fault; it does not say whether the fix is to drop the quotes or to send
/// something else entirely. This appends the literal spelling to send, and
/// only when there is exactly one — the quoted text parses as a JSON scalar of
/// its own, so `"400"` yields `400`, while `"soon"`, `"4 hours"` and `"0x10"`
/// yield nothing and the message is unchanged.
fn quoted_scalar_hint(err: &jsonschema::ValidationError<'_>) -> String {
    if !matches!(
        err.kind(),
        jsonschema::error::ValidationErrorKind::Type { .. }
    ) {
        return String::new();
    }
    let Value::String(text) = err.instance().as_ref() else {
        return String::new();
    };
    let Ok(decoded) = serde_json::from_str::<Value>(text.trim()) else {
        return String::new();
    };
    // An object or an array inside a string is the `OpenAI` encoded-arguments
    // convention, handled where arguments are read (`crate::tool_dialect`),
    // not a value the model merely put in quotes.
    if decoded.is_object() || decoded.is_array() || decoded.is_string() {
        return String::new();
    }
    format!(" — send it unquoted, as `{decoded}`")
}

/// Move-only input minted by the canonical capability executor.
///
/// The private field and crate-private constructor make raw tool execution
/// impossible for callers. Tool implementations may only consume an
/// invocation that [`crate::execution::CapabilityExecutor`] created after the
/// fail-closed cascade, final schema validation, and durable decision audit.
///
/// ```compile_fail,E0451
/// use arcana_core::tool::ToolInvocation;
/// use serde_json::json;
///
/// let forged = ToolInvocation { input: json!({"unsafe": true}) };
/// ```
#[derive(Debug)]
pub struct ToolInvocation {
    input: Value,
}

impl ToolInvocation {
    pub(crate) fn new(input: Value) -> Self {
        Self { input }
    }

    /// Consume the single-use invocation and return its validated input.
    #[must_use]
    pub fn into_input(self) -> Value {
        self.input
    }
}

/// Failure modes raised by the dispatcher itself, not by an individual tool.
#[derive(Debug, Error)]
pub enum DispatchError {
    #[error("tool not registered: {0}")]
    Unknown(String),
    #[error("tool already registered: {0}")]
    DuplicateRegistration(String),
    #[error(transparent)]
    Tool(#[from] ToolError),
}

/// Owns the active tool set and routes calls by name.
#[derive(Default)]
pub struct ToolDispatcher {
    tools: HashMap<String, Arc<dyn Tool>>,
}

impl ToolDispatcher {
    /// Construct an empty dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tool by its declared name.
    ///
    /// # Errors
    ///
    /// Returns [`DispatchError::DuplicateRegistration`] when a tool with
    /// the same name is already registered.
    pub fn register(&mut self, tool: Arc<dyn Tool>) -> Result<(), DispatchError> {
        let name = tool.name().to_owned();
        if self.tools.contains_key(&name) {
            return Err(DispatchError::DuplicateRegistration(name));
        }
        self.tools.insert(name, tool);
        Ok(())
    }

    /// Number of registered tools.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// True when no tools are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Return canonically sorted metadata schemas for all registered tools.
    ///
    /// Exposes only read-only schema descriptors (never the underlying
    /// [`Tool`] implementations), sorted deterministically by tool name so
    /// prompt prefixes remain byte-identical across runs.
    #[must_use]
    pub fn sorted_tool_schemas(&self) -> Vec<crate::prompt_prefix::ToolSchemaEntry> {
        let schemas = self
            .tools
            .values()
            .map(|tool| crate::prompt_prefix::ToolSchemaEntry::from_tool(tool.as_ref()))
            .collect();
        crate::prompt_prefix::sort_tool_schemas(schemas)
    }

    /// Resolve a tool inside the fused executor/schema boundary.
    ///
    /// External callers cannot obtain the raw registered implementation:
    ///
    /// ```compile_fail,E0624
    /// use arcana_core::tool::ToolDispatcher;
    /// let registry = ToolDispatcher::new();
    /// let _bypass = registry.get("bash");
    /// ```
    pub(crate) fn get(&self, name: &str) -> Option<Arc<dyn Tool>> {
        self.tools.get(name).cloned()
    }
}
