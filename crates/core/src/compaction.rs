//! Deterministic context compaction, rigid-context preservation, model window
//! catalog, and structured context breakdown accounting.
//!
//! This module separates conversation context into two classes:
//!
//! - **Rigid context** (`RigidKind`): system contract and authority headers,
//!   task framing, bound contracts, invariants, verified authority snapshots,
//!   `PinnedFact`, `WorkMem`, `ConflictHold`, and acceptance/receipt references.
//!   Rigid items are never summarized, elided, or evicted. If rigid context
//!   alone exceeds `prompt_budget::compaction_target(budget)`, compaction fails
//!   closed with [`CompactionError::RigidOverBudget`] (`RIGID_OVER_BUDGET`).
//! - **Episodic context** (`EpisodicKind`): assistant turns, tool calls, tool
//!   results, injected hook notes, and deterministic checkpoints. Episodic
//!   entries are shortened or folded into a single deterministic checkpoint to
//!   land within `[compaction_floor, compaction_target]` while respecting the
//!   [`MC_FIELD_MAX_UTF16_UNITS`] wire ceiling.
//!
//! Token counts are measured offline via [`crate::kb::size_guard::count_tokens`]
//! (`o200k_base`) or reported explicitly as [`TokenCount::NotMeasured`] when no
//! tokenizer is available; heuristic token estimates are never substituted.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::agent_loop::KEEP_RECENT_ENTRIES;
use crate::kb::size_guard::count_tokens;
use crate::prompt_budget::{
    self, DEFAULT_CONTEXT_BUDGET_UTF16_UNITS, MC_FIELD_MAX_UTF16_UNITS, MIN_ELISION_BUDGET,
};
use crate::prompt_prefix::sha256_hex;
use crate::seams::EnvSeam;

/// Environment variable controlling automatic threshold-triggered compaction.
///
/// Accepted values: `1`/`true`/`yes`/`on` (enable) or `0`/`false`/`no`/`off`
/// (disable). Unset or empty selects [`DEFAULT_AUTO_COMPACT_ENABLED`].
pub const ENV_AUTO_COMPACT: &str = "ARCANA_AUTO_COMPACT";

/// Environment variable setting the automatic compaction trigger ratio.
///
/// Must parse as a finite `f64` strictly inside `(0.0, 1.0)`. Unset or empty
/// selects [`DEFAULT_AUTO_COMPACT_THRESHOLD`].
pub const ENV_COMPACT_THRESHOLD: &str = "ARCANA_COMPACT_THRESHOLD";

/// Default automatic compaction toggle when [`ENV_AUTO_COMPACT`] is unset.
pub const DEFAULT_AUTO_COMPACT_ENABLED: bool = true;

/// Default automatic compaction trigger ratio when [`ENV_COMPACT_THRESHOLD`] is
/// unset (`0.80` — triggers just above the `0.75` compaction target so a single
/// pass lands cleanly inside `[0.50, 0.75]`).
pub const DEFAULT_AUTO_COMPACT_THRESHOLD: f64 = 0.80;

/// Conservative fallback context window (in tokens) for models absent from the
/// built-in catalog.
pub const CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS: u64 = 32_768;

/// Upper bound on a manual compaction focus string, in UTF-16 code units, so
/// an oversized focus directive cannot bloat the checkpoint marker.
pub const MAX_FOCUS_UTF16_UNITS: usize = 256;

// ---------------------------------------------------------------------------
// Model context-window catalog
// ---------------------------------------------------------------------------

/// Whether a [`ModelContextWindow`] came from the built-in catalog or the
/// conservative default fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModelWindowSource {
    /// Matched an entry in the built-in model catalog.
    Catalog,
    /// Unknown or unspecified model; fell back to conservative defaults.
    ConservativeDefault,
}

/// Model context window specification paired with the working UTF-16 request
/// budget for Model Connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelContextWindow {
    /// Normalized model identifier (or `"default"` when unspecified).
    pub model_id: String,
    /// Advertised model context window in tokens.
    pub context_window_tokens: u64,
    /// Default working prompt budget in UTF-16 code units
    /// (`<= MC_FIELD_MAX_UTF16_UNITS`).
    pub default_utf16_budget: usize,
    /// Catalog match or conservative fallback.
    pub source: ModelWindowSource,
}

impl ModelContextWindow {
    /// Resolve the effective UTF-16 budget, clamping any caller override to
    /// [`MC_FIELD_MAX_UTF16_UNITS`].
    #[must_use]
    pub fn effective_utf16_budget(&self, requested: Option<usize>) -> usize {
        requested
            .unwrap_or(self.default_utf16_budget)
            .min(MC_FIELD_MAX_UTF16_UNITS)
    }
}

struct CatalogEntry {
    prefix: &'static str,
    context_window_tokens: u64,
}

/// Ordered prefix catalog (more specific prefixes first).
const MODEL_WINDOW_CATALOG: &[CatalogEntry] = &[
    CatalogEntry {
        prefix: "claude-opus-4",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "claude-sonnet-4",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "claude-haiku-4",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "claude-3",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "claude-",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "gpt-5",
        context_window_tokens: 400_000,
    },
    CatalogEntry {
        prefix: "gpt-4.1",
        context_window_tokens: 1_000_000,
    },
    CatalogEntry {
        prefix: "gpt-4o",
        context_window_tokens: 128_000,
    },
    CatalogEntry {
        prefix: "gpt-4-turbo",
        context_window_tokens: 128_000,
    },
    CatalogEntry {
        prefix: "o4-",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "o3",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "o1",
        context_window_tokens: 200_000,
    },
    CatalogEntry {
        prefix: "gemini-3",
        context_window_tokens: 1_000_000,
    },
    CatalogEntry {
        prefix: "gemini-2.5",
        context_window_tokens: 1_000_000,
    },
    CatalogEntry {
        prefix: "gemini-2.0",
        context_window_tokens: 1_000_000,
    },
    CatalogEntry {
        prefix: "gemini-",
        context_window_tokens: 1_000_000,
    },
    CatalogEntry {
        prefix: "deepseek-reasoner",
        context_window_tokens: 128_000,
    },
    CatalogEntry {
        prefix: "deepseek-chat",
        context_window_tokens: 128_000,
    },
    CatalogEntry {
        prefix: "deepseek-",
        context_window_tokens: 64_000,
    },
];

/// Look up a model's context window from the built-in catalog, falling back to
/// [`CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS`] for unknown or absent models.
///
/// Leading provider prefixes (such as `"anthropic/"` or `"openai/"`) are
/// stripped before case-insensitive prefix matching.
#[must_use]
pub fn lookup_model_window(model: Option<&str>) -> ModelContextWindow {
    let Some(raw) = model.map(str::trim).filter(|s| !s.is_empty()) else {
        return ModelContextWindow {
            model_id: "default".to_owned(),
            context_window_tokens: CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS,
            default_utf16_budget: DEFAULT_CONTEXT_BUDGET_UTF16_UNITS,
            source: ModelWindowSource::ConservativeDefault,
        };
    };

    let normalized_full = raw.to_ascii_lowercase();
    let bare = normalized_full
        .rsplit_once('/')
        .map_or(normalized_full.as_str(), |(_, tail)| tail);

    for entry in MODEL_WINDOW_CATALOG {
        if bare.starts_with(entry.prefix) {
            return ModelContextWindow {
                model_id: raw.to_owned(),
                context_window_tokens: entry.context_window_tokens,
                default_utf16_budget: DEFAULT_CONTEXT_BUDGET_UTF16_UNITS,
                source: ModelWindowSource::Catalog,
            };
        }
    }

    ModelContextWindow {
        model_id: raw.to_owned(),
        context_window_tokens: CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS,
        default_utf16_budget: DEFAULT_CONTEXT_BUDGET_UTF16_UNITS,
        source: ModelWindowSource::ConservativeDefault,
    }
}

// ---------------------------------------------------------------------------
// Rigid vs episodic context classification
// ---------------------------------------------------------------------------

/// Categories of rigid context that MUST survive compaction verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RigidKind {
    /// Immutable system contract and authority framing header.
    SystemContractHeader,
    /// Initial task statement framing.
    TaskFraming,
    /// Bound contract clauses.
    Contract,
    /// Non-negotiable architectural or safety invariants.
    Invariant,
    /// Verified authority snapshot.
    AuthoritySnapshot,
    /// Operator- or runtime-pinned verbatim fact (`PinnedFact`).
    PinnedFact,
    /// Structured working memory block (`WorkMem`).
    WorkMem,
    /// Contradiction or conflict hold record (`ConflictHold`).
    ConflictHold,
    /// Acceptance criteria or execution receipt reference.
    AcceptanceReceiptRef,
}

impl RigidKind {
    /// Every rigid context category enabled by default.
    #[must_use]
    pub fn all() -> BTreeSet<Self> {
        BTreeSet::from([
            Self::SystemContractHeader,
            Self::TaskFraming,
            Self::Contract,
            Self::Invariant,
            Self::AuthoritySnapshot,
            Self::PinnedFact,
            Self::WorkMem,
            Self::ConflictHold,
            Self::AcceptanceReceiptRef,
        ])
    }

    /// Stable machine label used in serialized transcript tags and diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SystemContractHeader => "system_contract",
            Self::TaskFraming => "task",
            Self::Contract => "contract",
            Self::Invariant => "invariant",
            Self::AuthoritySnapshot => "authority",
            Self::PinnedFact => "pinned_fact",
            Self::WorkMem => "work_mem",
            Self::ConflictHold => "conflict_hold",
            Self::AcceptanceReceiptRef => "acceptance_receipt_ref",
        }
    }

    /// True for categories that remain immutable regardless of caller-supplied
    /// `rigid_kinds` overrides (`SystemContractHeader` and `TaskFraming`).
    #[must_use]
    pub const fn is_mandatory_immutable(self) -> bool {
        matches!(self, Self::SystemContractHeader | Self::TaskFraming)
    }
}

/// A verbatim rigid context item preserved byte-for-byte across compaction
/// cycles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RigidEntry {
    /// Rigid category of this entry.
    pub kind: RigidKind,
    /// Optional stable identifier (fact id, contract digest, receipt key).
    pub label: Option<String>,
    /// Verbatim payload that must not be summarized or truncated.
    pub content: String,
}

impl RigidEntry {
    /// Create a rigid entry without an extra label.
    #[must_use]
    pub fn new(kind: RigidKind, content: impl Into<String>) -> Self {
        Self {
            kind,
            label: None,
            content: content.into(),
        }
    }

    /// Create a rigid entry with an explicit stable label.
    #[must_use]
    pub fn with_label(
        kind: RigidKind,
        label: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            label: Some(label.into()),
            content: content.into(),
        }
    }

    /// Lowercase hex SHA-256 digest of the verbatim `content` bytes.
    #[must_use]
    pub fn content_sha256(&self) -> String {
        sha256_hex(self.content.as_bytes())
    }
}

/// Deterministic summary replacing a run of folded episodic entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    /// 1-based compaction cycle count accumulated into this checkpoint.
    pub cycle: usize,
    /// Total episodic entries folded into this checkpoint.
    pub folded_entries: usize,
    /// Assistant replies absorbed into this checkpoint.
    pub assistant_turns: usize,
    /// Executed tool call counts by tool name, in lexicographical order.
    pub tool_calls: BTreeMap<String, usize>,
    /// Serialized UTF-16 code units replaced by this checkpoint.
    pub replaced_utf16_units: usize,
    /// Count of rigid items retained verbatim alongside this checkpoint.
    pub preserved_rigid_count: usize,
    /// Optional sanitized focus directive from a manual compaction pass.
    pub focus: Option<String>,
}

impl CheckpointSummary {
    /// Absorb one episodic entry into this checkpoint without losing prior
    /// tallies when absorbing an earlier checkpoint.
    fn absorb(&mut self, entry: &EpisodicEntry, serialized_units: usize) {
        self.replaced_utf16_units = self.replaced_utf16_units.saturating_add(serialized_units);
        match &entry.kind {
            EpisodicKind::Assistant => {
                self.folded_entries = self.folded_entries.saturating_add(1);
                self.assistant_turns = self.assistant_turns.saturating_add(1);
            }
            EpisodicKind::ToolCall { name } => {
                self.folded_entries = self.folded_entries.saturating_add(1);
                *self.tool_calls.entry(name.clone()).or_insert(0) += 1;
            }
            EpisodicKind::ToolResult { .. } | EpisodicKind::Injected => {
                self.folded_entries = self.folded_entries.saturating_add(1);
            }
            EpisodicKind::Checkpoint(prior) => {
                self.folded_entries = self.folded_entries.saturating_add(prior.folded_entries);
                self.assistant_turns = self.assistant_turns.saturating_add(prior.assistant_turns);
                self.replaced_utf16_units = self
                    .replaced_utf16_units
                    .saturating_add(prior.replaced_utf16_units);
                for (name, count) in &prior.tool_calls {
                    *self.tool_calls.entry(name.clone()).or_insert(0) += count;
                }
            }
        }
    }

    /// Absorb one unprotected non-mandatory rigid entry folded under a custom
    /// [`AutoCompactConfig::with_rigid_kinds`] policy.
    fn absorb_unprotected_rigid(&mut self, serialized_units: usize) {
        self.replaced_utf16_units = self.replaced_utf16_units.saturating_add(serialized_units);
        self.folded_entries = self.folded_entries.saturating_add(1);
    }

    /// Render the canonical clean-room ARAS checkpoint line.
    #[must_use]
    pub fn render(&self) -> String {
        let calls = if self.tool_calls.is_empty() {
            "none".to_owned()
        } else {
            self.tool_calls
                .iter()
                .map(|(name, count)| format!("{name}x{count}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let focus_clause = self
            .focus
            .as_deref()
            .map_or_else(String::new, |f| format!(" Focus: {f}."));
        format!(
            "ARCANA CHECKPOINT (cycle {cycle}): {folded} episodic entries ({units} UTF-16 units) \
folded — {turns} assistant turn(s), tool calls: {calls}, {rigid} rigid item(s) retained \
verbatim.{focus_clause} Re-query tools if omitted episodic output is needed.",
            cycle = self.cycle.max(1),
            folded = self.folded_entries,
            units = self.replaced_utf16_units,
            turns = self.assistant_turns,
            rigid = self.preserved_rigid_count,
        )
    }

    /// Minimal fallback checkpoint line used only when tight budgets cannot fit
    /// the full summary line alongside rigid context.
    #[must_use]
    pub fn render_compact(&self) -> String {
        format!(
            "ARCANA CHECKPOINT (cycle {}): {} folded.",
            self.cycle.max(1),
            self.folded_entries
        )
    }
}

/// Classification of an episodic (compactable) transcript entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EpisodicKind {
    /// Assistant reply text.
    Assistant,
    /// Model-emitted tool invocation arguments.
    ToolCall { name: String },
    /// Tool execution output (elided first before folding).
    ToolResult { name: String },
    /// Post-tool hook injected note.
    Injected,
    /// Deterministic checkpoint replacing older episodic entries.
    Checkpoint(CheckpointSummary),
}

/// An episodic context entry eligible for elision or checkpoint folding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodicEntry {
    /// Entry classification.
    pub kind: EpisodicKind,
    /// Payload text (empty for [`EpisodicKind::Checkpoint`], which renders from
    /// its structured summary).
    pub content: String,
}

impl EpisodicEntry {
    /// Construct an assistant episodic entry.
    #[must_use]
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            kind: EpisodicKind::Assistant,
            content: content.into(),
        }
    }

    /// Construct a tool-call episodic entry.
    #[must_use]
    pub fn tool_call(name: impl Into<String>, input: impl Into<String>) -> Self {
        Self {
            kind: EpisodicKind::ToolCall { name: name.into() },
            content: input.into(),
        }
    }

    /// Construct a tool-result episodic entry.
    #[must_use]
    pub fn tool_result(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            kind: EpisodicKind::ToolResult { name: name.into() },
            content: content.into(),
        }
    }

    /// Construct an injected episodic entry.
    #[must_use]
    pub fn injected(content: impl Into<String>) -> Self {
        Self {
            kind: EpisodicKind::Injected,
            content: content.into(),
        }
    }

    /// Construct a deterministic checkpoint episodic entry.
    #[must_use]
    pub fn checkpoint(summary: CheckpointSummary) -> Self {
        Self {
            kind: EpisodicKind::Checkpoint(summary),
            content: String::new(),
        }
    }

    /// Whether this entry is already a compacted checkpoint.
    #[must_use]
    pub const fn is_checkpoint(&self) -> bool {
        matches!(self.kind, EpisodicKind::Checkpoint(_))
    }

    fn matches_focus(&self, focus_terms: &[String]) -> bool {
        if focus_terms.is_empty() {
            return false;
        }
        let content_lower = self.content.to_ascii_lowercase();
        if focus_terms
            .iter()
            .any(|term| content_lower.contains(term.as_str()))
        {
            return true;
        }
        match &self.kind {
            EpisodicKind::ToolCall { name } | EpisodicKind::ToolResult { name } => {
                let name_lower = name.to_ascii_lowercase();
                focus_terms
                    .iter()
                    .any(|term| name_lower.contains(term.as_str()))
            }
            EpisodicKind::Assistant | EpisodicKind::Injected | EpisodicKind::Checkpoint(_) => false,
        }
    }
}

/// Unified transcript entry handled by [`compact_entries`] and
/// [`compute_context_breakdown`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompactionEntry {
    /// Verbatim rigid item.
    Rigid(RigidEntry),
    /// Compactable episodic item.
    Episodic(EpisodicEntry),
}

impl CompactionEntry {
    /// Convenience constructor for an unlabeled rigid entry.
    #[must_use]
    pub fn rigid(kind: RigidKind, content: impl Into<String>) -> Self {
        Self::Rigid(RigidEntry::new(kind, content))
    }

    /// Convenience constructor for a labeled rigid entry.
    #[must_use]
    pub fn rigid_labeled(
        kind: RigidKind,
        label: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self::Rigid(RigidEntry::with_label(kind, label, content))
    }

    /// Whether this entry is protected as rigid under `config`.
    #[must_use]
    pub fn is_rigid(&self, config: &AutoCompactConfig) -> bool {
        match self {
            Self::Rigid(entry) => config.protects_kind(entry.kind),
            Self::Episodic(_) => false,
        }
    }

    /// Serialize this entry deterministically with a trailing newline so
    /// per-entry UTF-16 unit counts sum exactly to [`serialize_entries`].
    #[must_use]
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Rigid(rigid) => {
                out.push('[');
                out.push_str(rigid.kind.label());
                if let Some(label) = &rigid.label {
                    out.push(':');
                    out.push_str(label);
                }
                out.push_str("] ");
                out.push_str(&rigid.content);
            }
            Self::Episodic(episodic) => match &episodic.kind {
                EpisodicKind::Assistant => {
                    out.push_str("[assistant] ");
                    out.push_str(&episodic.content);
                }
                EpisodicKind::ToolCall { name } => {
                    out.push_str("[tool_call] ");
                    out.push_str(name);
                    out.push(' ');
                    out.push_str(&episodic.content);
                }
                EpisodicKind::ToolResult { name } => {
                    out.push_str("[tool_result] ");
                    out.push_str(name);
                    out.push(' ');
                    out.push_str(&episodic.content);
                }
                EpisodicKind::Injected => {
                    out.push_str("[injected] ");
                    out.push_str(&episodic.content);
                }
                EpisodicKind::Checkpoint(summary) => {
                    out.push_str("[checkpoint] ");
                    if episodic.content.is_empty() {
                        out.push_str(&summary.render());
                    } else {
                        out.push_str(&episodic.content);
                    }
                }
            },
        }
        out.push('\n');
        out
    }

    /// Exact serialized length in UTF-16 code units.
    #[must_use]
    pub fn utf16_units(&self) -> usize {
        prompt_budget::utf16_units(&self.serialize())
    }
}

/// Serialize a slice of entries into a single transcript string.
#[must_use]
pub fn serialize_entries(entries: &[CompactionEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.serialize());
    }
    out
}

/// Total UTF-16 code units of `entries` when serialized.
#[must_use]
pub fn entries_utf16_units(entries: &[CompactionEntry]) -> usize {
    entries.iter().map(CompactionEntry::utf16_units).sum()
}

// ---------------------------------------------------------------------------
// AutoCompactConfig & fail-closed validation
// ---------------------------------------------------------------------------

/// Configuration error returned when compaction settings fail validation.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum CompactionConfigError {
    /// Threshold is non-finite (`NaN`, `inf`, `-inf`) or outside `(0.0, 1.0)`.
    #[error("invalid compaction threshold {value}: must be finite and strictly within (0.0, 1.0)")]
    InvalidThreshold { value: f64 },
    /// `ARCANA_COMPACT_THRESHOLD` could not be parsed as an `f64`.
    #[error(
        "invalid {ENV_COMPACT_THRESHOLD} value `{raw}`: expected a finite number in (0.0, 1.0)"
    )]
    InvalidThresholdFormat { raw: String },
    /// `ARCANA_AUTO_COMPACT` held an unrecognized boolean token.
    #[error(
        "invalid {ENV_AUTO_COMPACT} value `{raw}`: expected 0/1, true/false, yes/no, or on/off"
    )]
    InvalidAutoCompactFlag { raw: String },
    /// Environment variable contained non-UTF-8 bytes.
    #[error("environment variable {key} contains non-UTF-8 data")]
    NonUtf8EnvValue { key: &'static str },
}

/// Policy controlling automatic and manual context compaction.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoCompactConfig {
    /// Whether threshold-triggered automatic compaction is active.
    pub enabled: bool,
    /// Fraction of the UTF-16 budget at which auto-compaction triggers; must be
    /// finite and strictly within `(0.0, 1.0)`.
    pub threshold: f64,
    /// Rigid context categories protected verbatim during compaction.
    /// [`RigidKind::SystemContractHeader`] and [`RigidKind::TaskFraming`] are
    /// always protected even if omitted from this set.
    pub rigid_kinds: BTreeSet<RigidKind>,
    /// Number of newest non-checkpoint episodic entries kept unfolded on the
    /// primary pass whenever budget permits.
    pub keep_recent_entries: usize,
}

impl Default for AutoCompactConfig {
    fn default() -> Self {
        Self {
            enabled: DEFAULT_AUTO_COMPACT_ENABLED,
            threshold: DEFAULT_AUTO_COMPACT_THRESHOLD,
            rigid_kinds: RigidKind::all(),
            keep_recent_entries: KEEP_RECENT_ENTRIES,
        }
    }
}

impl AutoCompactConfig {
    /// Construct and validate an [`AutoCompactConfig`] with all rigid kinds
    /// protected by default.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError::InvalidThreshold`] when `threshold` is
    /// not finite or lies outside `(0.0, 1.0)`.
    pub fn new(enabled: bool, threshold: f64) -> Result<Self, CompactionConfigError> {
        validate_threshold(threshold)?;
        Ok(Self {
            enabled,
            threshold,
            rigid_kinds: RigidKind::all(),
            keep_recent_entries: KEEP_RECENT_ENTRIES,
        })
    }

    /// Validate an existing configuration instance.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError::InvalidThreshold`] when `self.threshold`
    /// is non-finite or outside `(0.0, 1.0)`.
    pub fn validate(&self) -> Result<(), CompactionConfigError> {
        validate_threshold(self.threshold)
    }

    /// Override the configurable set of rigid context categories. Mandatory
    /// immutable categories (`SystemContractHeader`, `TaskFraming`) remain
    /// protected regardless of what is passed here.
    #[must_use]
    pub fn with_rigid_kinds(mut self, kinds: impl IntoIterator<Item = RigidKind>) -> Self {
        self.rigid_kinds = kinds.into_iter().collect();
        self
    }

    /// Override how many recent episodic entries are kept out of the checkpoint
    /// on the primary pass.
    #[must_use]
    pub const fn with_keep_recent_entries(mut self, keep_recent_entries: usize) -> Self {
        self.keep_recent_entries = keep_recent_entries;
        self
    }

    /// Load compaction policy from the process environment
    /// (`ARCANA_AUTO_COMPACT`, `ARCANA_COMPACT_THRESHOLD`).
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on non-UTF-8 values, unrecognized
    /// boolean flags, unparseable thresholds, or thresholds outside `(0.0, 1.0)`.
    pub fn from_env() -> Result<Self, CompactionConfigError> {
        let (enabled_raw, threshold_raw) = read_process_env_pair()?;
        Self::from_env_values(enabled_raw.as_deref(), threshold_raw.as_deref())
    }

    /// Load compaction policy from the process environment only when at least
    /// one of `ARCANA_AUTO_COMPACT` or `ARCANA_COMPACT_THRESHOLD` is set to a
    /// non-empty value.
    ///
    /// Returns `Ok(None)` when both variables are absent or whitespace-only so
    /// callers can preserve legacy pre-compaction-policy behaviour byte for
    /// byte when neither variable is configured.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on non-UTF-8 values, unrecognized
    /// boolean flags, unparseable thresholds, or thresholds outside `(0.0, 1.0)`.
    pub fn from_env_if_configured() -> Result<Option<Self>, CompactionConfigError> {
        let (enabled_raw, threshold_raw) = read_process_env_pair()?;
        Self::from_env_values_if_configured(enabled_raw.as_deref(), threshold_raw.as_deref())
    }

    /// Load compaction policy from an injectable [`EnvSeam`] for deterministic
    /// offline testing.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on non-UTF-8 values, unrecognized
    /// boolean flags, unparseable thresholds, or thresholds outside `(0.0, 1.0)`.
    pub fn from_env_seam(env: &dyn EnvSeam) -> Result<Self, CompactionConfigError> {
        let enabled_raw = read_seam_utf8(env, ENV_AUTO_COMPACT)?;
        let threshold_raw = read_seam_utf8(env, ENV_COMPACT_THRESHOLD)?;
        Self::from_env_values(enabled_raw.as_deref(), threshold_raw.as_deref())
    }

    /// Load compaction policy from an injectable [`EnvSeam`] only when at least
    /// one of `ARCANA_AUTO_COMPACT` or `ARCANA_COMPACT_THRESHOLD` is set to a
    /// non-empty value.
    ///
    /// Returns `Ok(None)` when both variables are absent or whitespace-only.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on non-UTF-8 values, unrecognized
    /// boolean flags, unparseable thresholds, or thresholds outside `(0.0, 1.0)`.
    pub fn from_env_seam_if_configured(
        env: &dyn EnvSeam,
    ) -> Result<Option<Self>, CompactionConfigError> {
        let enabled_raw = read_seam_utf8(env, ENV_AUTO_COMPACT)?;
        let threshold_raw = read_seam_utf8(env, ENV_COMPACT_THRESHOLD)?;
        Self::from_env_values_if_configured(enabled_raw.as_deref(), threshold_raw.as_deref())
    }

    /// Parse and validate compaction policy from raw optional environment
    /// strings, returning `Ok(None)` when both inputs are absent or blank.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on invalid flags or thresholds.
    pub fn from_env_values_if_configured(
        enabled_raw: Option<&str>,
        threshold_raw: Option<&str>,
    ) -> Result<Option<Self>, CompactionConfigError> {
        let has_enabled = enabled_raw.is_some_and(|s| !s.trim().is_empty());
        let has_threshold = threshold_raw.is_some_and(|s| !s.trim().is_empty());
        if !has_enabled && !has_threshold {
            return Ok(None);
        }
        Self::from_env_values(enabled_raw, threshold_raw).map(Some)
    }

    /// Parse and validate compaction policy from raw optional environment
    /// strings.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] on invalid flags or thresholds.
    pub fn from_env_values(
        enabled_raw: Option<&str>,
        threshold_raw: Option<&str>,
    ) -> Result<Self, CompactionConfigError> {
        let enabled = match enabled_raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => DEFAULT_AUTO_COMPACT_ENABLED,
            Some(raw) => parse_bool_flag(raw)?,
        };
        let threshold = match threshold_raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => DEFAULT_AUTO_COMPACT_THRESHOLD,
            Some(raw) => {
                let parsed = raw.parse::<f64>().map_err(|_| {
                    CompactionConfigError::InvalidThresholdFormat {
                        raw: raw.to_owned(),
                    }
                })?;
                validate_threshold(parsed)?;
                parsed
            }
        };
        Self::new(enabled, threshold)
    }

    /// Compute the trigger threshold in UTF-16 code units for `budget_utf16`.
    #[must_use]
    pub fn trigger_units(&self, budget_utf16: usize) -> usize {
        if budget_utf16 == 0 {
            return 0;
        }
        scaled_units(budget_utf16, self.threshold).clamp(1, budget_utf16)
    }

    /// Return `true` when automatic compaction is enabled and `current_units`
    /// has reached or crossed the configured trigger threshold.
    #[must_use]
    pub fn should_auto_compact(&self, current_units: usize, budget_utf16: usize) -> bool {
        self.enabled && budget_utf16 > 0 && current_units >= self.trigger_units(budget_utf16)
    }

    /// Return `true` when `kind` must be preserved verbatim during compaction.
    #[must_use]
    pub fn protects_kind(&self, kind: RigidKind) -> bool {
        kind.is_mandatory_immutable() || self.rigid_kinds.contains(&kind)
    }
}

fn read_process_env_pair() -> Result<(Option<String>, Option<String>), CompactionConfigError> {
    let enabled_raw = match std::env::var("ARCANA_AUTO_COMPACT") {
        Ok(val) => Some(val),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CompactionConfigError::NonUtf8EnvValue {
                key: ENV_AUTO_COMPACT,
            });
        }
    };
    let threshold_raw = match std::env::var("ARCANA_COMPACT_THRESHOLD") {
        Ok(val) => Some(val),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CompactionConfigError::NonUtf8EnvValue {
                key: ENV_COMPACT_THRESHOLD,
            });
        }
    };
    Ok((enabled_raw, threshold_raw))
}

fn read_seam_utf8(
    env: &dyn EnvSeam,
    key: &'static str,
) -> Result<Option<String>, CompactionConfigError> {
    let Some(raw) = env.get_os(key) else {
        return Ok(None);
    };
    raw.into_string()
        .map(Some)
        .map_err(|_| CompactionConfigError::NonUtf8EnvValue { key })
}

fn validate_threshold(value: f64) -> Result<(), CompactionConfigError> {
    if !value.is_finite() || value <= 0.0 || value >= 1.0 {
        return Err(CompactionConfigError::InvalidThreshold { value });
    }
    Ok(())
}

fn parse_bool_flag(raw: &str) -> Result<bool, CompactionConfigError> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(CompactionConfigError::InvalidAutoCompactFlag {
            raw: raw.to_owned(),
        }),
    }
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn scaled_units(budget: usize, ratio: f64) -> usize {
    if !ratio.is_finite() || ratio <= 0.0 {
        return 0;
    }
    ((budget as f64) * ratio).floor() as usize
}

#[allow(clippy::cast_precision_loss)]
fn percent_usize(part: usize, total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((part as f64) / (total as f64)) * 100.0
}

#[allow(clippy::cast_precision_loss)]
fn percent_u64(part: usize, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((part as f64) / (total as f64)) * 100.0
}

// ---------------------------------------------------------------------------
// Deterministic compaction engine
// ---------------------------------------------------------------------------

/// Trigger mode for [`compact_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionMode<'a> {
    /// Automatic threshold-gated compaction (honors `config.enabled`).
    Auto,
    /// Explicit operator-triggered compaction (bypasses `config.enabled`) with
    /// an optional focus directive.
    Manual { focus: Option<&'a str> },
}

/// Non-error outcome classification of [`compact_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompactionStatus {
    /// Compaction mutated one or more episodic entries.
    Compacted,
    /// Automatic compaction was skipped because `config.enabled == false`.
    SkippedDisabled,
    /// Automatic compaction was skipped because usage was below the trigger
    /// threshold.
    SkippedBelowThreshold,
    /// Manual compaction ran but no foldable episodic entries were eligible.
    NoChange,
}

/// One plain sentence telling the user what they can do when rigid context
/// alone exceeds the compaction target.
const RIGID_OVER_BUDGET_GUIDANCE: &str = "Compaction was refused because rigid context exceeds \
the target budget; unpin or shorten non-essential rigid items, raise the context budget, or \
start a new session.";

/// One plain sentence telling the user what they can do when the remaining
/// transcript still exceeds the hard budget after compaction.
const IRREDUCIBLE_OVER_BUDGET_GUIDANCE: &str = "Compaction was refused because the remaining \
context still exceeds the budget; shorten the prompt, raise the context budget, or start a new \
session.";

/// One plain sentence telling the user what they can do when compaction
/// settings fail validation.
const INVALID_COMPACTION_CONFIG_GUIDANCE: &str = "Compaction was refused because the compaction \
configuration is invalid; set ARCANA_COMPACT_THRESHOLD between 0 and 1 and ARCANA_AUTO_COMPACT \
to 0 or 1.";

/// Fail-closed errors from [`compact_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompactionError {
    /// Rigid context alone exceeds `compaction_target(budget)`. Compaction
    /// refuses to drop or summarize rigid items.
    #[error(
        "RIGID_OVER_BUDGET ({rigid_units}/{compaction_target} UTF-16 units of {budget_utf16}): \
{RIGID_OVER_BUDGET_GUIDANCE}"
    )]
    RigidOverBudget {
        rigid_units: usize,
        compaction_target: usize,
        budget_utf16: usize,
    },
    /// Even after folding all episodic entries, the transcript still exceeds
    /// the hard UTF-16 budget.
    #[error(
        "IRREDUCIBLE_OVER_BUDGET ({units_after}/{budget_utf16} UTF-16 units): \
{IRREDUCIBLE_OVER_BUDGET_GUIDANCE}"
    )]
    IrreducibleOverBudget {
        units_after: usize,
        budget_utf16: usize,
    },
    /// Compaction was invoked with an invalid [`AutoCompactConfig`].
    #[error("INVALID_COMPACTION_CONFIG ({0}): {INVALID_COMPACTION_CONFIG_GUIDANCE}")]
    InvalidConfig(String),
}

impl CompactionError {
    /// Stable machine error code suitable for audit logs and operator messages.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::RigidOverBudget { .. } => "RIGID_OVER_BUDGET",
            Self::IrreducibleOverBudget { .. } => "IRREDUCIBLE_OVER_BUDGET",
            Self::InvalidConfig(_) => "INVALID_COMPACTION_CONFIG",
        }
    }

    /// One plain sentence stating what the user can do after a refused
    /// compaction.
    #[must_use]
    pub const fn user_guidance(&self) -> &'static str {
        match self {
            Self::RigidOverBudget { .. } => RIGID_OVER_BUDGET_GUIDANCE,
            Self::IrreducibleOverBudget { .. } => IRREDUCIBLE_OVER_BUDGET_GUIDANCE,
            Self::InvalidConfig(_) => INVALID_COMPACTION_CONFIG_GUIDANCE,
        }
    }
}

/// Structured report emitted by [`compact_entries`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionOutcome {
    /// Whether compaction mutated entries, skipped, or found nothing to fold.
    pub status: CompactionStatus,
    /// Serialized UTF-16 code units before compaction.
    pub units_before: usize,
    /// Serialized UTF-16 code units after compaction.
    pub units_after: usize,
    /// Serialized UTF-16 code units occupied by rigid entries (constant across
    /// compaction).
    pub rigid_units: usize,
    /// Episodic UTF-16 code units before compaction.
    pub episodic_units_before: usize,
    /// Episodic UTF-16 code units after compaction.
    pub episodic_units_after: usize,
    /// Effective UTF-16 budget (clamped to [`MC_FIELD_MAX_UTF16_UNITS`]).
    pub budget_utf16: usize,
    /// Target UTF-16 size (`prompt_budget::compaction_target`).
    pub compaction_target: usize,
    /// Lower band floor (`prompt_budget::compaction_floor`).
    pub compaction_floor: usize,
    /// Episodic tool results shortened in place.
    pub elided_results: usize,
    /// Oversized non-tool-result episodic entries shortened in place.
    pub bounded_entries: usize,
    /// Episodic entries folded into the checkpoint.
    pub folded_entries: usize,
    /// Resulting checkpoint summary, when folding produced or updated one.
    pub checkpoint: Option<CheckpointSummary>,
}

impl CompactionOutcome {
    /// Single-line operator summary of this compaction pass.
    #[must_use]
    pub fn summary_line(&self) -> String {
        match self.status {
            CompactionStatus::Compacted => format!(
                "arcana: compacted transcript ({} -> {} UTF-16 units; rigid={}, target={}, \
budget={}; {} tool result(s) elided, {} oversized entr(ies) bounded, {} folded)",
                self.units_before,
                self.units_after,
                self.rigid_units,
                self.compaction_target,
                self.budget_utf16,
                self.elided_results,
                self.bounded_entries,
                self.folded_entries,
            ),
            CompactionStatus::SkippedDisabled => {
                "arcana: auto-compaction skipped (disabled by configuration)".to_owned()
            }
            CompactionStatus::SkippedBelowThreshold => format!(
                "arcana: auto-compaction skipped ({} UTF-16 units below trigger for budget {})",
                self.units_before, self.budget_utf16
            ),
            CompactionStatus::NoChange => format!(
                "arcana: compaction made no changes ({} UTF-16 units; rigid={})",
                self.units_after, self.rigid_units
            ),
        }
    }
}

/// Deterministically compact episodic entries in `entries` while keeping every
/// protected rigid entry byte-identical.
///
/// # Guarantees
///
/// - Validates `config` up front; invalid thresholds fail closed.
/// - Clamps `budget_utf16` to [`MC_FIELD_MAX_UTF16_UNITS`].
/// - Computes rigid context size before any mutation; if `rigid_units` exceeds
///   `prompt_budget::compaction_target(effective_budget)`, fails closed with
///   [`CompactionError::RigidOverBudget`] (`RIGID_OVER_BUDGET`) and leaves
///   `entries` untouched.
/// - Never alters, trims, reorders, or drops any rigid entry (including
///   `SystemContractHeader` and `TaskFraming`).
/// - Lands compacted transcripts within `[compaction_floor, compaction_target]`
///   whenever episodic material permits, and strictly within
///   `MC_FIELD_MAX_UTF16_UNITS`.
///
/// # Errors
///
/// Returns [`CompactionError::InvalidConfig`],
/// [`CompactionError::RigidOverBudget`], or
/// [`CompactionError::IrreducibleOverBudget`].
pub fn compact_entries(
    entries: &mut Vec<CompactionEntry>,
    budget_utf16: usize,
    config: &AutoCompactConfig,
    mode: CompactionMode<'_>,
) -> Result<CompactionOutcome, CompactionError> {
    if let Err(err) = config.validate() {
        return Err(CompactionError::InvalidConfig(err.to_string()));
    }

    let effective_budget = budget_utf16.min(MC_FIELD_MAX_UTF16_UNITS);
    let target = prompt_budget::compaction_target(effective_budget);
    let floor = prompt_budget::compaction_floor(effective_budget);

    let units_before = entries_utf16_units(entries);
    let (rigid_units, rigid_count) = measure_rigid(entries, config);
    let episodic_units_before = units_before.saturating_sub(rigid_units);

    let mut outcome = CompactionOutcome {
        status: CompactionStatus::NoChange,
        units_before,
        units_after: units_before,
        rigid_units,
        episodic_units_before,
        episodic_units_after: episodic_units_before,
        budget_utf16: effective_budget,
        compaction_target: target,
        compaction_floor: floor,
        elided_results: 0,
        bounded_entries: 0,
        folded_entries: 0,
        checkpoint: None,
    };

    let focus_opt = match mode {
        CompactionMode::Auto => {
            if !config.enabled {
                outcome.status = CompactionStatus::SkippedDisabled;
                return Ok(outcome);
            }
            None
        }
        CompactionMode::Manual { focus } => sanitize_focus(focus),
    };

    // Fail closed BEFORE mutating entries (and before threshold skipping in
    // Auto mode) whenever rigid context alone exceeds compaction_target.
    if rigid_units > target {
        return Err(CompactionError::RigidOverBudget {
            rigid_units,
            compaction_target: target,
            budget_utf16: effective_budget,
        });
    }

    if matches!(mode, CompactionMode::Auto)
        && !config.should_auto_compact(units_before, effective_budget)
        && units_before <= effective_budget
    {
        outcome.status = CompactionStatus::SkippedBelowThreshold;
        return Ok(outcome);
    }

    let focus_terms = parse_focus_terms(focus_opt.as_deref());
    let mut elided_indices: Vec<usize> = Vec::new();

    if outcome.units_after > target {
        bound_oversized_episodic(entries, config, &mut outcome, &mut elided_indices);
        elide_episodic_tool_results(
            entries,
            config,
            &focus_terms,
            &mut outcome,
            &mut elided_indices,
        );
        outcome.elided_results = elided_indices.len();
        fold_episodic_for_budget(
            entries,
            config,
            &focus_terms,
            focus_opt.as_deref(),
            rigid_count,
            &mut outcome,
        );
    }

    // Explicit `/compact [focus]` folds non-recent episodic entries even when
    // already at or under target (prioritizing non-matching entries when focus
    // is given) so manual compaction produces a deterministic checkpoint.
    if matches!(mode, CompactionMode::Manual { .. }) && outcome.folded_entries == 0 {
        fold_manual_episodic(
            entries,
            config,
            &focus_terms,
            focus_opt.as_deref(),
            rigid_count,
            &mut outcome,
        );
    }

    // Tight-budget safeguard: if the full checkpoint prose alone pushed us over
    // the hard budget, switch to the compact checkpoint rendering.
    if outcome.units_after > effective_budget {
        compact_checkpoint_rendering(entries, &mut outcome);
    }

    if outcome.units_after > effective_budget || outcome.units_after > MC_FIELD_MAX_UTF16_UNITS {
        return Err(CompactionError::IrreducibleOverBudget {
            units_after: outcome.units_after,
            budget_utf16: effective_budget,
        });
    }

    outcome.episodic_units_after = outcome.units_after.saturating_sub(rigid_units);
    outcome.checkpoint = extract_checkpoint(entries);
    let actions = outcome.elided_results + outcome.bounded_entries + outcome.folded_entries;
    outcome.status = if actions > 0 {
        CompactionStatus::Compacted
    } else {
        CompactionStatus::NoChange
    };
    Ok(outcome)
}

fn measure_rigid(entries: &[CompactionEntry], config: &AutoCompactConfig) -> (usize, usize) {
    let mut units = 0usize;
    let mut count = 0usize;
    for entry in entries {
        if entry.is_rigid(config) {
            units = units.saturating_add(entry.utf16_units());
            count = count.saturating_add(1);
        }
    }
    (units, count)
}

fn sanitize_focus(focus: Option<&str>) -> Option<String> {
    let trimmed = focus?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let single_line: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let bounded = prompt_budget::prefix_within(&single_line, MAX_FOCUS_UTF16_UNITS);
    if bounded.is_empty() {
        None
    } else {
        Some(bounded.to_owned())
    }
}

fn parse_focus_terms(focus: Option<&str>) -> Vec<String> {
    focus.map_or_else(Vec::new, |text| {
        text.split_whitespace()
            .map(str::to_ascii_lowercase)
            .filter(|t| !t.is_empty())
            .collect()
    })
}

fn shrink_to(entry_units: usize, excess: usize, hard_floor: usize) -> usize {
    entry_units
        .saturating_sub(excess)
        .max(hard_floor)
        .max(MIN_ELISION_BUDGET)
}

fn bound_oversized_episodic(
    entries: &mut [CompactionEntry],
    config: &AutoCompactConfig,
    outcome: &mut CompactionOutcome,
    elided: &mut Vec<usize>,
) {
    let ceiling = prompt_budget::entry_ceiling(outcome.budget_utf16);
    for idx in 0..entries.len() {
        if outcome.units_after <= outcome.compaction_target {
            return;
        }
        if entries[idx].is_rigid(config) {
            continue;
        }
        let serialized_units = entries[idx].utf16_units();
        if serialized_units <= ceiling {
            continue;
        }
        let (content_ref, is_tool_result) = match &mut entries[idx] {
            CompactionEntry::Episodic(episodic) => {
                if episodic.is_checkpoint() {
                    continue;
                }
                (
                    &mut episodic.content,
                    matches!(episodic.kind, EpisodicKind::ToolResult { .. }),
                )
            }
            // Only reachable when a caller customized `with_rigid_kinds` to omit
            // this non-mandatory kind, matching `measure_rigid` and
            // `collect_section_buffers`.
            CompactionEntry::Rigid(rigid) => (&mut rigid.content, false),
        };
        let content_units = prompt_budget::utf16_units(content_ref);
        let overhead = serialized_units.saturating_sub(content_units);
        let content_ceiling = ceiling.saturating_sub(overhead).max(MIN_ELISION_BUDGET);
        let excess = outcome
            .units_after
            .saturating_sub(outcome.compaction_target);
        let keep = shrink_to(content_units, excess, content_ceiling);
        if keep >= content_units {
            continue;
        }
        *content_ref = prompt_budget::elide_middle(content_ref, keep, None);
        if is_tool_result {
            elided.push(idx);
        } else {
            outcome.bounded_entries = outcome.bounded_entries.saturating_add(1);
        }
        outcome.units_after = entries_utf16_units(entries);
    }
}

fn elide_episodic_tool_results(
    entries: &mut [CompactionEntry],
    config: &AutoCompactConfig,
    focus_terms: &[String],
    outcome: &mut CompactionOutcome,
    elided: &mut Vec<usize>,
) {
    let hard_floor = outcome.budget_utf16 / 64;
    // Order: non-focus-matching tool results first (oldest to newest), then
    // focus-matching tool results (oldest to newest).
    let mut non_matching = Vec::new();
    let mut matching = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.is_rigid(config) {
            continue;
        }
        if let CompactionEntry::Episodic(ep) = entry {
            if matches!(ep.kind, EpisodicKind::ToolResult { .. }) {
                if ep.matches_focus(focus_terms) {
                    matching.push(idx);
                } else {
                    non_matching.push(idx);
                }
            }
        }
    }

    for idx in non_matching.into_iter().chain(matching) {
        if outcome.units_after <= outcome.compaction_target {
            return;
        }
        let excess = outcome
            .units_after
            .saturating_sub(outcome.compaction_target);
        let CompactionEntry::Episodic(ep) = &mut entries[idx] else {
            continue;
        };
        let content_units = prompt_budget::utf16_units(&ep.content);
        let keep = shrink_to(content_units, excess, hard_floor);
        if keep >= content_units {
            continue;
        }
        ep.content = prompt_budget::elide_middle(&ep.content, keep, None);
        if !elided.contains(&idx) {
            elided.push(idx);
        }
        outcome.units_after = entries_utf16_units(entries);
    }
}

fn fold_episodic_for_budget(
    entries: &mut Vec<CompactionEntry>,
    config: &AutoCompactConfig,
    focus_terms: &[String],
    focus: Option<&str>,
    rigid_count: usize,
    outcome: &mut CompactionOutcome,
) {
    let passes = [
        (outcome.compaction_target, config.keep_recent_entries),
        (outcome.budget_utf16, 1),
        (outcome.budget_utf16, 0),
    ];
    let mut cycle_bumped = false;

    for (limit, keep_recent) in passes {
        while outcome.units_after > limit {
            let Some(victim_idx) =
                select_fold_candidate(entries, config, focus_terms, keep_recent, false)
            else {
                break;
            };
            fold_single_entry(
                entries,
                victim_idx,
                focus,
                rigid_count,
                &mut cycle_bumped,
                outcome,
            );
        }
    }
}

fn fold_manual_episodic(
    entries: &mut Vec<CompactionEntry>,
    config: &AutoCompactConfig,
    focus_terms: &[String],
    focus: Option<&str>,
    rigid_count: usize,
    outcome: &mut CompactionOutcome,
) {
    let mut cycle_bumped = false;
    let only_non_matching = !focus_terms.is_empty()
        && select_fold_candidate(
            entries,
            config,
            focus_terms,
            config.keep_recent_entries,
            true,
        )
        .is_some();

    while let Some(victim_idx) = select_fold_candidate(
        entries,
        config,
        focus_terms,
        config.keep_recent_entries,
        only_non_matching,
    ) {
        fold_single_entry(
            entries,
            victim_idx,
            focus,
            rigid_count,
            &mut cycle_bumped,
            outcome,
        );
    }
}

fn entry_matches_focus(entry: &CompactionEntry, focus_terms: &[String]) -> bool {
    match entry {
        CompactionEntry::Episodic(ep) => ep.matches_focus(focus_terms),
        CompactionEntry::Rigid(rigid) => {
            if focus_terms.is_empty() {
                return false;
            }
            let content_lower = rigid.content.to_ascii_lowercase();
            if focus_terms
                .iter()
                .any(|term| content_lower.contains(term.as_str()))
            {
                return true;
            }
            rigid.label.as_deref().is_some_and(|label| {
                let label_lower = label.to_ascii_lowercase();
                focus_terms
                    .iter()
                    .any(|term| label_lower.contains(term.as_str()))
            })
        }
    }
}

/// Select the next foldable non-checkpoint entry, leaving the newest
/// `keep_recent` non-checkpoint compactable entries intact and prioritizing
/// entries that do not match `focus_terms`.
fn select_fold_candidate(
    entries: &[CompactionEntry],
    config: &AutoCompactConfig,
    focus_terms: &[String],
    keep_recent: usize,
    only_non_matching: bool,
) -> Option<usize> {
    let non_checkpoint_episodic: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, entry)| {
            if entry.is_rigid(config) {
                return None;
            }
            match entry {
                CompactionEntry::Episodic(ep) if ep.is_checkpoint() => None,
                CompactionEntry::Episodic(_) | CompactionEntry::Rigid(_) => Some(idx),
            }
        })
        .collect();

    if non_checkpoint_episodic.len() <= keep_recent {
        return None;
    }

    let eligible_count = non_checkpoint_episodic.len() - keep_recent;
    let eligible = &non_checkpoint_episodic[..eligible_count];

    if !focus_terms.is_empty() {
        if let Some(&idx) = eligible
            .iter()
            .find(|&&i| !entry_matches_focus(&entries[i], focus_terms))
        {
            return Some(idx);
        }
        if only_non_matching {
            return None;
        }
    }

    eligible.first().copied()
}

fn find_checkpoint_index(entries: &[CompactionEntry]) -> Option<usize> {
    entries.iter().position(|entry| {
        matches!(
            entry,
            CompactionEntry::Episodic(ep) if ep.is_checkpoint()
        )
    })
}

fn fold_single_entry(
    entries: &mut Vec<CompactionEntry>,
    victim_idx: usize,
    focus: Option<&str>,
    rigid_count: usize,
    cycle_bumped: &mut bool,
    outcome: &mut CompactionOutcome,
) {
    let victim_units = entries[victim_idx].utf16_units();
    if let Some(cp_idx) = find_checkpoint_index(entries) {
        let removed = entries.remove(victim_idx);
        let adjusted_cp_idx = if victim_idx < cp_idx {
            cp_idx - 1
        } else {
            cp_idx
        };
        if let CompactionEntry::Episodic(EpisodicEntry {
            kind: EpisodicKind::Checkpoint(summary),
            content,
        }) = &mut entries[adjusted_cp_idx]
        {
            if !*cycle_bumped {
                summary.cycle = summary.cycle.saturating_add(1);
                *cycle_bumped = true;
            }
            summary.preserved_rigid_count = rigid_count;
            if let Some(f) = focus {
                summary.focus = Some(f.to_owned());
            }
            match removed {
                CompactionEntry::Episodic(victim_ep) => summary.absorb(&victim_ep, victim_units),
                CompactionEntry::Rigid(_) => summary.absorb_unprotected_rigid(victim_units),
            }
            content.clear();
        }
    } else {
        let removed = entries.remove(victim_idx);
        let mut summary = CheckpointSummary {
            cycle: 1,
            preserved_rigid_count: rigid_count,
            focus: focus.map(str::to_owned),
            ..CheckpointSummary::default()
        };
        match removed {
            CompactionEntry::Episodic(victim_ep) => summary.absorb(&victim_ep, victim_units),
            CompactionEntry::Rigid(_) => summary.absorb_unprotected_rigid(victim_units),
        }
        *cycle_bumped = true;
        entries.insert(
            victim_idx,
            CompactionEntry::Episodic(EpisodicEntry::checkpoint(summary)),
        );
    }

    outcome.folded_entries = outcome.folded_entries.saturating_add(1);
    outcome.units_after = entries_utf16_units(entries);
}

fn compact_checkpoint_rendering(entries: &mut [CompactionEntry], outcome: &mut CompactionOutcome) {
    for entry in entries.iter_mut() {
        if let CompactionEntry::Episodic(EpisodicEntry {
            kind: EpisodicKind::Checkpoint(summary),
            content,
        }) = entry
        {
            *content = summary.render_compact();
        }
    }
    outcome.units_after = entries_utf16_units(entries);
}

fn extract_checkpoint(entries: &[CompactionEntry]) -> Option<CheckpointSummary> {
    entries.iter().find_map(|entry| match entry {
        CompactionEntry::Episodic(EpisodicEntry {
            kind: EpisodicKind::Checkpoint(summary),
            ..
        }) => Some(summary.clone()),
        _ => None,
    })
}

// ---------------------------------------------------------------------------
// ContextBreakdown & TokenCount (explicit NOT_MEASURED fallback)
// ---------------------------------------------------------------------------

/// Measured token count or explicit `NotMeasured` when no tokenizer is
/// available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenCount {
    /// Exact token count produced by a real tokenizer.
    Measured(usize),
    /// No tokenizer was available; reported explicitly as `NOT_MEASURED`.
    NotMeasured,
}

impl TokenCount {
    /// True when an exact token count was measured.
    #[must_use]
    pub const fn is_measured(self) -> bool {
        matches!(self, Self::Measured(_))
    }

    /// Return the measured count, or `None` when unmeasured.
    #[must_use]
    pub const fn measured(self) -> Option<usize> {
        match self {
            Self::Measured(n) => Some(n),
            Self::NotMeasured => None,
        }
    }

    /// Render the count as digits or the literal `"NOT_MEASURED"`.
    #[must_use]
    pub fn display_value(self) -> String {
        match self {
            Self::Measured(n) => n.to_string(),
            Self::NotMeasured => "NOT_MEASURED".to_owned(),
        }
    }

    /// Add two token counts; if either side is unmeasured, the sum stays
    /// [`Self::NotMeasured`].
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        match (self, other) {
            (Self::Measured(a), Self::Measured(b)) => Self::Measured(a.saturating_add(b)),
            _ => Self::NotMeasured,
        }
    }
}

/// Tokenizer selection for [`compute_context_breakdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenizerMode {
    /// Offline compile-time embedded `o200k_base` BPE tokenizer.
    #[default]
    EmbeddedO200k,
    /// Tokenizer unavailable; every token field reports
    /// [`TokenCount::NotMeasured`].
    Unavailable,
}

/// The six sections reported in [`ContextBreakdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextSectionKind {
    System,
    Instructions,
    Tools,
    PinnedFacts,
    Messages,
    RemainingHeadroom,
}

impl ContextSectionKind {
    /// Canonical lowercase section name used in tabular output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Instructions => "instructions",
            Self::Tools => "tools",
            Self::PinnedFacts => "pinned_facts",
            Self::Messages => "messages",
            Self::RemainingHeadroom => "remaining_headroom",
        }
    }
}

/// Usage metrics for one section of [`ContextBreakdown`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SectionUsage {
    /// Section identifier.
    pub section: ContextSectionKind,
    /// Measured UTF-16 code units.
    pub utf16_units: usize,
    /// Measured token count, or [`TokenCount::NotMeasured`].
    pub tokens: TokenCount,
    /// Share of the configured UTF-16 request budget (`0.0..=100.0+`).
    pub percent_of_budget: f64,
    /// Share of the model's token context window, or `None` when tokens are
    /// [`TokenCount::NotMeasured`].
    pub percent_of_window: Option<f64>,
}

/// Input bundle for [`compute_context_breakdown`].
#[derive(Debug, Clone, Default)]
pub struct ContextBreakdownInput<'a> {
    /// Active model identifier (used to look up window size in the catalog).
    pub model: Option<&'a str>,
    /// Optional explicit UTF-16 budget override (clamped to
    /// [`MC_FIELD_MAX_UTF16_UNITS`]).
    pub budget_utf16: Option<usize>,
    /// System prompt text (excluding any `SystemContractHeader` entries already
    /// in `entries`).
    pub system_text: &'a str,
    /// Instructions / contracts text outside `entries`.
    pub instructions_text: &'a str,
    /// Rendered tool schema text.
    pub tools_text: &'a str,
    /// Ordered transcript entries (rigid + episodic).
    pub entries: &'a [CompactionEntry],
}

/// Structured 6-section context accounting with rigid vs episodic separation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContextBreakdown {
    /// Active model context-window metadata.
    pub model_window: ModelContextWindow,
    /// Effective UTF-16 wire budget (`<= MC_FIELD_MAX_UTF16_UNITS`).
    pub budget_utf16: usize,
    /// Compaction target (`prompt_budget::compaction_target`).
    pub compaction_target: usize,
    /// Compaction floor (`prompt_budget::compaction_floor`).
    pub compaction_floor: usize,
    /// System prompt & immutable contract header.
    pub system: SectionUsage,
    /// Instructions, contracts, invariants, and authority snapshots.
    pub instructions: SectionUsage,
    /// Rendered tool schemas.
    pub tools: SectionUsage,
    /// `PinnedFact`, `WorkMem`, `ConflictHold`, and acceptance/receipt refs.
    pub pinned_facts: SectionUsage,
    /// Task framing plus episodic turns and checkpoints.
    pub messages: SectionUsage,
    /// Remaining UTF-16 budget headroom (`budget_utf16.saturating_sub(used)`).
    pub remaining_headroom: SectionUsage,
    /// Sum of the five occupied sections in UTF-16 units.
    pub used_utf16_units: usize,
    /// Sum of all six sections in UTF-16 units (equals `budget_utf16` when not
    /// overflowing).
    pub total_accounted_utf16_units: usize,
    /// UTF-16 units exceeding `budget_utf16` (`0` when within budget).
    pub overflow_utf16_units: usize,
    /// UTF-16 units occupied by rigid context.
    pub rigid_utf16_units: usize,
    /// UTF-16 units occupied by episodic context.
    pub episodic_utf16_units: usize,
    /// Token count of rigid context (or [`TokenCount::NotMeasured`]).
    pub rigid_tokens: TokenCount,
    /// Token count of episodic context (or [`TokenCount::NotMeasured`]).
    pub episodic_tokens: TokenCount,
    /// Combined token count across all occupied sections.
    pub used_tokens: TokenCount,
    /// Percentage of the UTF-16 budget currently occupied.
    pub used_percent_of_budget: f64,
    /// Percentage of the model token window currently occupied, or `None` when
    /// tokens are [`TokenCount::NotMeasured`].
    pub used_percent_of_window: Option<f64>,
    /// True when rigid context alone exceeds `compaction_target` (compaction
    /// will fail closed with `RIGID_OVER_BUDGET`).
    pub rigid_over_target: bool,
}

impl ContextBreakdown {
    /// Borrow all six sections in canonical display order.
    #[must_use]
    pub const fn sections(&self) -> [&SectionUsage; 6] {
        [
            &self.system,
            &self.instructions,
            &self.tools,
            &self.pinned_facts,
            &self.messages,
            &self.remaining_headroom,
        ]
    }

    /// Exact sum of `utf16_units` across all six sections.
    #[must_use]
    pub const fn sections_utf16_sum(&self) -> usize {
        self.system.utf16_units
            + self.instructions.utf16_units
            + self.tools.utf16_units
            + self.pinned_facts.utf16_units
            + self.messages.utf16_units
            + self.remaining_headroom.utf16_units
    }

    /// Render a deterministic tabular summary suitable for CLI `/context`.
    #[must_use]
    pub fn render_table(&self, config: &AutoCompactConfig) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Context breakdown — model: {} (window: {} tokens, wire budget: {} UTF-16 units, \
target: {}, floor: {})",
            self.model_window.model_id,
            self.model_window.context_window_tokens,
            self.budget_utf16,
            self.compaction_target,
            self.compaction_floor,
        );
        let _ = writeln!(
            out,
            "Auto-compact: {} (threshold: {:.0}%, trigger: {} UTF-16 units)",
            if config.enabled {
                "enabled"
            } else {
                "disabled"
            },
            config.threshold * 100.0,
            config.trigger_units(self.budget_utf16),
        );
        let _ = writeln!(
            out,
            "{:<20} {:>12} {:>14} {:>10} {:>14}",
            "section", "utf16_units", "tokens", "%_budget", "%_window"
        );
        for sec in self.sections() {
            let pct_win = sec
                .percent_of_window
                .map_or_else(|| "NOT_MEASURED".to_owned(), |pct| format!("{pct:.2}%"));
            let _ = writeln!(
                out,
                "{:<20} {:>12} {:>14} {:>9.2}% {:>14}",
                sec.section.label(),
                sec.utf16_units,
                sec.tokens.display_value(),
                sec.percent_of_budget,
                pct_win,
            );
        }
        let used_pct_win = self
            .used_percent_of_window
            .map_or_else(|| "NOT_MEASURED".to_owned(), |pct| format!("{pct:.2}%"));
        let _ = writeln!(
            out,
            "Summary: used={} UTF-16 ({:.2}% budget), rigid={} UTF-16 (tokens={}), \
episodic={} UTF-16 (tokens={}), total_tokens={} ({} window)",
            self.used_utf16_units,
            self.used_percent_of_budget,
            self.rigid_utf16_units,
            self.rigid_tokens.display_value(),
            self.episodic_utf16_units,
            self.episodic_tokens.display_value(),
            self.used_tokens.display_value(),
            used_pct_win,
        );
        if self.rigid_over_target {
            let _ = writeln!(
                out,
                "Status: RIGID_OVER_BUDGET ({} rigid UTF-16 units > compaction target {}). \
{RIGID_OVER_BUDGET_GUIDANCE}",
                self.rigid_utf16_units, self.compaction_target,
            );
        }
        out
    }
}

/// Compute a 6-section [`ContextBreakdown`] using the selected
/// [`TokenizerMode`].
#[must_use]
pub fn compute_context_breakdown(
    input: &ContextBreakdownInput<'_>,
    config: &AutoCompactConfig,
    tokenizer: TokenizerMode,
) -> ContextBreakdown {
    match tokenizer {
        TokenizerMode::EmbeddedO200k => {
            compute_context_breakdown_with(input, config, |text| Some(count_tokens(text)))
        }
        TokenizerMode::Unavailable => compute_context_breakdown_with(input, config, |_| None),
    }
}

struct SectionBuffers {
    system: String,
    instructions: String,
    tools: String,
    pinned: String,
    messages_rigid: String,
    messages_episodic: String,
}

fn collect_section_buffers(
    input: &ContextBreakdownInput<'_>,
    config: &AutoCompactConfig,
) -> SectionBuffers {
    let mut bufs = SectionBuffers {
        system: input.system_text.to_owned(),
        instructions: input.instructions_text.to_owned(),
        tools: input.tools_text.to_owned(),
        pinned: String::new(),
        messages_rigid: String::new(),
        messages_episodic: String::new(),
    };

    for entry in input.entries {
        let rendered = entry.serialize();
        match entry {
            CompactionEntry::Rigid(rigid) => {
                if !config.protects_kind(rigid.kind) {
                    bufs.messages_episodic.push_str(&rendered);
                    continue;
                }
                match rigid.kind {
                    RigidKind::SystemContractHeader => bufs.system.push_str(&rendered),
                    RigidKind::Contract | RigidKind::Invariant | RigidKind::AuthoritySnapshot => {
                        bufs.instructions.push_str(&rendered);
                    }
                    RigidKind::PinnedFact
                    | RigidKind::WorkMem
                    | RigidKind::ConflictHold
                    | RigidKind::AcceptanceReceiptRef => bufs.pinned.push_str(&rendered),
                    RigidKind::TaskFraming => bufs.messages_rigid.push_str(&rendered),
                }
            }
            CompactionEntry::Episodic(_) => bufs.messages_episodic.push_str(&rendered),
        }
    }

    bufs
}

/// Compute a 6-section [`ContextBreakdown`] with a caller-supplied token
/// counter. Returning `None` from `measure_tokens` yields
/// [`TokenCount::NotMeasured`] rather than fabricating an estimate.
#[must_use]
pub fn compute_context_breakdown_with<F>(
    input: &ContextBreakdownInput<'_>,
    config: &AutoCompactConfig,
    measure_tokens: F,
) -> ContextBreakdown
where
    F: Fn(&str) -> Option<usize>,
{
    let model_window = lookup_model_window(input.model);
    let budget_utf16 = model_window.effective_utf16_budget(input.budget_utf16);
    let target = prompt_budget::compaction_target(budget_utf16);
    let floor = prompt_budget::compaction_floor(budget_utf16);
    let bufs = collect_section_buffers(input, config);

    let count = |text: &str| -> TokenCount {
        measure_tokens(text).map_or(TokenCount::NotMeasured, TokenCount::Measured)
    };

    let system_utf16 = prompt_budget::utf16_units(&bufs.system);
    let instructions_utf16 = prompt_budget::utf16_units(&bufs.instructions);
    let tools_utf16 = prompt_budget::utf16_units(&bufs.tools);
    let pinned_utf16 = prompt_budget::utf16_units(&bufs.pinned);
    let messages_rigid_utf16 = prompt_budget::utf16_units(&bufs.messages_rigid);
    let messages_episodic_utf16 = prompt_budget::utf16_units(&bufs.messages_episodic);
    let messages_utf16 = messages_rigid_utf16.saturating_add(messages_episodic_utf16);

    let system_tokens = count(&bufs.system);
    let instructions_tokens = count(&bufs.instructions);
    let tools_tokens = count(&bufs.tools);
    let pinned_tokens = count(&bufs.pinned);
    let messages_rigid_tokens = count(&bufs.messages_rigid);
    let messages_episodic_tokens = count(&bufs.messages_episodic);
    let messages_tokens = messages_rigid_tokens.saturating_add(messages_episodic_tokens);

    let rigid_utf16_units = system_utf16
        .saturating_add(instructions_utf16)
        .saturating_add(tools_utf16)
        .saturating_add(pinned_utf16)
        .saturating_add(messages_rigid_utf16);
    let episodic_utf16_units = messages_episodic_utf16;
    let used_utf16_units = rigid_utf16_units.saturating_add(episodic_utf16_units);
    let remaining_utf16 = budget_utf16.saturating_sub(used_utf16_units);

    let rigid_tokens = system_tokens
        .saturating_add(instructions_tokens)
        .saturating_add(tools_tokens)
        .saturating_add(pinned_tokens)
        .saturating_add(messages_rigid_tokens);
    let episodic_tokens = messages_episodic_tokens;
    let used_tokens = rigid_tokens.saturating_add(episodic_tokens);

    let window_tokens = model_window.context_window_tokens;
    let remaining_tokens = match used_tokens {
        TokenCount::Measured(used) => {
            let window_usize = usize::try_from(window_tokens).unwrap_or(usize::MAX);
            TokenCount::Measured(window_usize.saturating_sub(used))
        }
        TokenCount::NotMeasured => TokenCount::NotMeasured,
    };

    let build_section =
        |section: ContextSectionKind, utf16_units: usize, tokens: TokenCount| -> SectionUsage {
            SectionUsage {
                section,
                utf16_units,
                tokens,
                percent_of_budget: percent_usize(utf16_units, budget_utf16),
                percent_of_window: tokens.measured().map(|n| percent_u64(n, window_tokens)),
            }
        };

    ContextBreakdown {
        model_window,
        budget_utf16,
        compaction_target: target,
        compaction_floor: floor,
        system: build_section(ContextSectionKind::System, system_utf16, system_tokens),
        instructions: build_section(
            ContextSectionKind::Instructions,
            instructions_utf16,
            instructions_tokens,
        ),
        tools: build_section(ContextSectionKind::Tools, tools_utf16, tools_tokens),
        pinned_facts: build_section(ContextSectionKind::PinnedFacts, pinned_utf16, pinned_tokens),
        messages: build_section(
            ContextSectionKind::Messages,
            messages_utf16,
            messages_tokens,
        ),
        remaining_headroom: build_section(
            ContextSectionKind::RemainingHeadroom,
            remaining_utf16,
            remaining_tokens,
        ),
        used_utf16_units,
        total_accounted_utf16_units: used_utf16_units.saturating_add(remaining_utf16),
        overflow_utf16_units: used_utf16_units.saturating_sub(budget_utf16),
        rigid_utf16_units,
        episodic_utf16_units,
        rigid_tokens,
        episodic_tokens,
        used_tokens,
        used_percent_of_budget: percent_usize(used_utf16_units, budget_utf16),
        used_percent_of_window: used_tokens
            .measured()
            .map(|n| percent_u64(n, window_tokens)),
        rigid_over_target: rigid_utf16_units > target,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::seams::TestEnv;

    #[test]
    fn env_seam_parses_defaults_and_overrides() {
        let empty = TestEnv::new();
        let cfg = AutoCompactConfig::from_env_seam(&empty).unwrap();
        assert!(cfg.enabled);
        assert!((cfg.threshold - DEFAULT_AUTO_COMPACT_THRESHOLD).abs() < f64::EPSILON);

        let custom = TestEnv::new();
        custom.set(ENV_AUTO_COMPACT, "false");
        custom.set(ENV_COMPACT_THRESHOLD, "0.65");
        let cfg = AutoCompactConfig::from_env_seam(&custom).unwrap();
        assert!(!cfg.enabled);
        assert!((cfg.threshold - 0.65).abs() < f64::EPSILON);
    }

    #[test]
    fn env_seam_rejects_empty_flag_only_as_default_and_invalid_as_error() {
        let blank = TestEnv::new();
        blank.set(ENV_AUTO_COMPACT, "   ");
        blank.set(ENV_COMPACT_THRESHOLD, "");
        let cfg = AutoCompactConfig::from_env_seam(&blank).unwrap();
        assert_eq!(cfg.enabled, DEFAULT_AUTO_COMPACT_ENABLED);
        assert!((cfg.threshold - DEFAULT_AUTO_COMPACT_THRESHOLD).abs() < f64::EPSILON);

        let invalid = TestEnv::new();
        invalid.set(ENV_AUTO_COMPACT, "2");
        assert!(matches!(
            AutoCompactConfig::from_env_seam(&invalid),
            Err(CompactionConfigError::InvalidAutoCompactFlag { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn env_seam_rejects_non_utf8_values_fail_closed() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = TestEnv::new();
        bad.set_os(ENV_COMPACT_THRESHOLD, OsString::from_vec(vec![0xff, 0xfe]));
        assert_eq!(
            AutoCompactConfig::from_env_seam(&bad),
            Err(CompactionConfigError::NonUtf8EnvValue {
                key: ENV_COMPACT_THRESHOLD,
            })
        );
    }

    #[test]
    fn sanitize_focus_bounds_multibyte_strings() {
        let huge = "\u{1F600}".repeat(500);
        let sanitized = sanitize_focus(Some(&huge)).unwrap();
        assert!(prompt_budget::utf16_units(&sanitized) <= MAX_FOCUS_UTF16_UNITS);
    }

    #[test]
    fn env_seam_if_configured_returns_none_when_both_vars_absent_or_blank() {
        let empty = TestEnv::new();
        assert_eq!(
            AutoCompactConfig::from_env_seam_if_configured(&empty).unwrap(),
            None
        );

        let blank = TestEnv::new();
        blank.set(ENV_AUTO_COMPACT, "  ");
        blank.set(ENV_COMPACT_THRESHOLD, "");
        assert_eq!(
            AutoCompactConfig::from_env_seam_if_configured(&blank).unwrap(),
            None
        );

        let flag_only = TestEnv::new();
        flag_only.set(ENV_AUTO_COMPACT, "1");
        let cfg = AutoCompactConfig::from_env_seam_if_configured(&flag_only)
            .unwrap()
            .unwrap();
        assert!(cfg.enabled);
        assert!((cfg.threshold - DEFAULT_AUTO_COMPACT_THRESHOLD).abs() < f64::EPSILON);

        let threshold_only = TestEnv::new();
        threshold_only.set(ENV_COMPACT_THRESHOLD, "0.85");
        let cfg = AutoCompactConfig::from_env_seam_if_configured(&threshold_only)
            .unwrap()
            .unwrap();
        assert!(cfg.enabled);
        assert!((cfg.threshold - 0.85).abs() < f64::EPSILON);
    }

    #[test]
    fn token_count_addition_propagates_not_measured() {
        assert_eq!(
            TokenCount::Measured(10).saturating_add(TokenCount::Measured(5)),
            TokenCount::Measured(15)
        );
        assert_eq!(
            TokenCount::Measured(10).saturating_add(TokenCount::NotMeasured),
            TokenCount::NotMeasured
        );
        assert_eq!(TokenCount::NotMeasured.display_value(), "NOT_MEASURED");
    }
}
