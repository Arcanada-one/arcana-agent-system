//! Explicit subagent dispatch modes: warm-cache [`SubagentMode::Fork`] vs
//! blind-verification [`SubagentMode::Isolated`].
//!
//! Subagent dispatch has two fundamentally different goals that cannot be
//! conflated:
//!
//! - **[`SubagentMode::Fork`]:** inherits the parent's conversation history,
//!   identical model id, immutable Zone 1 system/tool prefix, and shared
//!   `prompt_cache_key` routing so the provider's prompt cache stays warm.
//!   Bounded strictly to [`MAX_FORK_DEPTH`] (`1`), inherits the parent's
//!   `task_run_authority` and `contract_allowlist` ceiling, and returns a
//!   compact summary to the parent.
//! - **[`SubagentMode::Isolated`]:** starts a clean conversation with ZERO
//!   parent transcript (no parent history or canary markers), carrying only
//!   the shared static Zone 1 prefix and an explicit brief. Mandatory for
//!   independent `AEV-R08` / blind reviews.
//!
//! All security boundaries are fail-closed: nested forks (`depth > 1`),
//! permission widening beyond the parent's `contract_allowlist`, authority
//! substitution/escalation, model mismatch in `Fork` mode, and requesting
//! `Fork` for a blind review are rejected before any model call is constructed.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::agent_loop::{serialize_history, DriverConfig, HistoryEntry, RunOutput};
use crate::contract_authority::VerifiedAuthoritySnapshot;
use crate::dispatch::ModelPolicy;
use crate::permission::{LayerDecision, PermissionLayer};
use crate::prompt_prefix::{sha256_hex, BuiltTwoZonePrompt, CacheControl};

/// Maximum nesting depth permitted for [`SubagentMode::Fork`].
///
/// Root parent runs at depth `0`; a direct fork runs at depth `1` and may not
/// spawn further forks.
pub const MAX_FORK_DEPTH: u8 = 1;

/// Explicit subagent dispatch mode separating warm-cache forks from blind
/// isolated reviews.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubagentMode {
    /// Inherits parent history, identical model, Zone 1 prefix, and
    /// `prompt_cache_key` routing for warm prompt caching. Depth-limited to
    /// [`MAX_FORK_DEPTH`] (`1`).
    Fork,
    /// Clean conversation without parent history, carrying only the shared
    /// static Zone 1 prefix and an explicit brief. Required for independent
    /// `AEV-R08` / blind reviews.
    Isolated,
}

impl SubagentMode {
    /// Stable lowercase identifier (`"fork"` or `"isolated"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fork => "fork",
            Self::Isolated => "isolated",
        }
    }

    /// True when this mode satisfies `AEV-R08` blind-review independence
    /// (zero parent transcript leakage).
    #[must_use]
    pub const fn is_blind_review_compatible(self) -> bool {
        matches!(self, Self::Isolated)
    }
}

impl fmt::Display for SubagentMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`SubagentMode`] from a string.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("invalid subagent mode `{input}` (expected `fork` or `isolated`)")]
pub struct ParseSubagentModeError {
    pub input: String,
}

impl FromStr for SubagentMode {
    type Err = ParseSubagentModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fork" => Ok(Self::Fork),
            "isolated" => Ok(Self::Isolated),
            _ => Err(ParseSubagentModeError {
                input: s.to_owned(),
            }),
        }
    }
}

/// Immutable snapshot of the parent agent's state at subagent dispatch time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentParentContext {
    /// Validated two-zone prompt whose Zone 1 prefix and `prompt_cache_key`
    /// are shared with the subagent.
    pub zone1: BuiltTwoZonePrompt,
    /// Parent's active model id.
    pub model: String,
    /// Parent's conversation transcript up to the dispatch point.
    pub history: Vec<HistoryEntry>,
    /// Current fork nesting depth (`0` for root parent, `1` for a fork).
    pub fork_depth: u8,
    /// Verified task-run authority bound to the parent run, if any.
    pub task_run_authority: Option<VerifiedAuthoritySnapshot>,
    /// Contract tool allowlist ceiling active on the parent run, if any.
    pub contract_allowlist: Option<BTreeSet<String>>,
}

impl SubagentParentContext {
    /// Compute the deterministic SHA-256 digest of `Zone 1 prefix + serialized
    /// parent history`.
    ///
    /// A [`SubagentMode::Fork`] child shares this exact prefix digest so cache
    /// continuity can be asserted mechanically.
    #[must_use]
    pub fn zone1_plus_history_sha256(&self) -> String {
        compute_zone1_plus_history_sha256(self.zone1.zone1_prefix(), &self.history)
    }
}

/// Caller-supplied request to spawn a subagent from a [`SubagentParentContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentDispatchRequest {
    /// Explicit dispatch mode (`Fork` or `Isolated`).
    pub mode: SubagentMode,
    /// Subtask instruction (appended after inherited history for `Fork`, or
    /// the sole initial `Task` brief for `Isolated`).
    pub brief: String,
    /// Optional model override. Forbidden to differ from `parent.model` in
    /// [`SubagentMode::Fork`].
    pub model_override: Option<String>,
    /// Optional narrower tool allowlist for the child. Must be a subset of
    /// `parent.contract_allowlist` when the parent has one.
    pub requested_allowlist: Option<BTreeSet<String>>,
    /// Optional explicit authority assertion. Must match `parent.task_run_authority`
    /// when supplied; cannot escalate or substitute authority.
    pub requested_authority: Option<VerifiedAuthoritySnapshot>,
    /// When `true`, enforces `AEV-R08` blind-review independence and rejects
    /// [`SubagentMode::Fork`] fail-closed.
    pub require_blind_review: bool,
}

impl SubagentDispatchRequest {
    /// Build a [`SubagentMode::Fork`] request with inherited defaults.
    #[must_use]
    pub fn fork(brief: impl Into<String>) -> Self {
        Self {
            mode: SubagentMode::Fork,
            brief: brief.into(),
            model_override: None,
            requested_allowlist: None,
            requested_authority: None,
            require_blind_review: false,
        }
    }

    /// Build a [`SubagentMode::Isolated`] request with an explicit brief.
    #[must_use]
    pub fn isolated(brief: impl Into<String>) -> Self {
        Self {
            mode: SubagentMode::Isolated,
            brief: brief.into(),
            model_override: None,
            requested_allowlist: None,
            requested_authority: None,
            require_blind_review: false,
        }
    }
}

/// Fail-closed validation errors returned by [`prepare_subagent_dispatch`].
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SubagentDispatchError {
    #[error("subagent brief must not be empty")]
    EmptyBrief,
    #[error(
        "nested fork rejected: parent fork_depth={parent_depth} already meets max_depth={max_depth}"
    )]
    ForkDepthExceeded { parent_depth: u8, max_depth: u8 },
    #[error(
        "fork subagent must keep parent model `{parent_model}` for warm cache (requested `{requested_model}`)"
    )]
    ForkModelMismatch {
        parent_model: String,
        requested_model: String,
    },
    #[error(
        "subagent cannot widen parent contract_allowlist (disallowed tools: {disallowed_tools:?})"
    )]
    PermissionWidening { disallowed_tools: Vec<String> },
    #[error("subagent cannot escalate or substitute task_run_authority: {reason}")]
    AuthorityEscalation { reason: &'static str },
    #[error("blind review (AEV-R08) requires SubagentMode::Isolated; Fork is rejected")]
    BlindReviewRequiresIsolated,
}

/// Validated, ready-to-execute subagent dispatch plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSubagentDispatch {
    /// Resolved subagent mode.
    pub mode: SubagentMode,
    /// Fork depth of the spawned subagent (`parent.fork_depth + 1` for `Fork`,
    /// `0` for `Isolated`).
    pub fork_depth: u8,
    /// Pinned model id for the subagent.
    pub model: String,
    /// Exact Zone 1 static system prompt inherited from the parent.
    pub system_prompt: String,
    /// Explicit cache-control breakpoint hint inherited from Zone 1.
    pub cache_control: CacheControl,
    /// Shared `prompt_cache_key` routing hint inherited from Zone 1.
    pub prompt_cache_key: String,
    /// SHA-256 of Zone 1 bytes (shared by both `Fork` and `Isolated`).
    pub zone1_sha256: String,
    /// SHA-256 of the inherited cacheable prefix:
    /// - `Fork`: `sha256(zone1_prefix + serialized_parent_history)` (matches
    ///   [`SubagentParentContext::zone1_plus_history_sha256`]).
    /// - `Isolated`: `zone1_sha256` (static Zone 1 prefix only).
    pub inherited_prefix_sha256: String,
    /// Initial history entries seeded into the child [`crate::agent_loop::Driver`].
    pub initial_history: Vec<HistoryEntry>,
    /// Inherited `task_run_authority` (never widened or substituted).
    pub task_run_authority: Option<VerifiedAuthoritySnapshot>,
    /// Inherited (or strictly narrowed) `contract_allowlist` ceiling.
    pub contract_allowlist: Option<BTreeSet<String>>,
}

impl PreparedSubagentDispatch {
    /// Apply this prepared dispatch plan onto a [`DriverConfig`], pinning the
    /// model, Zone 1 system prompt, `cache_control`, `prompt_cache_key`, and
    /// `initial_history`.
    #[must_use]
    pub fn apply_to_driver_config(&self, mut config: DriverConfig) -> DriverConfig {
        config.model = Some(self.model.clone());
        config.policy = ModelPolicy::single_model(self.model.clone());
        config.system_prompt = Some(self.system_prompt.clone());
        config.cache_control = Some(self.cache_control.clone());
        config.prompt_cache_key = Some(self.prompt_cache_key.clone());
        config.initial_history = Some(self.initial_history.clone());
        config
    }

    /// Build a [`SubagentAllowlistCeilingLayer`] enforcing this dispatch's
    /// effective tool allowlist ceiling, when one is bound.
    #[must_use]
    pub fn allowlist_layer(&self) -> Option<SubagentAllowlistCeilingLayer> {
        self.contract_allowlist
            .clone()
            .map(SubagentAllowlistCeilingLayer::new)
    }

    /// Wrap the child's [`RunOutput`] into a compact summary [`HistoryEntry`]
    /// suitable for folding back into the parent conversation.
    #[must_use]
    pub fn wrap_summary_for_parent(&self, output: &RunOutput) -> HistoryEntry {
        let body = output
            .final_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("(no final text)");
        HistoryEntry::Injected(format!(
            "[subagent:{mode}:summary reason={reason:?} turns={turns}] {body}",
            mode = self.mode.as_str(),
            reason = output.reason,
            turns = output.turns,
        ))
    }
}

/// Validate and prepare a subagent dispatch from `parent` and `request`.
///
/// Enforces all mode and security invariants fail-closed:
/// 1. Non-empty `brief`.
/// 2. `require_blind_review` rejects [`SubagentMode::Fork`] (`AEV-R08`).
/// 3. [`SubagentMode::Fork`] enforces `parent.fork_depth < MAX_FORK_DEPTH`
///    (depth <= 1) and identical model id.
/// 4. `contract_allowlist` is inherited from `parent` and may only be narrowed,
///    never widened.
/// 5. `task_run_authority` is inherited from `parent` and may never be escalated
///    or substituted.
///
/// # Errors
///
/// Returns [`SubagentDispatchError`] on any invariant violation.
pub fn prepare_subagent_dispatch(
    parent: &SubagentParentContext,
    request: &SubagentDispatchRequest,
) -> Result<PreparedSubagentDispatch, SubagentDispatchError> {
    let brief = request.brief.trim();
    if brief.is_empty() {
        return Err(SubagentDispatchError::EmptyBrief);
    }

    if request.require_blind_review && !request.mode.is_blind_review_compatible() {
        return Err(SubagentDispatchError::BlindReviewRequiresIsolated);
    }

    // 1. Validate authority inheritance (no escalation or substitution).
    let task_run_authority = resolve_authority(
        parent.task_run_authority.as_ref(),
        request.requested_authority.as_ref(),
    )?;

    // 2. Validate allowlist ceiling (inherit or strictly narrow; never widen).
    let contract_allowlist = resolve_allowlist(
        parent.contract_allowlist.as_ref(),
        request.requested_allowlist.as_ref(),
    )?;

    let zone1_prefix = parent.zone1.zone1_prefix().to_owned();
    let zone1_sha256 = parent.zone1.zone1_sha256().to_owned();
    let cache_control = parent.zone1.cache_control().clone();
    let prompt_cache_key = parent.zone1.prompt_cache_key().to_owned();

    match request.mode {
        SubagentMode::Fork => {
            if parent.fork_depth >= MAX_FORK_DEPTH {
                return Err(SubagentDispatchError::ForkDepthExceeded {
                    parent_depth: parent.fork_depth,
                    max_depth: MAX_FORK_DEPTH,
                });
            }
            if let Some(override_model) = &request.model_override {
                if override_model != &parent.model {
                    return Err(SubagentDispatchError::ForkModelMismatch {
                        parent_model: parent.model.clone(),
                        requested_model: override_model.clone(),
                    });
                }
            }

            let inherited_prefix_sha256 =
                compute_zone1_plus_history_sha256(&zone1_prefix, &parent.history);
            let mut initial_history = parent.history.clone();
            initial_history.push(HistoryEntry::Injected(format!("[subagent:fork] {brief}")));

            Ok(PreparedSubagentDispatch {
                mode: SubagentMode::Fork,
                fork_depth: parent.fork_depth.saturating_add(1),
                model: parent.model.clone(),
                system_prompt: zone1_prefix,
                cache_control,
                prompt_cache_key,
                zone1_sha256,
                inherited_prefix_sha256,
                initial_history,
                task_run_authority,
                contract_allowlist,
            })
        }
        SubagentMode::Isolated => {
            let model = request
                .model_override
                .clone()
                .unwrap_or_else(|| parent.model.clone());
            let initial_history = vec![HistoryEntry::Task(brief.to_owned())];

            Ok(PreparedSubagentDispatch {
                mode: SubagentMode::Isolated,
                fork_depth: 0,
                model,
                system_prompt: zone1_prefix,
                cache_control,
                prompt_cache_key,
                zone1_sha256: zone1_sha256.clone(),
                inherited_prefix_sha256: zone1_sha256,
                initial_history,
                task_run_authority,
                contract_allowlist,
            })
        }
    }
}

/// Permission layer enforcing a subagent's inherited (or narrowed) tool
/// allowlist ceiling. Deny-or-defer, never allow: a subagent can never widen
/// its parent's permission boundary.
#[derive(Debug, Clone)]
pub struct SubagentAllowlistCeilingLayer {
    allowed: BTreeSet<String>,
}

impl SubagentAllowlistCeilingLayer {
    /// Construct a ceiling layer admitting only tools present in `allowed`.
    #[must_use]
    pub const fn new(allowed: BTreeSet<String>) -> Self {
        Self { allowed }
    }

    /// Borrow the admitted tool names.
    #[must_use]
    pub const fn allowed(&self) -> &BTreeSet<String> {
        &self.allowed
    }
}

#[async_trait]
impl PermissionLayer for SubagentAllowlistCeilingLayer {
    fn name(&self) -> &'static str {
        "subagent-allowlist-ceiling"
    }

    async fn evaluate(&self, tool: &str, _input: &Value) -> LayerDecision {
        if self.allowed.contains(tool) {
            return LayerDecision::Defer;
        }
        let admitted = self
            .allowed
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        LayerDecision::Deny(format!(
            "`{tool}` is outside the subagent's inherited contract_allowlist ceiling \
             (admitted: {admitted}). A subagent cannot widen its parent's permissions."
        ))
    }
}

fn resolve_authority(
    parent: Option<&VerifiedAuthoritySnapshot>,
    requested: Option<&VerifiedAuthoritySnapshot>,
) -> Result<Option<VerifiedAuthoritySnapshot>, SubagentDispatchError> {
    match (parent, requested) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(SubagentDispatchError::AuthorityEscalation {
            reason: "parent has no verified task_run_authority; child cannot mint one",
        }),
        (Some(parent_auth), None) => Ok(Some(parent_auth.clone())),
        (Some(parent_auth), Some(req_auth)) => {
            if req_auth == parent_auth {
                Ok(Some(parent_auth.clone()))
            } else {
                Err(SubagentDispatchError::AuthorityEscalation {
                    reason: "requested task_run_authority does not match parent authority",
                })
            }
        }
    }
}

fn resolve_allowlist(
    parent: Option<&BTreeSet<String>>,
    requested: Option<&BTreeSet<String>>,
) -> Result<Option<BTreeSet<String>>, SubagentDispatchError> {
    match (parent, requested) {
        (None, None) => Ok(None),
        (None, Some(req)) => Ok(Some(req.clone())),
        (Some(parent_set), None) => Ok(Some(parent_set.clone())),
        (Some(parent_set), Some(req_set)) => {
            let disallowed: Vec<String> = req_set
                .iter()
                .filter(|tool| !parent_set.contains(*tool))
                .cloned()
                .collect();
            if !disallowed.is_empty() {
                return Err(SubagentDispatchError::PermissionWidening {
                    disallowed_tools: disallowed,
                });
            }
            Ok(Some(req_set.clone()))
        }
    }
}

fn compute_zone1_plus_history_sha256(zone1_prefix: &str, history: &[HistoryEntry]) -> String {
    let serialized = serialize_history(history);
    let mut combined = String::with_capacity(zone1_prefix.len() + 1 + serialized.len());
    combined.push_str(zone1_prefix);
    combined.push('\n');
    combined.push_str(&serialized);
    sha256_hex(combined.as_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::agent_loop::TerminalReason;
    use crate::contract::{digest_of, verify, ContractBinding, ContractDocument};
    use crate::contract_authority::{
        admit_then, AuthenticatedContractAuthority, AuthorityRefusal, AuthorityTrust,
        ContractAuthorityProvider, WorkItemScope,
    };
    use crate::cost::CostSnapshot;
    use crate::prompt_prefix::{ToolSchemaEntry, TwoZonePromptBuilder};
    use serde_json::json;

    const CANARY: &str = "CANARY_PARENT_ONLY_9F42B7";

    struct StaticAuthorityProvider(AuthenticatedContractAuthority);

    #[async_trait]
    impl ContractAuthorityProvider for StaticAuthorityProvider {
        async fn authenticate(
            &self,
            _binding: &ContractBinding,
            _scope: &WorkItemScope,
        ) -> Result<AuthenticatedContractAuthority, AuthorityRefusal> {
            Ok(AuthenticatedContractAuthority {
                contract_digest: self.0.contract_digest.clone(),
                task_id: self.0.task_id.clone(),
                project_id: self.0.project_id.clone(),
                subject_id: self.0.subject_id.clone(),
                issuer: self.0.issuer.clone(),
                audience: self.0.audience.clone(),
                verifier_pin: self.0.verifier_pin.clone(),
                issuer_principal: self.0.issuer_principal.clone(),
                issuer_incarnation: self.0.issuer_incarnation.clone(),
                proposer_lineage: self.0.proposer_lineage.clone(),
                executor_lineage: self.0.executor_lineage.clone(),
                signature_verified: self.0.signature_verified,
                standing_verified: self.0.standing_verified,
                issued_generation: self.0.issued_generation,
                current_generation: self.0.current_generation,
                revoked: self.0.revoked,
            })
        }
    }

    async fn sample_verified_authority(task_id: &str) -> VerifiedAuthoritySnapshot {
        let projection_text = r#"{"tools":{"allow":["read","grep"]}}"#;
        let digest = digest_of(projection_text.as_bytes());
        let doc = ContractDocument {
            digest: digest.clone(),
            projection: Value::String(projection_text.to_owned()),
            ..ContractDocument::default()
        };
        let binding = verify(&digest, &doc).expect("valid binding");
        let scope = WorkItemScope {
            task_id: task_id.to_owned(),
            project_id: Some("proj-aras".to_owned()),
            subject_id: Some("agent-exec".to_owned()),
        };
        let trust = AuthorityTrust {
            issuer: "https://auth.arcanada.ai".to_owned(),
            audience: "arcana-agent".to_owned(),
            verifier_pin: "pin-v1".to_owned(),
        };
        let provider = StaticAuthorityProvider(AuthenticatedContractAuthority {
            contract_digest: binding.digest().to_owned(),
            task_id: task_id.to_owned(),
            project_id: "proj-aras".to_owned(),
            subject_id: "agent-exec".to_owned(),
            issuer: "https://auth.arcanada.ai".to_owned(),
            audience: "arcana-agent".to_owned(),
            verifier_pin: "pin-v1".to_owned(),
            issuer_principal: "kc-issuer".to_owned(),
            issuer_incarnation: "kc-issuer-inc-1".to_owned(),
            proposer_lineage: vec!["agent-proposer".to_owned()],
            executor_lineage: vec!["agent-exec".to_owned()],
            signature_verified: true,
            standing_verified: true,
            issued_generation: 3,
            current_generation: Some(3),
            revoked: false,
        });
        let admitted = admit_then(
            binding,
            &scope,
            &provider,
            Some(&trust),
            |admitted| async move { admitted },
        )
        .await
        .expect("authority admitted");
        admitted.authority().clone()
    }

    fn sample_zone1() -> BuiltTwoZonePrompt {
        TwoZonePromptBuilder::new("You are an Arcanada SWE agent. Follow static canon rules.")
            .with_tool_schemas(vec![
                ToolSchemaEntry::new("read", "Read a file", &json!({"type": "object"})),
                ToolSchemaEntry::new("grep", "Search files", &json!({"type": "object"})),
            ])
            .build()
            .expect("valid zone 1")
    }

    fn sample_parent_context(
        fork_depth: u8,
        authority: Option<VerifiedAuthoritySnapshot>,
    ) -> SubagentParentContext {
        let mut allowlist = BTreeSet::new();
        allowlist.insert("read".to_owned());
        allowlist.insert("grep".to_owned());

        SubagentParentContext {
            zone1: sample_zone1(),
            model: "claude-sonnet-4-6".to_owned(),
            history: vec![
                HistoryEntry::Task("Investigate prompt cache behaviour".to_owned()),
                HistoryEntry::Assistant(format!("Observed marker {CANARY} in parent context.")),
            ],
            fork_depth,
            task_run_authority: authority,
            contract_allowlist: Some(allowlist),
        }
    }

    #[tokio::test]
    async fn fork_inherits_canary_prefix_hash_cache_key_authority_and_allowlist() {
        let authority = sample_verified_authority("task-parent-1").await;
        let parent = sample_parent_context(0, Some(authority.clone()));
        let parent_prefix_hash = parent.zone1_plus_history_sha256();
        let parent_serialized = serialize_history(&parent.history);

        let prepared = prepare_subagent_dispatch(
            &parent,
            &SubagentDispatchRequest::fork("Summarize cache findings"),
        )
        .expect("fork dispatch succeeds");

        assert_eq!(prepared.mode, SubagentMode::Fork);
        assert_eq!(prepared.fork_depth, 1);
        assert_eq!(prepared.model, parent.model);
        assert_eq!(prepared.zone1_sha256, parent.zone1.zone1_sha256());
        assert_eq!(prepared.inherited_prefix_sha256, parent_prefix_hash);
        assert_eq!(prepared.prompt_cache_key, parent.zone1.prompt_cache_key());
        assert_eq!(prepared.cache_control, *parent.zone1.cache_control());
        assert_eq!(prepared.task_run_authority, Some(authority));
        assert_eq!(prepared.contract_allowlist, parent.contract_allowlist);

        // Serialized child history starts byte-for-byte with parent history and contains the canary.
        let child_serialized = serialize_history(&prepared.initial_history);
        assert!(child_serialized.starts_with(&parent_serialized));
        assert!(child_serialized.contains(CANARY));
        assert!(child_serialized.contains("Summarize cache findings"));

        // Summary wraps cleanly for folding back into parent history.
        let summary = prepared.wrap_summary_for_parent(&RunOutput {
            reason: TerminalReason::Completed,
            final_text: Some("Cache hit rate verified at 90%.".to_owned()),
            turns: 1,
            tool_calls: 0,
            executed_tools: Vec::new(),
            tool_calls_attempted: 0,
            tool_calls_denied: 0,
            cost: CostSnapshot::default(),
            selected_models: vec!["claude-sonnet-4-6".to_owned()],
            first_dispatch_observation: None,
            compactions: 0,
            terminal_detail: None,
            finish_reason: None,
        });
        assert_eq!(
            summary,
            HistoryEntry::Injected(
                "[subagent:fork:summary reason=Completed turns=1] Cache hit rate verified at 90%."
                    .to_owned()
            )
        );
    }

    #[tokio::test]
    async fn isolated_excludes_parent_history_and_canary_while_sharing_zone1() {
        let authority = sample_verified_authority("task-parent-2").await;
        let parent = sample_parent_context(0, Some(authority.clone()));
        let mut req = SubagentDispatchRequest::isolated(
            "Blind-review crates/core/src/connector.rs against ARAS-IMP-16 criteria.",
        );
        req.require_blind_review = true;

        let prepared = prepare_subagent_dispatch(&parent, &req).expect("isolated succeeds");

        assert_eq!(prepared.mode, SubagentMode::Isolated);
        assert_eq!(prepared.fork_depth, 0);
        assert_eq!(prepared.zone1_sha256, parent.zone1.zone1_sha256());
        assert_eq!(
            prepared.inherited_prefix_sha256,
            parent.zone1.zone1_sha256()
        );
        assert_ne!(
            prepared.inherited_prefix_sha256,
            parent.zone1_plus_history_sha256()
        );
        assert_eq!(prepared.prompt_cache_key, parent.zone1.prompt_cache_key());
        assert_eq!(prepared.task_run_authority, Some(authority));

        let child_serialized = serialize_history(&prepared.initial_history);
        assert!(!child_serialized.contains(CANARY));
        assert!(!child_serialized.contains("Investigate prompt cache behaviour"));
        assert_eq!(
            prepared.initial_history,
            vec![HistoryEntry::Task(
                "Blind-review crates/core/src/connector.rs against ARAS-IMP-16 criteria."
                    .to_owned()
            )]
        );
    }

    #[test]
    fn nested_fork_depth_gt_1_is_rejected_fail_closed() {
        let parent = sample_parent_context(MAX_FORK_DEPTH, None);
        let err = prepare_subagent_dispatch(&parent, &SubagentDispatchRequest::fork("Nested fork"))
            .expect_err("depth > 1 must fail closed");
        assert_eq!(
            err,
            SubagentDispatchError::ForkDepthExceeded {
                parent_depth: 1,
                max_depth: 1,
            }
        );
    }

    #[tokio::test]
    async fn permission_widening_is_rejected_fail_closed_and_narrowing_enforced() {
        let parent = sample_parent_context(0, None);
        let mut widened = BTreeSet::new();
        widened.insert("read".to_owned());
        widened.insert("bash".to_owned());

        let mut req = SubagentDispatchRequest::fork("Attempt shell escalation");
        req.requested_allowlist = Some(widened);

        let err = prepare_subagent_dispatch(&parent, &req)
            .expect_err("widening allowlist must fail closed");
        assert_eq!(
            err,
            SubagentDispatchError::PermissionWidening {
                disallowed_tools: vec!["bash".to_owned()],
            }
        );

        // Narrowing to a subset is permitted and enforced by SubagentAllowlistCeilingLayer.
        let mut narrowed = BTreeSet::new();
        narrowed.insert("read".to_owned());
        let mut narrow_req = SubagentDispatchRequest::fork("Read-only subtask");
        narrow_req.requested_allowlist = Some(narrowed.clone());
        let prepared = prepare_subagent_dispatch(&parent, &narrow_req).expect("narrowing allowed");
        assert_eq!(prepared.contract_allowlist, Some(narrowed));

        let layer = prepared.allowlist_layer().expect("allowlist layer present");
        assert!(matches!(
            layer.evaluate("read", &json!({})).await,
            LayerDecision::Defer
        ));
        assert!(matches!(
            layer.evaluate("grep", &json!({})).await,
            LayerDecision::Deny(_)
        ));
        assert!(matches!(
            layer.evaluate("bash", &json!({})).await,
            LayerDecision::Deny(_)
        ));
    }

    #[tokio::test]
    async fn authority_escalation_and_substitution_are_rejected_fail_closed() {
        let auth_a = sample_verified_authority("task-a").await;
        let auth_b = sample_verified_authority("task-b").await;

        // Parent has no authority, child tries to mint one.
        let parent_no_auth = sample_parent_context(0, None);
        let mut req_mint = SubagentDispatchRequest::fork("Mint authority");
        req_mint.requested_authority = Some(auth_a.clone());
        assert!(matches!(
            prepare_subagent_dispatch(&parent_no_auth, &req_mint),
            Err(SubagentDispatchError::AuthorityEscalation { .. })
        ));

        // Parent has auth_a, child tries to substitute auth_b.
        let parent_with_auth = sample_parent_context(0, Some(auth_a));
        let mut req_sub = SubagentDispatchRequest::fork("Substitute authority");
        req_sub.requested_authority = Some(auth_b);
        assert!(matches!(
            prepare_subagent_dispatch(&parent_with_auth, &req_sub),
            Err(SubagentDispatchError::AuthorityEscalation { .. })
        ));
    }

    #[test]
    fn fork_rejects_model_mismatch_and_blind_review_flag() {
        let parent = sample_parent_context(0, None);

        let mut mismatch = SubagentDispatchRequest::fork("Switch model");
        mismatch.model_override = Some("deepseek-v4-flash".to_owned());
        assert_eq!(
            prepare_subagent_dispatch(&parent, &mismatch),
            Err(SubagentDispatchError::ForkModelMismatch {
                parent_model: "claude-sonnet-4-6".to_owned(),
                requested_model: "deepseek-v4-flash".to_owned(),
            })
        );

        let mut blind = SubagentDispatchRequest::fork("Blind review");
        blind.require_blind_review = true;
        assert_eq!(
            prepare_subagent_dispatch(&parent, &blind),
            Err(SubagentDispatchError::BlindReviewRequiresIsolated)
        );
    }

    #[test]
    fn subagent_mode_parses_and_formats_canonically() {
        assert_eq!(SubagentMode::from_str("fork").unwrap(), SubagentMode::Fork);
        assert_eq!(
            SubagentMode::from_str("ISOLATED").unwrap(),
            SubagentMode::Isolated
        );
        assert!(SubagentMode::from_str("invalid").is_err());
        assert_eq!(SubagentMode::Fork.to_string(), "fork");
        assert_eq!(SubagentMode::Isolated.to_string(), "isolated");
        assert!(!SubagentMode::Fork.is_blind_review_compatible());
        assert!(SubagentMode::Isolated.is_blind_review_compatible());
    }
}
