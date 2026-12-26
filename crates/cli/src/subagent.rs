//! CLI subagent dispatch helper bridging [`arcana_core::subagent`] with
//! [`arcana_core::agent_loop::Driver`], [`PermissionCascade`], and
//! [`CapabilityExecutor`].
//!
//! Enforces both dispatch-time invariants (depth <= 1, model match on `Fork`,
//! authority non-escalation, allowlist non-widening, blind-review isolation)
//! and runtime permission-cascade enforcement via
//! [`arcana_core::subagent::SubagentAllowlistCeilingLayer`].

use std::sync::Arc;

use arcana_core::agent_loop::{Driver, DriverConfig, HistoryEntry, RunOutput};
use arcana_core::connector::ModelConnector;
use arcana_core::cost::CostTracker;
use arcana_core::execution::CapabilityExecutor;
use arcana_core::hooks::audit::AuditLog;
use arcana_core::hooks::HookChain;
use arcana_core::permission::{PermissionCascade, PermissionLayer, SchemaLayer};
use arcana_core::subagent::{
    prepare_subagent_dispatch, PreparedSubagentDispatch, SubagentDispatchError,
    SubagentDispatchRequest, SubagentMode, SubagentParentContext,
};
use arcana_core::tool::{Tool, ToolDispatcher};
use tokio_util::sync::CancellationToken;

/// Completed result of a validated subagent dispatch.
#[derive(Debug, Clone)]
pub struct SubagentRunResult {
    /// Mode used (`Fork` or `Isolated`).
    pub mode: SubagentMode,
    /// Fork depth of this child run (`1` for `Fork`, `0` for `Isolated`).
    pub fork_depth: u8,
    /// SHA-256 digest of Zone 1 static prefix.
    pub zone1_sha256: String,
    /// SHA-256 digest of the inherited cacheable prefix (`Zone 1 + parent history`
    /// for `Fork`; `Zone 1` only for `Isolated`).
    pub inherited_prefix_sha256: String,
    /// Shared `prompt_cache_key` sent on wire requests.
    pub prompt_cache_key: String,
    /// Raw driver outcome.
    pub output: RunOutput,
    /// Compact summary entry ready to fold back into the parent's history.
    pub parent_summary: HistoryEntry,
}

/// Build a [`PermissionCascade`] with `SchemaLayer` first, followed by the
/// subagent's inherited/narrowed [`arcana_core::subagent::SubagentAllowlistCeilingLayer`]
/// (when bound), followed by any caller-supplied trailing layers.
#[must_use]
pub fn build_subagent_cascade(
    prepared: &PreparedSubagentDispatch,
    schema_dispatcher: ToolDispatcher,
    trailing_layers: Vec<Arc<dyn PermissionLayer>>,
) -> PermissionCascade {
    let mut layers: Vec<Arc<dyn PermissionLayer>> = Vec::with_capacity(trailing_layers.len() + 2);
    layers.push(Arc::new(SchemaLayer::new(Arc::new(schema_dispatcher))));
    if let Some(ceiling) = prepared.allowlist_layer() {
        layers.push(Arc::new(ceiling));
    }
    layers.extend(trailing_layers);
    PermissionCascade::new(layers)
}

/// Validate and execute a subagent (`Fork` or `Isolated`) through the real
/// [`Driver`] and [`CapabilityExecutor`].
///
/// # Errors
///
/// Returns [`SubagentDispatchError`] fail-closed before constructing any
/// [`Driver`] or issuing any model call when depth, model, authority,
/// allowlist, or blind-review invariants are violated.
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_subagent(
    parent: &SubagentParentContext,
    request: &SubagentDispatchRequest,
    connector: &dyn ModelConnector,
    tools: &[Arc<dyn Tool>],
    trailing_layers: Vec<Arc<dyn PermissionLayer>>,
    audit: AuditLog,
    cost: Arc<CostTracker>,
    cancel: CancellationToken,
    base_config: DriverConfig,
) -> Result<SubagentRunResult, SubagentDispatchError> {
    let prepared = prepare_subagent_dispatch(parent, request)?;
    let mut registry = ToolDispatcher::new();
    let mut schema_dispatcher = ToolDispatcher::new();
    for tool in tools {
        let _ = registry.register(Arc::clone(tool));
        let _ = schema_dispatcher.register(Arc::clone(tool));
    }
    let cascade = build_subagent_cascade(&prepared, schema_dispatcher, trailing_layers);
    let executor = CapabilityExecutor::new(registry, cascade, HookChain::new(), audit);
    let config = prepared.apply_to_driver_config(base_config);
    let driver = Driver::new(connector, &executor, cost, cancel, config);
    let output = driver
        .run_with_history(prepared.initial_history.clone())
        .await;
    let parent_summary = prepared.wrap_summary_for_parent(&output);

    Ok(SubagentRunResult {
        mode: prepared.mode,
        fork_depth: prepared.fork_depth,
        zone1_sha256: prepared.zone1_sha256,
        inherited_prefix_sha256: prepared.inherited_prefix_sha256,
        prompt_cache_key: prepared.prompt_cache_key,
        output,
        parent_summary,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    use arcana_core::agent_loop::TerminalReason;
    use arcana_core::connector::{ConnectorError, ConnectorResponse, ExecuteRequest, Usage};
    use arcana_core::permission::LayerDecision;
    use arcana_core::prompt_prefix::{ToolSchemaEntry, TwoZonePromptBuilder};
    use arcana_core::subagent::MAX_FORK_DEPTH;
    use arcana_core::tool::{ToolError, ToolInvocation, ToolOutput};
    use async_trait::async_trait;
    use clap::Parser;
    use serde_json::{json, Value};

    use super::*;
    use crate::cli::{Cli, Cmd, SubagentModeArg};

    const PARENT_CANARY: &str = "CANARY_CLI_SUBAGENT_77E1A";

    struct CapturingConnector {
        reply: String,
        captured: Mutex<Vec<ExecuteRequest>>,
    }

    impl CapturingConnector {
        fn new(reply: impl Into<String>) -> Self {
            Self {
                reply: reply.into(),
                captured: Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<ExecuteRequest> {
            self.captured.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl ModelConnector for CapturingConnector {
        async fn execute(&self, req: ExecuteRequest) -> Result<ConnectorResponse, ConnectorError> {
            let model = req
                .model
                .clone()
                .unwrap_or_else(|| "claude-sonnet-4-6".to_owned());
            self.captured.lock().unwrap().push(req);
            Ok(ConnectorResponse {
                id: "req-subagent-test".to_owned(),
                connector: "orq".to_owned(),
                model,
                result: self.reply.clone(),
                usage: Usage {
                    input_tokens: 1000,
                    output_tokens: 50,
                    total_tokens: 1050,
                    cost_usd: 0.001,
                    cache_read_tokens: Some(900),
                    cache_write_tokens: Some(0),
                },
                latency_ms: 42,
                status: "success".to_owned(),
                error: None,
                first_dispatch_observation: None,
                finish_reason: None,
            })
        }
    }

    struct AllowAllLayer;

    #[async_trait]
    impl PermissionLayer for AllowAllLayer {
        fn name(&self) -> &'static str {
            "test-allow-all"
        }

        async fn evaluate(&self, _tool: &str, _input: &Value) -> LayerDecision {
            LayerDecision::Allow
        }
    }

    struct DummyTool(&'static str);

    #[async_trait]
    impl Tool for DummyTool {
        fn name(&self) -> &'static str {
            self.0
        }

        fn description(&self) -> &'static str {
            "dummy tool for subagent ceiling test"
        }

        fn input_schema(&self) -> Value {
            json!({"type": "object"})
        }

        async fn execute(&self, _invocation: ToolInvocation) -> Result<ToolOutput, ToolError> {
            Ok(ToolOutput {
                content: "ran".to_owned(),
                metadata: None,
            })
        }
    }

    fn test_parent(fork_depth: u8) -> SubagentParentContext {
        let zone1 = TwoZonePromptBuilder::new("Static Zone 1 system canon for subagent tests.")
            .with_tool_schemas(vec![ToolSchemaEntry::new(
                "read",
                "Read file",
                &json!({"type": "object"}),
            )])
            .build()
            .expect("valid zone1");
        let mut allowlist = BTreeSet::new();
        allowlist.insert("read".to_owned());
        SubagentParentContext {
            zone1,
            model: "claude-sonnet-4-6".to_owned(),
            history: vec![
                HistoryEntry::Task("Parent root task".to_owned()),
                HistoryEntry::Assistant(format!("Parent discovered {PARENT_CANARY}.")),
            ],
            fork_depth,
            task_run_authority: None,
            contract_allowlist: Some(allowlist),
        }
    }

    fn temp_audit() -> (tempfile::TempDir, AuditLog) {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::new(dir.path()).unwrap();
        (dir, audit)
    }

    #[tokio::test]
    async fn fork_dispatch_delivers_parent_canary_and_warm_cache_hints_to_connector() {
        let parent = test_parent(0);
        let parent_hash = parent.zone1_plus_history_sha256();
        let connector = CapturingConnector::new("Fork summary: canary confirmed.");
        let tools: Vec<Arc<dyn Tool>> = vec![Arc::new(DummyTool("read"))];
        let (_dir, audit) = temp_audit();

        let result = dispatch_subagent(
            &parent,
            &SubagentDispatchRequest::fork("Check the canary"),
            &connector,
            &tools,
            vec![Arc::new(AllowAllLayer)],
            audit,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            DriverConfig::new("orq"),
        )
        .await
        .expect("fork dispatch succeeds");

        assert_eq!(result.mode, SubagentMode::Fork);
        assert_eq!(result.fork_depth, 1);
        assert_eq!(result.inherited_prefix_sha256, parent_hash);
        assert_eq!(result.output.reason, TerminalReason::Completed);

        let sent = connector.requests();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].prompt.contains(PARENT_CANARY));
        assert!(sent[0].prompt.contains("Check the canary"));
        assert_eq!(
            sent[0].system_prompt.as_deref(),
            Some(parent.zone1.zone1_prefix())
        );
        assert_eq!(
            sent[0].prompt_cache_key.as_deref(),
            Some(parent.zone1.prompt_cache_key())
        );
        assert_eq!(
            sent[0].cache_control,
            Some(parent.zone1.cache_control().clone())
        );
        assert_eq!(sent[0].model.as_deref(), Some("claude-sonnet-4-6"));
    }

    #[tokio::test]
    async fn isolated_dispatch_hides_parent_canary_while_sharing_zone1_cache_key() {
        let parent = test_parent(0);
        let connector = CapturingConnector::new("Independent review complete.");
        let tools: Vec<Arc<dyn Tool>> = vec![Arc::new(DummyTool("read"))];
        let (_dir, audit) = temp_audit();
        let mut req = SubagentDispatchRequest::isolated("Blind review criteria: check diff.");
        req.require_blind_review = true;

        let result = dispatch_subagent(
            &parent,
            &req,
            &connector,
            &tools,
            vec![Arc::new(AllowAllLayer)],
            audit,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            DriverConfig::new("orq"),
        )
        .await
        .expect("isolated dispatch succeeds");

        assert_eq!(result.mode, SubagentMode::Isolated);
        assert_eq!(result.fork_depth, 0);
        assert_eq!(result.zone1_sha256, parent.zone1.zone1_sha256());
        assert_eq!(result.inherited_prefix_sha256, parent.zone1.zone1_sha256());

        let sent = connector.requests();
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].prompt.contains(PARENT_CANARY));
        assert!(!sent[0].prompt.contains("Parent root task"));
        assert!(sent[0]
            .prompt
            .contains("Blind review criteria: check diff."));
        assert_eq!(
            sent[0].prompt_cache_key.as_deref(),
            Some(parent.zone1.prompt_cache_key())
        );
    }

    #[tokio::test]
    async fn runtime_tool_call_outside_inherited_allowlist_is_denied_fail_closed() {
        let parent = test_parent(0); // allowlist = {"read"}
        let connector =
            CapturingConnector::new("```tool_call\n{\"name\":\"bash\",\"input\":{}}\n```");
        let tools: Vec<Arc<dyn Tool>> =
            vec![Arc::new(DummyTool("read")), Arc::new(DummyTool("bash"))];
        let (_dir, audit) = temp_audit();

        let result = dispatch_subagent(
            &parent,
            &SubagentDispatchRequest::fork("Try running bash"),
            &connector,
            &tools,
            vec![Arc::new(AllowAllLayer)],
            audit,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            DriverConfig::new("orq"),
        )
        .await
        .expect("dispatch starts; runtime cascade denies bash");

        assert_eq!(result.output.reason, TerminalReason::PermissionDenied);
        assert_eq!(result.output.tool_calls, 0);
        assert_eq!(result.output.tool_calls_denied, 1);
    }

    #[tokio::test]
    async fn nested_fork_depth_gt_1_fails_before_connector_is_contacted() {
        let parent = test_parent(MAX_FORK_DEPTH);
        let connector = CapturingConnector::new("should never run");
        let tools: Vec<Arc<dyn Tool>> = vec![Arc::new(DummyTool("read"))];
        let (_dir, audit) = temp_audit();

        let err = dispatch_subagent(
            &parent,
            &SubagentDispatchRequest::fork("Nested attempt"),
            &connector,
            &tools,
            vec![Arc::new(AllowAllLayer)],
            audit,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            DriverConfig::new("orq"),
        )
        .await
        .expect_err("nested fork must be rejected");

        assert!(matches!(
            err,
            SubagentDispatchError::ForkDepthExceeded {
                parent_depth: 1,
                max_depth: 1
            }
        ));
        assert_eq!(connector.requests().len(), 0);
    }

    #[test]
    fn cli_parses_subagent_mode_flag() {
        let cli = Cli::try_parse_from([
            "arcana",
            "run",
            "--cwd",
            "/tmp",
            "--prompt",
            "hello",
            "--subagent-mode",
            "isolated",
        ])
        .expect("parse isolated");
        assert!(matches!(
            cli.command,
            Some(Cmd::Run {
                subagent_mode: Some(SubagentModeArg::Isolated),
                ..
            })
        ));
        assert_eq!(
            SubagentMode::from(SubagentModeArg::Isolated),
            SubagentMode::Isolated
        );
        assert_eq!(
            SubagentMode::from(SubagentModeArg::Fork),
            SubagentMode::Fork
        );
    }
}
