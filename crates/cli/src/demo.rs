//! `arcana demo` — the Phase-C vertical-prototype composition root.
//!
//! Assembles the SAME real capability core the `DoD` integration test uses —
//! the [`Driver`], the multi-model
//! [`ModelPolicy`], and the
//! fused [`CapabilityExecutor`]
//! that owns the `ToolDispatcher`, the `PermissionCascade`, an empty
//! post-cascade `HookChain`, and the `AuditLog` (audit is a field of the fused
//! authorize→audit→execute transaction — single audit by construction) — and
//! drives one attempt → check → conclusion loop, printing three labelled phases.
//!
//! ## Demo-only scaffolding (NOT capability core)
//!
//! Two pieces in THIS module are deliberately demo-only composition-root
//! fixtures, explicitly permitted for this composition root (which forbids *new*
//! `Tool`/`ModelConnector` impls only in `arcana-core` / `arcana-connectors`
//! `src`):
//!
//! - `DemoConnector` — a canned, offline [`ModelConnector`] that replays two
//!   fixed turns so the default demo path is deterministic and needs no network
//!   or `ARCANA_MC_TOKEN`. It is NOT a capability-core connector and does not
//!   reimplement `arcana-connectors`.
//! - `DemoEchoTool` — a minimal real [`Tool`] (the core `EchoTool` lives in
//!   `crates/core/tests/` and is unreachable from `src`), so a genuine tool
//!   dispatch occurs through the real `ToolDispatcher` in the demo.
//!
//! The optional `--live` path swaps `DemoConnector` for the real
//! [`ModelConnectorClient`](arcana_connectors::ModelConnectorClient) when
//! `ARCANA_MC_TOKEN` is present, and falls back to the offline path otherwise.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arcana_core::agent_loop::{
    compact_history, history_to_compaction_entries, Driver, DriverConfig, FirstDispatchPromptV0,
    HistoryEntry, RunOutput,
};
use arcana_core::compaction::{
    compute_context_breakdown, AutoCompactConfig, CompactionConfigError, CompactionError,
    CompactionMode, CompactionOutcome, ContextBreakdown, ContextBreakdownInput, TokenizerMode,
};
use arcana_core::connector::{
    ConnectorError, ConnectorResponse, ExecuteRequest, FirstDispatchMeasurementV0, ModelConnector,
    PromptVariantV0, Usage,
};
use arcana_core::cost::CostTracker;
use arcana_core::dispatch::ModelPolicy;
use arcana_core::execution::CapabilityExecutor;
use arcana_core::hooks::audit::AuditLog;
use arcana_core::hooks::HookChain;
use arcana_core::permission::{
    AutoFromEnv, PermissionCascade, PermissionLayer, RuleLayer, SchemaLayer,
};
use arcana_core::prompt_budget::DEFAULT_CONTEXT_BUDGET_UTF16_UNITS;
use arcana_core::seams::EnvSeam;
use arcana_core::tool::{Tool, ToolDispatcher, ToolError, ToolInvocation, ToolOutput};
use async_trait::async_trait;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::permission_prompt::ReadlinePrompt;

/// Default small real task when the operator does not pass one. Carries a code
/// signal ("implement"/"rust") so turn-0 classifies as `Code` (expensive model)
/// and the post-tool turn as `Summarize` (cheap model) — two distinct ids.
const DEFAULT_TASK: &str = "implement a greeting in rust: echo the world back";

/// Entry point for the `arcana demo` subcommand. Assembles the full vertical
/// loop, prints the three labelled phases, and returns a process exit code
/// (`0` on `Completed`, non-zero otherwise — honest exit code).
#[must_use]
pub fn run_demo(
    task: Option<String>,
    live: bool,
    first_dispatch_measurement_json: Option<&str>,
    first_dispatch_connector: Option<&str>,
    first_dispatch_model: Option<&str>,
    first_dispatch_prompt: Option<String>,
) -> i32 {
    let task = task.unwrap_or_else(|| DEFAULT_TASK.to_owned());
    let measurement = match first_dispatch_measurement_json
        .map(parse_first_dispatch_measurement)
        .transpose()
    {
        Ok(measurement) => measurement,
        Err(err) => {
            eprintln!("arcana demo: invalid first-dispatch measurement: {err}");
            return 1;
        }
    };
    let route = match parse_first_dispatch_route(
        measurement.is_some(),
        first_dispatch_connector,
        first_dispatch_model,
    ) {
        Ok(route) => route,
        Err(err) => {
            eprintln!("arcana demo: invalid first-dispatch route: {err}");
            return 1;
        }
    };
    let Ok(prompt) = first_dispatch_prompt
        .map(FirstDispatchPromptV0::try_new)
        .transpose()
    else {
        eprintln!("arcana demo: invalid first-dispatch prompt");
        return 1;
    };
    if prompt.is_some() && measurement.is_none() {
        eprintln!("arcana demo: first-dispatch prompt requires measurement metadata");
        return 1;
    }
    if measurement.is_some() && !live {
        eprintln!("arcana demo: first-dispatch measurement requires --live");
        return 1;
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("arcana demo: failed to start async runtime: {err}");
            return 1;
        }
    };
    runtime.block_on(run_demo_async(&task, live, measurement, route, prompt))
}

/// Async body: build the components, run the driver, print the phases.
async fn run_demo_async(
    task: &str,
    live: bool,
    measurement: Option<FirstDispatchMeasurementV0>,
    route: Option<FirstDispatchRoute>,
    first_dispatch_prompt: Option<FirstDispatchPromptV0>,
) -> i32 {
    let measurement_requested = measurement.is_some();
    let expected_measurement = measurement.clone();

    // Isolated audit sink under the system temp dir; `AuditLog::new` creates it.
    let Some(session) = Session::build(
        live,
        measurement_requested,
        demo_audit_dir(),
        // ARAS-0062. This was DenyAll, which meant the demo never completed a
        // tool call: `PermissionCascade` is fail-closed, so the empty layer
        // list denied everything and the run always ended on PermissionDenied.
        // The command advertises itself as demonstrating "the full driver +
        // multi-model dispatch + tool dispatch + permission cascade + audit
        // loop"; what it actually demonstrated was a refusal.
        //
        // It now runs the SAME canonical Schema -> Rule -> Interactive cascade
        // the interactive session uses, so the cascade it shows is the real
        // one. Off a terminal that still denies by default —
        // `ARCANA_PERMISSION_AUTO` decides — which is correct: a demo must not
        // be the one path where permissions are waived.
        PermissionMode::Interactive,
    ) else {
        return 1;
    };

    // Ctrl-C during a live turn used to kill the process outright, leaving the
    // dispatch charged and unrecorded. `demo --live` is the most expensive
    // first thing a new user runs, so it is the one that most needs to survive
    // an interrupt long enough to say what it cost.
    let interrupt = crate::interrupt::Interrupt::install();
    let (cancel, turn_guard) = crate::interrupt::arm(interrupt.as_ref());
    let out = session
        .run_task(
            task,
            driver_config(measurement, route.as_ref(), first_dispatch_prompt),
            cancel,
        )
        .await;
    drop(turn_guard);

    if measurement_requested {
        let Some(observation) = out.first_dispatch_observation.as_ref() else {
            eprintln!(
                "arcana demo: Model Connector returned no first-dispatch observation; measurement is unproven"
            );
            return 1;
        };
        let Some(expected_measurement) = expected_measurement.as_ref() else {
            eprintln!("arcana demo: missing expected first-dispatch measurement");
            return 1;
        };
        let Some(expected_route) = route.as_ref() else {
            eprintln!("arcana demo: missing expected first-dispatch route");
            return 1;
        };
        match measurement_evidence_json(
            &format!("{:?}", out.reason),
            out.turns,
            observation,
            expected_measurement,
            expected_route,
        ) {
            Ok(encoded) => println!("{encoded}"),
            Err(err) => {
                eprintln!("arcana demo: invalid first-dispatch observation: {err}");
                return 1;
            }
        }
        return crate::interrupt::exit_code(out.reason);
    }

    // --- attempt → check → conclusion --------------------------------------
    let models = if out.selected_models.is_empty() {
        "<none>".to_owned()
    } else {
        out.selected_models.join(", ")
    };
    println!("=== ATTEMPT ===");
    println!("task: {task}");
    println!("models selected (in order): {models}");
    println!();
    println!("=== CHECK ===");
    println!("tool turns: {}", out.turns);
    println!("terminal verdict: {} ({:?})", out.reason, out.reason);
    // What the run cost. `demo --live` charged the account and printed nothing,
    // while the interactive session had shown per-turn spend all along — and it
    // is the command a first-time user is told to run, on the Code tier, so it
    // was the most expensive invocation and the only silent one. Offline runs
    // report zero because they are free, which is worth saying rather than
    // leaving the reader to assume it.
    // Offline runs must NOT print a dollar figure. The offline connector reports
    // a synthetic cost, and rendering it as money on a billing line invents a
    // charge that never happened — the opposite mistake to the silent one, and
    // worse on a metered product.
    if live && std::env::var("ARCANA_MC_TOKEN").is_ok() {
        let spend = crate::usage::TurnSpend::between(&crate::usage::zero_snapshot(), &out.cost);
        println!(
            "{}",
            crate::usage::turn_line(&spend, out.cost.total_cost_usd_micros)
        );
    } else {
        println!("cost: none — this was an offline run, nothing was charged");
    }
    println!();
    println!("=== CONCLUSION ===");
    println!(
        "final: {}",
        out.final_text.as_deref().unwrap_or("<no final text>")
    );
    println!("audit log: {}", session.audit_log_path().display());

    // `AuditLog` appends synchronously and flushes per record; the executor owns
    // it and drops at function scope end, so no explicit flush is required.

    crate::interrupt::exit_code(out.reason)
}

/// Project-local rule file, resolved relative to the current working
/// directory — mirrors `bootstrap`'s XDG-plus-project cascade.
const PROJECT_RULES_RELATIVE: &str = ".arcana/permissions.toml";

/// Audit sink used by `arcana demo`, under the per-user XDG state home.
pub const DEMO_AUDIT_DIR: &str = "demo";

/// Fallback when the XDG state home cannot be resolved.
const FALLBACK_STATE_DIR: &str = ".arcana-state";

/// Resolve `arcana demo`'s audit directory.
///
/// this used to be a FIXED path under the system temp dir. On a
/// shared host that is another user's to read or pre-create, and it broke the
/// command outright — a stale `/tmp/arcana-demo/audit.log` left by an earlier
/// run under a different umask (mode 664) made every later `arcana demo` fail
/// with "audit file has insecure permissions", because the audit writer
/// correctly refuses a world-readable log. A per-user state dir has neither
/// problem, and matches where the interactive session already writes.
#[must_use]
pub fn demo_audit_dir() -> PathBuf {
    xdg::BaseDirectories::with_prefix("arcana")
        .get_state_home()
        .unwrap_or_else(|| PathBuf::from(FALLBACK_STATE_DIR))
        .join(DEMO_AUDIT_DIR)
}

/// Which permission cascade a [`Session`] runs its tool calls through.
///
/// The cascade is **fail-closed**: it denies unless a layer explicitly allows,
/// so an empty layer list is a deny-all, NOT an allow-all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionMode {
    /// No layers — every tool call is denied by the cascade's fail-closed
    /// fall-through. This is what `arcana demo` has always used.
    DenyAll,
    /// The canonical `Schema → Rule → Interactive` chain: the operator is
    /// asked to approve tool calls on a TTY, and `ARCANA_PERMISSION_AUTO`
    /// decides off one (defaulting to deny).
    Interactive,
}

/// Build the canonical `Schema → Rule → Interactive` cascade for an
/// interactive session, over a dispatcher carrying this module's tools.
///
/// The `SchemaLayer` needs its own `Arc<ToolDispatcher>` because the executor
/// takes ownership of the one it dispatches through — the same split
/// `bootstrap::assemble_at` makes. A rule file that fails to parse degrades to
/// no rule layer rather than refusing to open a session; the interactive tail
/// still gates every call, so the cascade stays fail-closed.
fn interactive_cascade() -> PermissionCascade {
    let mut schema_dispatcher = ToolDispatcher::new();
    let _ = schema_dispatcher.register(Arc::new(DemoEchoTool));

    let mut layers: Vec<Arc<dyn PermissionLayer>> =
        vec![Arc::new(SchemaLayer::new(Arc::new(schema_dispatcher)))];

    match RuleLayer::load(
        RuleLayer::xdg_user_path().as_deref(),
        Some(Path::new(PROJECT_RULES_RELATIVE)),
    ) {
        Ok(rules) => layers.push(Arc::new(rules)),
        Err(err) => eprintln!("arcana: ignoring unreadable permission rules: {err}"),
    }

    let interactive: Arc<dyn PermissionLayer> = if std::io::stdin().is_terminal() {
        match ReadlinePrompt::with_terminal() {
            Ok(prompt) => Arc::new(prompt),
            Err(_) => Arc::new(AutoFromEnv::from_env()),
        }
    } else {
        Arc::new(AutoFromEnv::from_env())
    };
    layers.push(interactive);

    PermissionCascade::new(layers)
}

/// Deterministically render registered tool schemas for `/context` accounting.
fn render_tool_schemas(dispatcher: &ToolDispatcher) -> String {
    let mut out = String::new();
    for entry in dispatcher.sorted_tool_schemas() {
        let _ = writeln!(
            out,
            "{}: {} {}",
            entry.name,
            entry.description,
            entry.canonical_schema_json()
        );
    }
    out
}

/// The composed capability core: connector, fused executor, cost tracker, and
/// persistent REPL session state (conversation history and optional compaction
/// policy).
///
/// Extracted from `run_demo_async` so the interactive REPL drives the SAME
/// assembly instead of standing up a second one. The REPL builds this once and
/// then runs many tasks against it — which is the whole reason the composition
/// is separated from the per-task [`Driver`], since `Driver` borrows its
/// collaborators and is therefore cheap to construct per turn.
pub struct Session {
    connector: Box<dyn ModelConnector>,
    executor: CapabilityExecutor,
    cost: Arc<CostTracker>,
    audit_dir: PathBuf,
    history: Vec<HistoryEntry>,
    auto_compact: Option<AutoCompactConfig>,
    context_budget_units: usize,
    system_prompt: Option<String>,
    instructions_text: Option<String>,
    tools_text: String,
    last_model: Option<String>,
}

impl Session {
    /// Test-only view of the authority actually retained by this Session's
    /// executor after ownership transfer. It delegates to the stored executor
    /// and never caches constructor input.
    #[cfg(test)]
    pub(crate) fn admitted_authority_for_test(
        &self,
    ) -> Option<&arcana_core::contract_authority::VerifiedAuthoritySnapshot> {
        self.executor.admitted_authority()
    }

    /// Assemble the capability core against an audit sink at `audit_dir`.
    ///
    /// Loads optional compaction settings via
    /// [`AutoCompactConfig::from_env_if_configured`]: when neither
    /// `ARCANA_AUTO_COMPACT` nor `ARCANA_COMPACT_THRESHOLD` is set, legacy
    /// turn behaviour stays unchanged; invalid explicit values fail closed.
    ///
    /// Returns `None` when a component fails to initialise; the specific cause
    /// has already been reported on stderr, matching the surrounding
    /// exit-code-not-panic convention of this binary.
    #[must_use]
    pub fn build(
        live: bool,
        measurement_requested: bool,
        audit_dir: PathBuf,
        permissions: PermissionMode,
    ) -> Option<Self> {
        let auto_compact = match AutoCompactConfig::from_env_if_configured() {
            Ok(cfg) => cfg,
            Err(err) => {
                let refusal = CompactionError::InvalidConfig(err.to_string());
                eprintln!("arcana: {refusal}");
                return None;
            }
        };

        let connector = select_connector(live, measurement_requested)?;

        let mut dispatcher = ToolDispatcher::new();
        if let Err(err) = dispatcher.register(Arc::new(DemoEchoTool)) {
            eprintln!("arcana: tool registration failed: {err}");
            return None;
        }
        let tools_text = render_tool_schemas(&dispatcher);

        // An executor-OWNED AuditLog: in the C4 CapabilityExecutor the audit is
        // a field of the fused authorize→audit→execute transaction (single
        // audit by construction), not a composable ToolHook.
        let cascade = match permissions {
            PermissionMode::DenyAll => PermissionCascade::new(vec![]),
            PermissionMode::Interactive => interactive_cascade(),
        };
        let audit = match AuditLog::new(&audit_dir) {
            Ok(log) => log,
            Err(err) => {
                eprintln!("arcana: audit log setup failed: {err}");
                return None;
            }
        };

        // Fuse the capability core: the executor takes ownership of the
        // dispatcher, the cascade, an empty post-cascade HookChain, and the
        // AuditLog. The driver dispatches every tool THROUGH this executor.
        let executor = CapabilityExecutor::new(dispatcher, cascade, HookChain::new(), audit);

        Some(Self {
            connector,
            executor,
            cost: Arc::new(CostTracker::new()),
            audit_dir,
            history: Vec::new(),
            auto_compact,
            context_budget_units: DEFAULT_CONTEXT_BUDGET_UTF16_UNITS,
            system_prompt: None,
            instructions_text: None,
            tools_text,
            last_model: None,
        })
    }

    /// Assemble a session from parts the caller composed itself.
    ///
    /// `arcana run` needs a different tool set and a different permission
    /// cascade from `demo`'s, but must NOT get a different agent loop: this
    /// constructor is what lets it reuse `Session` — one connector, one fused
    /// executor, one append-only audit log — instead of standing up a second
    /// composition that would drift from the audited one.
    #[must_use]
    pub fn from_parts(
        connector: Box<dyn ModelConnector>,
        executor: CapabilityExecutor,
        cost: Arc<CostTracker>,
        audit_dir: PathBuf,
    ) -> Self {
        Self {
            connector,
            executor,
            cost,
            audit_dir,
            history: Vec::new(),
            auto_compact: None,
            context_budget_units: DEFAULT_CONTEXT_BUDGET_UTF16_UNITS,
            system_prompt: None,
            instructions_text: None,
            tools_text: String::new(),
            last_model: None,
        }
    }

    /// Configure an explicit optional [`AutoCompactConfig`] on this session.
    #[must_use]
    pub fn with_auto_compact(mut self, config: Option<AutoCompactConfig>) -> Self {
        self.auto_compact = config;
        self
    }

    /// Load optional compaction settings from an injectable [`EnvSeam`].
    ///
    /// # Errors
    ///
    /// Returns [`CompactionConfigError`] when `ARCANA_AUTO_COMPACT` or
    /// `ARCANA_COMPACT_THRESHOLD` holds an invalid value.
    pub fn with_auto_compact_from_env_seam(
        mut self,
        env: &dyn EnvSeam,
    ) -> Result<Self, CompactionConfigError> {
        self.auto_compact = AutoCompactConfig::from_env_seam_if_configured(env)?;
        Ok(self)
    }

    /// Override the session's UTF-16 context budget used by REPL turns,
    /// `/context`, and `/compact`.
    #[must_use]
    pub const fn with_context_budget(mut self, budget_utf16: usize) -> Self {
        self.context_budget_units = budget_utf16;
        self
    }

    /// Pre-seed persistent session conversation history (including rigid items).
    #[must_use]
    pub fn with_history(mut self, history: Vec<HistoryEntry>) -> Self {
        self.history = history;
        self
    }

    /// Supply rendered tool schema text for `/context` accounting.
    #[must_use]
    pub fn with_tools_text(mut self, tools_text: impl Into<String>) -> Self {
        self.tools_text = tools_text.into();
        self
    }

    /// Supply system prompt text for `/context` accounting.
    #[must_use]
    pub fn with_system_prompt(mut self, system_prompt: impl Into<String>) -> Self {
        self.system_prompt = Some(system_prompt.into());
        self
    }

    /// Supply static instructions text for `/context` accounting.
    #[must_use]
    pub fn with_instructions_text(mut self, instructions_text: impl Into<String>) -> Self {
        self.instructions_text = Some(instructions_text.into());
        self
    }

    /// Borrow the retained REPL conversation history.
    #[must_use]
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }

    /// Mutably borrow the retained REPL conversation history.
    pub fn history_mut(&mut self) -> &mut Vec<HistoryEntry> {
        &mut self.history
    }

    /// Borrow the optional configured [`AutoCompactConfig`].
    #[must_use]
    pub const fn auto_compact_config(&self) -> Option<&AutoCompactConfig> {
        self.auto_compact.as_ref()
    }

    /// Effective UTF-16 context budget currently tracked by this session.
    #[must_use]
    pub const fn context_budget_units(&self) -> usize {
        self.context_budget_units
    }

    /// Most recently selected model id, when at least one REPL turn has run.
    #[must_use]
    pub fn last_model(&self) -> Option<&str> {
        self.last_model.as_deref()
    }

    /// Compaction policy used for `/context` display and `/compact` execution.
    ///
    /// When neither `ARCANA_AUTO_COMPACT` nor `ARCANA_COMPACT_THRESHOLD` was
    /// configured, automatic threshold compaction is disabled (legacy guard
    /// only), while manual `/compact` always remains available.
    fn effective_compaction_config(&self) -> AutoCompactConfig {
        self.auto_compact
            .clone()
            .unwrap_or_else(|| AutoCompactConfig {
                enabled: false,
                ..AutoCompactConfig::default()
            })
    }

    /// Compute the 6-section [`ContextBreakdown`] for the current session state.
    #[must_use]
    pub fn context_breakdown(
        &self,
        model: Option<&str>,
        tokenizer: TokenizerMode,
    ) -> ContextBreakdown {
        let entries = history_to_compaction_entries(&self.history);
        let config = self.effective_compaction_config();
        let input = ContextBreakdownInput {
            model: model.or(self.last_model.as_deref()),
            budget_utf16: Some(self.context_budget_units),
            system_text: self.system_prompt.as_deref().unwrap_or(""),
            instructions_text: self.instructions_text.as_deref().unwrap_or(""),
            tools_text: &self.tools_text,
            entries: &entries,
        };
        compute_context_breakdown(&input, &config, tokenizer)
    }

    /// Render the tabular `/context` summary for the current session state.
    #[must_use]
    pub fn render_context_table(&self, model: Option<&str>, tokenizer: TokenizerMode) -> String {
        let config = self.effective_compaction_config();
        let breakdown = self.context_breakdown(model, tokenizer);
        breakdown.render_table(&config)
    }

    /// Manually compact episodic history in place, optionally preserving
    /// entries matching `focus`.
    ///
    /// Manual compaction always executes even when `ARCANA_AUTO_COMPACT=0`,
    /// while refusing fail-closed if rigid context alone exceeds the
    /// compaction target.
    ///
    /// # Errors
    ///
    /// Propagates [`CompactionError`] from [`compact_history`] without
    /// modifying retained history.
    pub fn compact(&mut self, focus: Option<&str>) -> Result<CompactionOutcome, CompactionError> {
        let config = self.effective_compaction_config();
        compact_history(
            &mut self.history,
            self.context_budget_units,
            &config,
            CompactionMode::Manual { focus },
        )
    }

    /// Drive one single-turn / non-REPL task through the shared core.
    ///
    /// A fresh [`Driver`] per task is deliberate: it borrows the connector and
    /// executor, so successive turns reuse the one assembled core (and its one
    /// append-only audit log) while each run gets its own config. The
    /// [`CostTracker`] handle is cloned, so spend accumulates ACROSS turns
    /// rather than resetting per turn.
    pub async fn run_task(
        &self,
        task: &str,
        mut config: DriverConfig,
        cancel: CancellationToken,
    ) -> RunOutput {
        if config.auto_compact.is_none() {
            config.auto_compact.clone_from(&self.auto_compact);
        }
        let driver = Driver::new(
            self.connector.as_ref(),
            &self.executor,
            Arc::clone(&self.cost),
            cancel,
            config,
        );
        driver.run(task).await
    }

    /// Drive one interactive REPL turn against this session's persistent
    /// conversation history, updating `self.history` in place via
    /// [`Driver::run_with_history_mut`].
    pub async fn run_repl_turn(
        &mut self,
        task: &str,
        mut config: DriverConfig,
        cancel: CancellationToken,
    ) -> RunOutput {
        if config.auto_compact.is_none() {
            config.auto_compact.clone_from(&self.auto_compact);
        }
        self.context_budget_units = config.context_budget_units;
        if self.system_prompt.is_none() {
            self.system_prompt.clone_from(&config.system_prompt);
        }
        if self
            .history
            .iter()
            .any(|entry| matches!(entry, HistoryEntry::Task(_)))
        {
            self.history.push(HistoryEntry::Injected(task.to_owned()));
        } else {
            self.history.push(HistoryEntry::Task(task.to_owned()));
        }
        let driver = Driver::new(
            self.connector.as_ref(),
            &self.executor,
            Arc::clone(&self.cost),
            cancel,
            config,
        );
        let out = driver.run_with_history_mut(&mut self.history).await;
        if let Some(last) = out.selected_models.last() {
            self.last_model = Some(last.clone());
        }
        out
    }

    /// Path of the append-only audit log this session writes to.
    #[must_use]
    pub fn audit_log_path(&self) -> PathBuf {
        self.audit_dir.join("audit.log")
    }
}

/// Select the offline demo or real production connector.
///
/// **A requested `--live` that cannot go live is an error, not a fallback.**
/// It used to print `(live requested but unavailable: ...; using offline
/// demo)` and carry on: the offline connector replays two canned turns, so
/// the run completed, exited `0`, and — because `--live` and a token were
/// both present — printed a dollar figure for a dispatch that never left the
/// machine. A caller reading the exit code learned that a live run had
/// succeeded. Every part of that was false, and none of it was visible
/// without reading the first line of output.
///
/// The production base-URL pin inside `try_from_env` is untouched: it is a
/// deliberate control, and the fix is to report that it refused, not to
/// loosen it.
fn select_connector(live: bool, measurement_requested: bool) -> Option<Box<dyn ModelConnector>> {
    if !live {
        if measurement_requested {
            eprintln!(
                "arcana: first-dispatch measurement requires ARCANA_MC_TOKEN and never falls back offline"
            );
            return None;
        }
        return Some(Box::new(DemoConnector::new()));
    }
    if std::env::var("ARCANA_MC_TOKEN").is_err() {
        if measurement_requested {
            // Measurement keeps its own sentence: its readers are looking for
            // the guarantee by name, not for the generic cause.
            eprintln!(
                "arcana: first-dispatch measurement requires ARCANA_MC_TOKEN and never falls back offline"
            );
        } else {
            eprintln!(
                "arcana: --live was requested but ARCANA_MC_TOKEN is unset, so the run cannot go \
                 live. Set the key, or re-run without --live for the offline demo."
            );
        }
        return None;
    }
    match arcana_connectors::ModelConnectorClient::try_from_env() {
        Ok(client) => {
            if !measurement_requested {
                println!("(live path: routing through the real Model Connector)");
            }
            Some(Box::new(client))
        }
        Err(err) if measurement_requested => {
            eprintln!(
                "arcana: first-dispatch measurement requires the live Model Connector and never \
                 falls back offline: {err}"
            );
            None
        }
        Err(err) => {
            eprintln!(
                "arcana: --live was requested but the Model Connector is unavailable: {err}. \
                 Nothing was run and nothing was charged."
            );
            None
        }
    }
}

const MEASUREMENT_INPUT_KEYS: [&str; 7] = [
    "caseId",
    "commandId",
    "corpusId",
    "replayIndex",
    "roleId",
    "taskClassId",
    "variant",
];

fn parse_first_dispatch_measurement(
    serialized: &str,
) -> Result<FirstDispatchMeasurementV0, String> {
    let value: Value = serde_json::from_str(serialized).map_err(|_| "invalid JSON".to_owned())?;
    let object = value
        .as_object()
        .ok_or_else(|| "root must be an object".to_owned())?;
    let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    if keys != MEASUREMENT_INPUT_KEYS {
        return Err("unexpected or missing field".to_owned());
    }
    let text = |key: &str| {
        object
            .get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{key} must be a string"))
    };
    let replay_index = object
        .get("replayIndex")
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| matches!(value, 1 | 2))
        .ok_or_else(|| "replayIndex must be 1 or 2".to_owned())?;
    let variant = match text("variant")? {
        "baseline" => PromptVariantV0::Baseline,
        "compiled" => PromptVariantV0::Compiled,
        _ => return Err("variant must be baseline or compiled".to_owned()),
    };
    FirstDispatchMeasurementV0::try_new(
        text("corpusId")?,
        text("caseId")?,
        text("roleId")?,
        text("taskClassId")?,
        text("commandId")?,
        replay_index,
        variant,
    )
    .map_err(|err| err.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FirstDispatchRoute {
    connector_id: String,
    model_id: String,
}

fn parse_first_dispatch_route(
    measurement_requested: bool,
    connector_id: Option<&str>,
    model_id: Option<&str>,
) -> Result<Option<FirstDispatchRoute>, String> {
    match (measurement_requested, connector_id, model_id) {
        (false, None, None) => Ok(None),
        (false, _, _) => Err("route identifiers require a measurement".to_owned()),
        (true, Some(connector_id), Some(model_id))
            if is_identifier_text(connector_id, 50) && is_identifier_text(model_id, 100) =>
        {
            Ok(Some(FirstDispatchRoute {
                connector_id: connector_id.to_owned(),
                model_id: model_id.to_owned(),
            }))
        }
        (true, None, _) => Err("missing --first-dispatch-connector".to_owned()),
        (true, _, None) => Err("missing --first-dispatch-model".to_owned()),
        (true, _, _) => Err("connector or model is not a closed identifier".to_owned()),
    }
}

fn driver_config(
    measurement: Option<FirstDispatchMeasurementV0>,
    route: Option<&FirstDispatchRoute>,
    first_dispatch_prompt: Option<FirstDispatchPromptV0>,
) -> DriverConfig {
    // This is a CONNECTOR id, not a route label: it goes straight onto the
    // wire via `ExecuteRequest`. "arcana-demo" is not a connector, so the
    // server answered `404 Connector "arcana-demo" not found` and every live
    // demo run died as `ConnectorFatal`.
    //
    // A measurement route supplies a real connector id and is untouched below,
    // so per-route dispatch — and the multi-model behaviour this command exists
    // to demonstrate — works exactly as before. Only the fallback for a plain
    // `demo --live` needed a real id, and `orq` is the one every working path
    // already uses (`kb_read.rs` names it as a constant and asserts on it).
    let mut config = DriverConfig::new(route.map_or("orq", |measurement_route| {
        measurement_route.connector_id.as_str()
    }));
    if let Some(measurement_route) = route {
        config.policy = ModelPolicy::single_model(&measurement_route.model_id);
    }
    config.first_dispatch_measurement = measurement;
    config.first_dispatch_prompt = first_dispatch_prompt;
    config
}

const OBSERVATION_KEYS: [&str; 16] = [
    "authorization",
    "connector",
    "connectorResponseId",
    "evidenceStatus",
    "latencyMs",
    "measurement",
    "model",
    "observationBoundary",
    "observationId",
    "outcome",
    "persistence",
    "receiptDigestSha256",
    "requestPayloadBytes",
    "requestPayloadDigestSha256",
    "usage",
    "version",
];
const USAGE_KEYS: [&str; 6] = [
    "cachedInputTokens",
    "costUsd",
    "inputTokens",
    "outputTokens",
    "source",
    "totalTokens",
];

fn exact_object<'a>(value: &'a Value, expected_keys: &[&str]) -> Option<&'a Map<String, Value>> {
    let object = value.as_object()?;
    if object.len() != expected_keys.len()
        || expected_keys.iter().any(|key| !object.contains_key(*key))
    {
        return None;
    }
    Some(object)
}

fn is_lower_sha256(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn is_uuid(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        let bytes = text.as_bytes();
        bytes.len() == 36
            && [8, 13, 18, 23]
                .into_iter()
                .all(|index| bytes[index] == b'-')
            && bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| [8, 13, 18, 23].contains(&index) || byte.is_ascii_hexdigit())
            && matches!(bytes[14], b'1'..=b'5')
            && matches!(bytes[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
    })
}

fn is_identifier_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':' | b'/')
        })
}

fn is_identifier(value: &Value, max_bytes: usize) -> bool {
    value
        .as_str()
        .is_some_and(|text| is_identifier_text(text, max_bytes))
}

fn canonical_receipt_digest(value: &Value) -> Result<String, String> {
    let mut claims = value.clone();
    let object = claims
        .as_object_mut()
        .ok_or_else(|| "observation must be an object".to_owned())?;
    object.remove("receiptDigestSha256");
    let encoded = serde_json_canonicalizer::to_vec(&claims)
        .map_err(|_| "canonicalization failed".to_owned())?;
    let digest = Sha256::digest(encoded);
    Ok(digest.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

fn validated_observation(
    observation: &arcana_core::connector::UnverifiedFirstDispatchObservationV0,
    expected_measurement: &FirstDispatchMeasurementV0,
    expected_route: &FirstDispatchRoute,
) -> Result<Value, String> {
    let value = observation.as_value();
    let object = exact_object(value, &OBSERVATION_KEYS)
        .ok_or_else(|| "unexpected or missing observation field".to_owned())?;
    let expected = serde_json::to_value(expected_measurement)
        .map_err(|_| "expected measurement serialization failed".to_owned())?;
    let usage = exact_object(&object["usage"], &USAGE_KEYS)
        .ok_or_else(|| "unexpected or missing usage field".to_owned())?;
    let outcome_valid = object["outcome"]
        .as_str()
        .is_some_and(|status| matches!(status, "success" | "error" | "timeout" | "rate_limited"));
    let usage_numbers_valid = ["inputTokens", "outputTokens", "totalTokens"]
        .into_iter()
        .all(|key| usage[key].as_u64().is_some())
        && usage["cachedInputTokens"].is_null()
        && usage["costUsd"]
            .as_f64()
            .is_some_and(|cost| cost.is_finite() && cost >= 0.0);
    if object["version"] != "first-dispatch-observation/v0"
        || !is_uuid(&object["observationId"])
        || object["measurement"] != expected
        || !is_identifier(&object["connector"], 256)
        || !is_identifier(&object["model"], 256)
        || object["connector"].as_str() != Some(expected_route.connector_id.as_str())
        || object["model"].as_str() != Some(expected_route.model_id.as_str())
        || !is_uuid(&object["connectorResponseId"])
        || !is_lower_sha256(&object["requestPayloadDigestSha256"])
        || object["requestPayloadBytes"]
            .as_u64()
            .is_none_or(|bytes| bytes == 0)
        || object["observationBoundary"] != "model-connector/service/pre-adapter-v0"
        || !usage_numbers_valid
        || usage["source"] != "CONNECTOR_RESPONSE_UNVERIFIED"
        || object["latencyMs"].as_u64().is_none()
        || !outcome_valid
        || object["persistence"] != "MODEL_CONNECTOR_POSTGRESQL"
        || object["evidenceStatus"] != "PERSISTED_PRE_ADAPTER_OBSERVATION"
        || object["authorization"] != "NOT_AUTHORIZED"
        || !is_lower_sha256(&object["receiptDigestSha256"])
        || object["receiptDigestSha256"].as_str() != Some(&canonical_receipt_digest(value)?)
    {
        return Err("observation does not match the closed receipt contract".to_owned());
    }
    Ok(value.clone())
}

fn measurement_evidence_json(
    terminal_reason: &str,
    turns: u32,
    observation: &arcana_core::connector::UnverifiedFirstDispatchObservationV0,
    expected_measurement: &FirstDispatchMeasurementV0,
    expected_route: &FirstDispatchRoute,
) -> Result<String, String> {
    let receipt = validated_observation(observation, expected_measurement, expected_route)?;
    serde_json::to_string(&json!({
        "terminalReason": terminal_reason,
        "turns": turns,
        "firstDispatchObservation": receipt,
    }))
    .map_err(|_| "evidence serialization failed".to_owned())
}

// ---------------------------------------------------------------------------
// Demo scaffolding — offline canned connector (NOT a capability-core connector)
// ---------------------------------------------------------------------------

/// Demo-only, offline [`ModelConnector`]: replays a fixed two-turn script — a
/// tool-call turn (Code step) then a final answer (Summarize step) — so the
/// default demo path is deterministic with no network and no `ARCANA_MC_TOKEN`.
///
/// This is composition-root scaffolding, permitted here by design; it is
/// NOT part of the capability core and does not reimplement `arcana-connectors`.
struct DemoConnector {
    turns: Vec<ConnectorResponse>,
    idx: AtomicUsize,
}

impl DemoConnector {
    fn new() -> Self {
        Self {
            turns: vec![
                canned_response(&tool_call_fence("echo", &json!({ "text": "world" })), 0.001),
                canned_response("greeting complete: hello world", 0.001),
            ],
            idx: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl ModelConnector for DemoConnector {
    async fn execute(&self, _req: ExecuteRequest) -> Result<ConnectorResponse, ConnectorError> {
        let i = self.idx.fetch_add(1, Ordering::Relaxed);
        // Bounded to the last turn so any extra loop iteration re-emits the
        // final answer (never out-of-range, never a panic).
        let last = self.turns.len().saturating_sub(1);
        match self.turns.get(i.min(last)) {
            Some(resp) => Ok(resp.clone()),
            None => Err(ConnectorError::Transport(
                "demo connector has no scripted turns".to_owned(),
            )),
        }
    }
}

/// Build a canned success [`ConnectorResponse`] carrying `result` and `cost`.
fn canned_response(result: &str, cost_usd: f64) -> ConnectorResponse {
    ConnectorResponse {
        id: "demo-id".to_owned(),
        connector: "arcana-demo".to_owned(),
        model: "demo-model".to_owned(),
        result: result.to_owned(),
        usage: Usage {
            input_tokens: 3,
            output_tokens: 5,
            total_tokens: 8,
            cost_usd,
            ..Usage::default()
        },
        latency_ms: 1,
        status: "success".to_owned(),
        error: None,
        first_dispatch_observation: None,
        finish_reason: None,
    }
}

/// Render the driver-recognised `tool_call` fenced block for the demo script.
fn tool_call_fence(name: &str, input: &Value) -> String {
    let payload = json!({ "name": name, "input": input });
    format!("```tool_call\n{payload}\n```")
}

// ---------------------------------------------------------------------------
// Demo scaffolding — a minimal real tool (core EchoTool is not reachable here)
// ---------------------------------------------------------------------------

/// Demo-only minimal real [`Tool`]: echoes its input back as content, so a
/// genuine dispatch occurs through the real `ToolDispatcher`. The core
/// `EchoTool` lives in `crates/core/tests/` and is unreachable from `src`, so
/// this equivalent demo fixture is defined in the CLI composition root
/// (permitted for this prototype). It is NOT a capability-core tool.
struct DemoEchoTool;

#[async_trait]
impl Tool for DemoEchoTool {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn description(&self) -> &'static str {
        "demo fixture: echoes its input back as content"
    }

    fn input_schema(&self) -> Value {
        json!({ "type": "object" })
    }

    async fn execute(&self, invocation: ToolInvocation) -> Result<ToolOutput, ToolError> {
        let input = invocation.into_input();
        Ok(ToolOutput {
            content: format!("echo:{input}"),
            metadata: None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const INPUT: &str = r#"{
        "corpusId":"corpus-v0",
        "caseId":"case-007",
        "roleId":"developer",
        "taskClassId":"code-change",
        "commandId":"implement",
        "replayIndex":2,
        "variant":"compiled"
    }"#;

    fn observation_value(measurement: &FirstDispatchMeasurementV0) -> Value {
        let mut value = json!({
            "version": "first-dispatch-observation/v0",
            "observationId": "00000000-0000-4000-8000-000000000001",
            "measurement": serde_json::to_value(measurement).expect("serialize measurement"),
            "connector": "claude-code",
            "model": "sonnet-4.6",
            "connectorResponseId": "10000000-0000-4000-8000-000000000001",
            "requestPayloadDigestSha256": "a".repeat(64),
            "requestPayloadBytes": 128,
            "observationBoundary": "model-connector/service/pre-adapter-v0",
            "usage": {
                "inputTokens": 10,
                "cachedInputTokens": null,
                "outputTokens": 2,
                "totalTokens": 12,
                "costUsd": 0.001,
                "source": "CONNECTOR_RESPONSE_UNVERIFIED"
            },
            "latencyMs": 42,
            "outcome": "success",
            "persistence": "MODEL_CONNECTOR_POSTGRESQL",
            "evidenceStatus": "PERSISTED_PRE_ADAPTER_OBSERVATION",
            "authorization": "NOT_AUTHORIZED",
            "receiptDigestSha256": "0".repeat(64)
        });
        let digest = canonical_receipt_digest(&value).expect("digest receipt");
        value["receiptDigestSha256"] = Value::String(digest);
        value
    }

    fn observation_from(
        value: Value,
    ) -> arcana_core::connector::UnverifiedFirstDispatchObservationV0 {
        serde_json::from_value(value).expect("deserialize opaque observation")
    }

    #[test]
    fn parses_the_closed_identifier_only_measurement_input() {
        let measurement = parse_first_dispatch_measurement(INPUT).expect("valid input");
        let value = serde_json::to_value(measurement).expect("serialize measurement");

        assert_eq!(value["version"], "first-dispatch-measurement/v0");
        assert_eq!(
            value["adapterBoundary"],
            "arcana-agent-system/driver/first-dispatch-v0"
        );
        assert_eq!(value["variant"], "compiled");
        assert_eq!(value["replayIndex"], 2);
        assert!(value.get("prompt").is_none());
        assert!(value.get("token").is_none());
        assert!(value.get("authorization").is_none());
    }

    #[test]
    fn rejects_an_invented_field_and_out_of_manifest_replays() {
        let invented = INPUT.replace(
            "\"variant\":\"compiled\"",
            "\"variant\":\"compiled\",\"prompt\":\"not allowed\"",
        );
        let zero = INPUT.replace("\"replayIndex\":2", "\"replayIndex\":0");
        let third = INPUT.replace("\"replayIndex\":2", "\"replayIndex\":3");

        assert!(parse_first_dispatch_measurement(&invented).is_err());
        assert!(parse_first_dispatch_measurement(&zero).is_err());
        assert!(parse_first_dispatch_measurement(&third).is_err());
    }

    #[test]
    fn driver_config_carries_the_parsed_measurement_to_the_real_driver_seam() {
        let measurement = parse_first_dispatch_measurement(INPUT).expect("valid input");
        let expected = serde_json::to_value(&measurement).expect("serialize expected");
        let route = FirstDispatchRoute {
            connector_id: "claude-code".to_owned(),
            model_id: "sonnet-4.6".to_owned(),
        };
        let config = driver_config(Some(measurement), Some(&route), None);
        let actual = serde_json::to_value(config.first_dispatch_measurement)
            .expect("serialize configured measurement");

        assert_eq!(actual, expected);
        assert_eq!(config.connector_id, "claude-code");
        assert_eq!(
            config
                .policy
                .select(arcana_core::dispatch::TaskType::Code)
                .model_id,
            "sonnet-4.6"
        );
    }

    #[test]
    fn emits_one_validated_json_record_for_a_closed_receipt() {
        let measurement = parse_first_dispatch_measurement(INPUT).expect("valid input");
        let observation = observation_from(observation_value(&measurement));
        let route = FirstDispatchRoute {
            connector_id: "claude-code".to_owned(),
            model_id: "sonnet-4.6".to_owned(),
        };

        let encoded = measurement_evidence_json("Completed", 1, &observation, &measurement, &route)
            .expect("valid receipt emits");
        let value: Value = serde_json::from_str(&encoded).expect("single JSON record");

        assert_eq!(value["terminalReason"], "Completed");
        assert_eq!(
            value["firstDispatchObservation"]["authorization"],
            "NOT_AUTHORIZED"
        );
        assert!(value.get("finalText").is_none());
    }

    #[test]
    fn rejects_malformed_mismatched_or_leaky_receipts() {
        let measurement = parse_first_dispatch_measurement(INPUT).expect("valid input");
        let route = FirstDispatchRoute {
            connector_id: "claude-code".to_owned(),
            model_id: "sonnet-4.6".to_owned(),
        };
        let empty = observation_from(json!({}));
        let mut leaky_value = observation_value(&measurement);
        leaky_value["prompt"] = json!("secret-sentinel");
        leaky_value["receiptDigestSha256"] =
            Value::String(canonical_receipt_digest(&leaky_value).expect("digest leaky receipt"));
        let leaky = observation_from(leaky_value);
        let mut mismatched_value = observation_value(&measurement);
        mismatched_value["measurement"]["caseId"] = json!("different-case");
        mismatched_value["receiptDigestSha256"] = Value::String(
            canonical_receipt_digest(&mismatched_value).expect("digest mismatched receipt"),
        );
        let mismatched = observation_from(mismatched_value);
        let mut bad_digest_value = observation_value(&measurement);
        bad_digest_value["receiptDigestSha256"] = Value::String("f".repeat(64));
        let bad_digest = observation_from(bad_digest_value);
        let mut poisoned_identifier_value = observation_value(&measurement);
        poisoned_identifier_value["connectorResponseId"] =
            json!("secret model output is printable but not an identifier");
        poisoned_identifier_value["receiptDigestSha256"] = Value::String(
            canonical_receipt_digest(&poisoned_identifier_value)
                .expect("digest poisoned identifier receipt"),
        );
        let poisoned_identifier = observation_from(poisoned_identifier_value);
        let mut wrong_connector_value = observation_value(&measurement);
        wrong_connector_value["connector"] = json!("openrouter");
        wrong_connector_value["receiptDigestSha256"] = Value::String(
            canonical_receipt_digest(&wrong_connector_value).expect("digest wrong connector"),
        );
        let wrong_connector = observation_from(wrong_connector_value);
        let mut wrong_model_value = observation_value(&measurement);
        wrong_model_value["model"] = json!("another-model");
        wrong_model_value["receiptDigestSha256"] = Value::String(
            canonical_receipt_digest(&wrong_model_value).expect("digest wrong model"),
        );
        let wrong_model = observation_from(wrong_model_value);

        for observation in [
            &empty,
            &leaky,
            &mismatched,
            &bad_digest,
            &poisoned_identifier,
            &wrong_connector,
            &wrong_model,
        ] {
            assert!(
                measurement_evidence_json("Completed", 1, observation, &measurement, &route)
                    .is_err()
            );
        }
    }

    #[test]
    fn canonical_receipt_numbers_match_ecmascript_json_stringify() {
        let value = json!({
            "costUsd": 0.000_003,
            "large": 100_000_000_000_000_000_000_f64,
            "receiptDigestSha256": "not-part-of-the-preimage"
        });
        let encoded = serde_json_canonicalizer::to_string(&value).expect("canonical JSON");

        assert_eq!(
            encoded,
            r#"{"costUsd":0.000003,"large":100000000000000000000,"receiptDigestSha256":"not-part-of-the-preimage"}"#
        );
        assert_eq!(
            canonical_receipt_digest(&value).expect("receipt digest"),
            "a5886e750a52e7959d64996b7fe7dc7abbc6d6c38a3774c71d5b6890dfbe8d89"
        );
    }
}
