//! Commit 2 acceptance and invariant tests for `agent_loop` compaction wiring.
//!
//! Covers:
//! - Byte-for-byte preservation of legacy `Driver` behaviour when both
//!   `ARCANA_AUTO_COMPACT` and `ARCANA_COMPACT_THRESHOLD` are absent;
//! - One-plain-sentence actionable user guidance on every refused compaction;
//! - Threshold auto-compaction wired into `Driver::fit_request` landing within
//!   `[compaction_floor, compaction_target]` and `<= MC_FIELD_MAX_UTF16_UNITS`;
//! - Byte-identical preservation of `HistoryEntry::Rigid`, `HistoryEntry::Task`,
//!   and immutable system contract headers across multi-cycle runs;
//! - Fail-closed `RIGID_OVER_BUDGET` and invalid `AutoCompactConfig` handling;
//! - `ARCANA_AUTO_COMPACT=0` skipping auto-compaction while manual
//!   `compact_history` continues to work;
//! - Multi-turn history persistence via `Driver::run_with_history_mut` and
//!   `Driver::run_returning_history`;
//! - Consistency of custom `AutoCompactConfig::with_rigid_kinds` across
//!   `compact_entries` and `compute_context_breakdown`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::doc_markdown
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arcana_core::agent_loop::{
    compact_history, guard_context, history_to_compaction_entries, ContextVerdict, Driver,
    DriverConfig, HistoryEntry, TerminalReason,
};
use arcana_core::compaction::{
    compact_entries, compute_context_breakdown, AutoCompactConfig, CompactionEntry,
    CompactionError, CompactionMode, CompactionStatus, ContextBreakdownInput, EpisodicEntry,
    RigidEntry, RigidKind, TokenizerMode, ENV_AUTO_COMPACT, ENV_COMPACT_THRESHOLD,
};
use arcana_core::cost::CostTracker;
use arcana_core::hooks::HookChain;
use arcana_core::prompt_budget::{
    compaction_floor, compaction_target, fits, utf16_units, MC_FIELD_MAX_UTF16_UNITS,
};
use arcana_core::seams::EnvSeam;
use arcana_core::tool::ToolDispatcher;
use serde_json::json;
use tokio_util::sync::CancellationToken;

use common::{allow_cascade, response, tool_call_result, EchoTool, ScriptedConnector};

#[derive(Debug, Default)]
struct FakeEnv(BTreeMap<String, String>);

impl FakeEnv {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn set(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_owned(), value.to_owned());
    }
}

impl EnvSeam for FakeEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }
}

fn echo_call(text: &str) -> String {
    tool_call_result("echo", json!({ "text": text }))
}

fn build_seeded_history(task: &str, turns: usize, body_len: usize) -> Vec<HistoryEntry> {
    let mut history = vec![HistoryEntry::Task(task.to_owned())];
    for turn in 0..turns {
        history.push(HistoryEntry::Assistant(format!(
            "turn-{turn}: {}",
            "analysis ".repeat((body_len / 9).max(1))
        )));
        history.push(HistoryEntry::ToolCall {
            name: "echo".to_owned(),
            input: json!({ "text": format!("call-{turn}") }).to_string(),
        });
        history.push(HistoryEntry::ToolResult {
            name: "echo".to_owned(),
            content: format!("HEAD-{turn} {} TAIL-{turn}", "x".repeat(body_len)),
        });
    }
    history
}

fn assert_single_plain_action_sentence(sentence: &str) {
    assert!(!sentence.is_empty(), "guidance sentence must not be empty");
    assert!(
        sentence.ends_with('.'),
        "guidance must end with a period: {sentence}"
    );
    let periods = sentence.chars().filter(|&ch| ch == '.').count();
    assert_eq!(
        periods, 1,
        "guidance must be exactly one plain sentence (found {periods} periods): {sentence}"
    );
    assert!(
        !sentence.contains('\n'),
        "guidance must be a single line: {sentence}"
    );
    let lower = sentence.to_ascii_lowercase();
    for banned in ["honest", "fair", "transparent", "ecosystem", "rustagent"] {
        assert!(
            !lower.contains(banned),
            "forbidden wording `{banned}` in guidance: {sentence}"
        );
    }
}

async fn run_scripted_with_history(
    replies: Vec<String>,
    config: DriverConfig,
    initial_history: Vec<HistoryEntry>,
) -> (
    arcana_core::agent_loop::RunWithHistory,
    Vec<arcana_core::connector::ExecuteRequest>,
) {
    let connector = ScriptedConnector::new(replies.iter().map(|t| response(t, 0.0)).collect());
    let mut dispatcher = ToolDispatcher::new();
    dispatcher
        .register(Arc::new(EchoTool))
        .expect("register echo");
    let (executor, _audit_dir) =
        common::test_executor(dispatcher, allow_cascade(), HookChain::new());
    let driver = Driver::new(
        &connector,
        &executor,
        Arc::new(CostTracker::new()),
        CancellationToken::new(),
        config,
    );
    let out = driver.run_returning_history(initial_history).await;
    let requests = connector.requests();
    (out, requests)
}

#[tokio::test]
async fn absent_compaction_env_vars_preserve_legacy_driver_behaviour_byte_for_byte() {
    const BUDGET: usize = 20_000;
    let empty_env = FakeEnv::new();
    let from_env = AutoCompactConfig::from_env_seam_if_configured(&empty_env)
        .expect("absent env vars must succeed");
    assert_eq!(
        from_env, None,
        "when both ARCANA_AUTO_COMPACT and ARCANA_COMPACT_THRESHOLD are absent, \
         from_env_seam_if_configured must return None"
    );

    // Seed history at ~82.5% of budget (above 80% threshold, below 100% hard budget).
    let seeded = build_seeded_history("verify legacy parity", 8, 990);
    let seeded_units: usize = history_to_compaction_entries(&seeded)
        .iter()
        .map(CompactionEntry::utf16_units)
        .sum();
    assert!(
        seeded_units > BUDGET * 80 / 100 && seeded_units < BUDGET,
        "fixture must sit at ~82% of budget: got {seeded_units} of {BUDGET}"
    );

    let replies = vec![echo_call("probe-1"), "final answer".to_owned()];

    let mut legacy_cfg = DriverConfig::new("scripted");
    legacy_cfg.context_budget_units = BUDGET;
    legacy_cfg.system_prompt = Some("SYSTEM CONTRACT HEADER v1".to_owned());
    assert!(
        legacy_cfg.auto_compact.is_none(),
        "DriverConfig::new default must leave auto_compact disabled (None)"
    );

    let mut env_cfg = DriverConfig::new("scripted");
    env_cfg.context_budget_units = BUDGET;
    env_cfg.system_prompt = Some("SYSTEM CONTRACT HEADER v1".to_owned());
    env_cfg.auto_compact = from_env;

    let (legacy_out, legacy_reqs) =
        run_scripted_with_history(replies.clone(), legacy_cfg, seeded.clone()).await;
    let (env_out, env_reqs) = run_scripted_with_history(replies, env_cfg, seeded).await;

    // 100% byte-for-byte identity on outgoing requests, outputs, and histories.
    assert_eq!(legacy_out.output.reason, TerminalReason::Completed);
    assert_eq!(env_out.output.reason, legacy_out.output.reason);
    assert_eq!(env_out.output.turns, legacy_out.output.turns);
    assert_eq!(
        env_out.output.compactions, 0,
        "at ~82% of budget with both env vars absent, legacy behaviour does NOT compact"
    );
    assert_eq!(env_out.output.compactions, legacy_out.output.compactions);
    assert_eq!(env_out.output.final_text, legacy_out.output.final_text);
    assert_eq!(
        env_out.output.terminal_detail,
        legacy_out.output.terminal_detail
    );
    assert_eq!(env_out.history, legacy_out.history);
    assert_eq!(env_reqs.len(), legacy_reqs.len());
    for (idx, (a, b)) in legacy_reqs.iter().zip(env_reqs.iter()).enumerate() {
        assert_eq!(
            a.prompt.as_bytes(),
            b.prompt.as_bytes(),
            "turn {idx}: prompt bytes differed when env vars were absent"
        );
        assert_eq!(
            a.system_prompt, b.system_prompt,
            "turn {idx}: system_prompt differed"
        );
    }

    // Over-budget (> 100%) still triggers legacy guard_context identically.
    let overflow_seeded = build_seeded_history("verify legacy overflow", 14, 950);
    let mut legacy_over_cfg = DriverConfig::new("scripted");
    legacy_over_cfg.context_budget_units = BUDGET;
    let mut env_over_cfg = DriverConfig::new("scripted");
    env_over_cfg.context_budget_units = BUDGET;
    env_over_cfg.auto_compact =
        AutoCompactConfig::from_env_seam_if_configured(&empty_env).expect("absent env vars");

    let (lo, lreqs) = run_scripted_with_history(
        vec!["ok".to_owned()],
        legacy_over_cfg,
        overflow_seeded.clone(),
    )
    .await;
    let (eo, ereqs) =
        run_scripted_with_history(vec!["ok".to_owned()], env_over_cfg, overflow_seeded).await;
    assert_eq!(eo.output.compactions, lo.output.compactions);
    assert!(eo.output.compactions >= 1);
    assert_eq!(eo.history, lo.history);
    assert_eq!(ereqs.len(), lreqs.len());
    assert_eq!(ereqs[0].prompt.as_bytes(), lreqs[0].prompt.as_bytes());
    assert!(
        ereqs[0]
            .prompt
            .contains("EARLIER TRANSCRIPT COMPACTED by the runner"),
        "legacy overflow marker must remain byte-for-byte intact"
    );
}

#[tokio::test]
async fn refused_compaction_explains_user_action_in_one_plain_sentence() {
    // Every CompactionError variant carries one plain sentence telling the user what to do.
    let errors = [
        CompactionError::RigidOverBudget {
            rigid_units: 7_000,
            compaction_target: 6_000,
            budget_utf16: 8_000,
        },
        CompactionError::IrreducibleOverBudget {
            units_after: 8_500,
            budget_utf16: 8_000,
        },
        CompactionError::InvalidConfig("threshold out of range".to_owned()),
    ];
    for err in &errors {
        let guidance = err.user_guidance();
        assert_single_plain_action_sentence(guidance);
        let full = err.to_string();
        assert!(
            full.contains(err.code()),
            "Display must include error code {}: {full}",
            err.code()
        );
        assert!(
            full.contains(guidance),
            "Display must include the plain user action sentence: {full}"
        );
    }

    // End-to-end Driver refusal on RIGID_OVER_BUDGET.
    let budget: usize = 8_000;
    let target = compaction_target(budget);
    let mut cfg = DriverConfig::new("scripted");
    cfg.context_budget_units = budget;
    cfg.auto_compact = Some(AutoCompactConfig::new(true, 0.80).expect("valid config"));

    let history = vec![
        HistoryEntry::rigid(RigidKind::SystemContractHeader, "SYSTEM CONTRACT HEADER"),
        HistoryEntry::Task("Refuse when rigid exceeds target".to_owned()),
        HistoryEntry::rigid_labeled(RigidKind::PinnedFact, "pf-huge", "P".repeat(target + 300)),
        HistoryEntry::Assistant("small episodic note".to_owned()),
    ];

    let (run, requests) =
        run_scripted_with_history(vec!["never called".to_owned()], cfg, history.clone()).await;
    assert_eq!(run.output.reason, TerminalReason::RequestTooLarge);
    assert_eq!(run.output.turns, 0);
    assert!(
        requests.is_empty(),
        "RIGID_OVER_BUDGET must fail closed before any connector dispatch"
    );
    assert_eq!(
        run.history, history,
        "refused compaction must leave history untouched"
    );
    let detail = run
        .output
        .terminal_detail
        .as_deref()
        .expect("refused compaction must populate terminal_detail");
    assert!(detail.contains("RIGID_OVER_BUDGET"), "{detail}");
    let expected_guidance = CompactionError::RigidOverBudget {
        rigid_units: 0,
        compaction_target: 0,
        budget_utf16: 0,
    }
    .user_guidance();
    assert!(
        detail.contains(expected_guidance),
        "terminal_detail must include the plain user action sentence: {detail}"
    );

    // End-to-end Driver refusal when ARCANA_AUTO_COMPACT=0 and history exceeds hard budget.
    let mut disabled_cfg = DriverConfig::new("scripted");
    disabled_cfg.context_budget_units = 6_000;
    disabled_cfg.auto_compact = Some(AutoCompactConfig::new(false, 0.80).expect("valid config"));
    let overflow = build_seeded_history("overflow while auto-compact disabled", 6, 900);
    let (disabled_run, disabled_requests) =
        run_scripted_with_history(vec!["unused".to_owned()], disabled_cfg, overflow).await;
    assert_eq!(disabled_run.output.reason, TerminalReason::RequestTooLarge);
    assert_eq!(
        disabled_requests.len(),
        0,
        "disabled auto-compact overflow must fail closed before any connector call"
    );
    let disabled_detail = disabled_run
        .output
        .terminal_detail
        .as_deref()
        .expect("disabled overflow refusal must populate terminal_detail");
    assert!(
        disabled_detail.contains("AUTO_COMPACT_DISABLED"),
        "{disabled_detail}"
    );
    let guidance_part = disabled_detail
        .split_once(": ")
        .map_or(disabled_detail, |(_, tail)| tail);
    assert_single_plain_action_sentence(guidance_part);
}

#[tokio::test]
async fn driver_auto_compact_triggers_at_threshold_and_lands_within_band() {
    const BUDGET: usize = 20_000;
    let mut env = FakeEnv::new();
    env.set(ENV_AUTO_COMPACT, "1");
    env.set(ENV_COMPACT_THRESHOLD, "0.80");
    let auto_cfg = AutoCompactConfig::from_env_seam_if_configured(&env)
        .expect("valid env")
        .expect("configured env returns Some");

    let seeded = build_seeded_history("auto-compact at 80%", 8, 990);
    let seeded_units: usize = history_to_compaction_entries(&seeded)
        .iter()
        .map(CompactionEntry::utf16_units)
        .sum();
    assert!(
        seeded_units >= auto_cfg.trigger_units(BUDGET) && seeded_units < BUDGET,
        "fixture must be between threshold ({}) and hard budget ({BUDGET}): got {seeded_units}",
        auto_cfg.trigger_units(BUDGET)
    );

    let mut cfg = DriverConfig::new("scripted");
    cfg.context_budget_units = BUDGET;
    cfg.auto_compact = Some(auto_cfg);

    let (run, requests) = run_scripted_with_history(vec!["done".to_owned()], cfg, seeded).await;
    assert_eq!(run.output.reason, TerminalReason::Completed);
    assert_eq!(run.output.turns, 1, "compaction must consume no turn");
    assert_eq!(run.output.compactions, 1);
    assert_eq!(requests.len(), 1);

    let sent_units = utf16_units(&requests[0].prompt);
    assert!(
        sent_units <= compaction_target(BUDGET),
        "sent prompt {sent_units} > target {}",
        compaction_target(BUDGET)
    );
    assert!(
        sent_units >= compaction_floor(BUDGET),
        "sent prompt {sent_units} < floor {}",
        compaction_floor(BUDGET)
    );
    assert!(fits(&requests[0].prompt, MC_FIELD_MAX_UTF16_UNITS));
    assert!(
        requests[0].prompt.contains("[task] auto-compact at 80%"),
        "Task framing must survive verbatim"
    );
    assert!(
        requests[0].prompt.contains("elided by the runner")
            || requests[0].prompt.contains("ARCANA CHECKPOINT"),
        "compacted request must state its compaction marker"
    );
}

#[tokio::test]
async fn driver_preserves_rigid_entries_and_system_contract_header_byte_identical_across_cycles() {
    const BUDGET: usize = 20_000;
    const SYSTEM_HEADER: &str = "SYSTEM-CONTRACT-HEADER: immutable authority framing v1";
    let rigid_entries = vec![
        RigidEntry::new(RigidKind::SystemContractHeader, SYSTEM_HEADER),
        RigidEntry::with_label(RigidKind::Contract, "c-01", "CONTRACT: allowlist=[echo]"),
        RigidEntry::with_label(RigidKind::Invariant, "inv-10", "INVARIANT: utf16 <= 100000"),
        RigidEntry::with_label(
            RigidKind::AuthoritySnapshot,
            "auth-1",
            "AUTHORITY: sha256=0123456789abcdef",
        ),
        RigidEntry::with_label(
            RigidKind::PinnedFact,
            "pf-1",
            "PINNED: emoji=\u{1F600} cjk=\u{4E2D}\u{6587}",
        ),
        RigidEntry::with_label(RigidKind::WorkMem, "wm-1", "WORKMEM: cycle-invariant"),
        RigidEntry::with_label(RigidKind::ConflictHold, "ch-1", "CONFLICT-HOLD: hold-both"),
        RigidEntry::with_label(
            RigidKind::AcceptanceReceiptRef,
            "rcpt-1",
            "RECEIPT: commit-baseline",
        ),
    ];
    let expected_hashes: Vec<(RigidKind, String)> = rigid_entries
        .iter()
        .map(|r| (r.kind, r.content_sha256()))
        .collect();

    let mut history: Vec<HistoryEntry> =
        vec![HistoryEntry::Task("Multi-cycle rigid test".to_owned())];
    history.extend(rigid_entries.into_iter().map(HistoryEntry::Rigid));

    let auto_cfg = AutoCompactConfig::new(true, 0.78).expect("valid config");

    for cycle in 1..=4 {
        // Append enough episodic traffic each cycle to cross the 78% threshold
        // and force checkpoint folding (not just tool-result elision).
        for turn in 0..12 {
            history.push(HistoryEntry::Assistant(format!(
                "cycle-{cycle}-turn-{turn}: {}",
                "work ".repeat(260)
            )));
            history.push(HistoryEntry::ToolResult {
                name: "echo".to_owned(),
                content: format!("C{cycle}-T{turn} {}", "d".repeat(1_000)),
            });
        }

        let mut cfg = DriverConfig::new("scripted");
        cfg.context_budget_units = BUDGET;
        cfg.system_prompt = Some(SYSTEM_HEADER.to_owned());
        cfg.auto_compact = Some(auto_cfg.clone());

        let (run, requests) =
            run_scripted_with_history(vec![format!("cycle-{cycle}-done")], cfg, history).await;
        assert_eq!(
            run.output.reason,
            TerminalReason::Completed,
            "cycle {cycle}"
        );
        assert!(
            run.output.compactions >= 1,
            "cycle {cycle}: expected auto-compaction"
        );
        assert_eq!(
            requests[0].system_prompt.as_deref(),
            Some(SYSTEM_HEADER),
            "cycle {cycle}: system_prompt must remain byte-identical"
        );
        assert!(
            utf16_units(&requests[0].prompt) <= compaction_target(BUDGET),
            "cycle {cycle}: compacted prompt exceeded target"
        );
        assert!(
            requests[0].prompt.contains("ARCANA CHECKPOINT"),
            "cycle {cycle}: folded multi-cycle prompt must carry ARCANA CHECKPOINT"
        );

        history = run.history;
        assert!(
            history
                .iter()
                .any(|e| matches!(e, HistoryEntry::Task(t) if t == "Multi-cycle rigid test")),
            "cycle {cycle}: Task framing lost"
        );
        let actual_hashes: Vec<(RigidKind, String)> = history
            .iter()
            .filter_map(|e| match e {
                HistoryEntry::Rigid(r) => Some((r.kind, r.content_sha256())),
                _ => None,
            })
            .collect();
        assert_eq!(
            actual_hashes, expected_hashes,
            "cycle {cycle}: rigid items must remain byte-identical and in order"
        );
    }
}

#[tokio::test]
async fn driver_invalid_auto_compact_config_fails_closed_before_dispatch() {
    for bad in [0.0, -0.5, 1.0, 1.25, f64::NAN, f64::INFINITY] {
        let mut cfg = DriverConfig::new("scripted");
        cfg.auto_compact = Some(AutoCompactConfig {
            threshold: bad,
            ..AutoCompactConfig::default()
        });
        let (run, requests) = run_scripted_with_history(
            vec!["unused".to_owned()],
            cfg,
            vec![HistoryEntry::Task("hello".to_owned())],
        )
        .await;
        assert_eq!(
            run.output.reason,
            TerminalReason::RequestTooLarge,
            "threshold={bad:?}"
        );
        assert_eq!(run.output.turns, 0, "threshold={bad:?}");
        assert!(requests.is_empty(), "threshold={bad:?}");
        let detail = run
            .output
            .terminal_detail
            .as_deref()
            .expect("invalid compaction config must explain itself");
        assert!(
            detail.contains("INVALID_COMPACTION_CONFIG"),
            "threshold={bad:?}: {detail}"
        );
    }
}

#[tokio::test]
async fn driver_auto_compact_disabled_by_env_skips_threshold_and_allows_manual_compact() {
    const BUDGET: usize = 20_000;
    let mut env = FakeEnv::new();
    env.set(ENV_AUTO_COMPACT, "0");
    env.set(ENV_COMPACT_THRESHOLD, "0.80");
    let auto_cfg = AutoCompactConfig::from_env_seam_if_configured(&env)
        .expect("valid env")
        .expect("explicitly configured");
    assert!(!auto_cfg.enabled);

    let seeded = build_seeded_history("disabled auto-compact", 8, 990);
    let seeded_units: usize = history_to_compaction_entries(&seeded)
        .iter()
        .map(CompactionEntry::utf16_units)
        .sum();
    assert!(
        seeded_units >= auto_cfg.trigger_units(BUDGET) && seeded_units < BUDGET,
        "fixture must cross 80% threshold while staying under budget: got {seeded_units}"
    );
    let mut cfg = DriverConfig::new("scripted");
    cfg.context_budget_units = BUDGET;
    cfg.auto_compact = Some(auto_cfg.clone());

    let (mut run, requests) = run_scripted_with_history(vec!["done".to_owned()], cfg, seeded).await;
    assert_eq!(run.output.reason, TerminalReason::Completed);
    assert_eq!(
        run.output.compactions, 0,
        "ARCANA_AUTO_COMPACT=0 must suppress threshold auto-compaction"
    );
    assert_eq!(requests.len(), 1);

    // Manual compaction still succeeds on the returned history even when auto-compact is disabled.
    let manual = compact_history(
        &mut run.history,
        BUDGET,
        &auto_cfg,
        CompactionMode::Manual {
            focus: Some("turn-7"),
        },
    )
    .expect("manual compaction must work when auto-compact is disabled");
    assert_eq!(manual.status, CompactionStatus::Compacted);
    assert!(manual.units_after <= compaction_target(BUDGET));
}

#[test]
fn legacy_guard_context_never_trims_or_folds_rigid_entries() {
    const BUDGET: usize = 4_000;
    let leading = RigidEntry::with_label(RigidKind::SystemContractHeader, "sys", "HEADER-VERBATIM");
    let middle = RigidEntry::with_label(RigidKind::PinnedFact, "pf-mid", "MID-FACT-VERBATIM");
    let trailing = RigidEntry::with_label(RigidKind::WorkMem, "wm-end", "END-WORKMEM-VERBATIM");

    let mut history = vec![
        HistoryEntry::Rigid(leading.clone()),
        HistoryEntry::Task("guard rigid preservation".to_owned()),
    ];
    for turn in 0..8 {
        history.push(HistoryEntry::Assistant(format!(
            "early-{turn} {}",
            "a".repeat(300)
        )));
        if turn == 3 {
            history.push(HistoryEntry::Rigid(middle.clone()));
        }
        history.push(HistoryEntry::ToolResult {
            name: "echo".to_owned(),
            content: "R".repeat(400),
        });
    }
    history.push(HistoryEntry::Rigid(trailing.clone()));

    let report = guard_context(&mut history, BUDGET);
    assert_ne!(report.verdict, ContextVerdict::Irreducible, "{report:?}");
    assert!(report.units_after <= BUDGET, "{report:?}");

    let surviving_rigid: Vec<&RigidEntry> = history
        .iter()
        .filter_map(|e| match e {
            HistoryEntry::Rigid(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(
        surviving_rigid,
        vec![&leading, &middle, &trailing],
        "legacy guard_context must preserve every rigid entry verbatim and in order"
    );
}

#[tokio::test]
async fn driver_auto_compact_never_exceeds_mc_utf16_ceiling_on_multibyte_input() {
    let mut cfg = DriverConfig::new("scripted");
    // Request above MC wire wall to confirm hard clamping to 100_000 UTF-16 units.
    cfg.context_budget_units = MC_FIELD_MAX_UTF16_UNITS + 25_000;
    cfg.auto_compact = Some(AutoCompactConfig::new(true, 0.80).expect("valid config"));

    let mut history = vec![
        HistoryEntry::rigid(RigidKind::SystemContractHeader, "UTF-16 WALL CONTRACT"),
        HistoryEntry::Task("emoji and CJK safety".to_owned()),
    ];
    for turn in 0..8 {
        history.push(HistoryEntry::Assistant(format!(
            "turn-{turn} {}",
            "\u{1F600}".repeat(7_500)
        )));
        history.push(HistoryEntry::ToolResult {
            name: "echo".to_owned(),
            content: format!(
                "{}{}",
                "\u{4E2D}\u{6587}".repeat(4_000),
                "\u{20000}".repeat(4_500)
            ),
        });
    }

    let (run, requests) = run_scripted_with_history(vec!["ok".to_owned()], cfg, history).await;
    assert_eq!(run.output.reason, TerminalReason::Completed);
    assert_eq!(requests.len(), 1);
    assert!(
        fits(&requests[0].prompt, MC_FIELD_MAX_UTF16_UNITS),
        "outgoing prompt exceeded 100k UTF-16 ceiling: {}",
        utf16_units(&requests[0].prompt)
    );
}

#[test]
fn custom_with_rigid_kinds_is_consistent_across_measure_breakdown_and_compact() {
    const BUDGET: usize = 6_000;
    // Omit WorkMem from rigid_kinds; SystemContractHeader and TaskFraming remain mandatory.
    let mut allowed = BTreeSet::new();
    allowed.insert(RigidKind::PinnedFact);
    let config = AutoCompactConfig::new(true, 0.75)
        .expect("valid config")
        .with_rigid_kinds(allowed)
        .with_keep_recent_entries(1);

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "MANDATORY-SYS"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "MANDATORY-TASK"),
        CompactionEntry::rigid_labeled(RigidKind::PinnedFact, "pf-1", "PROTECTED-PINNED"),
        CompactionEntry::rigid_labeled(RigidKind::WorkMem, "wm-unprotected", "W".repeat(3_500)),
        CompactionEntry::Episodic(EpisodicEntry::assistant("ep-1 ".repeat(300))),
        CompactionEntry::Episodic(EpisodicEntry::assistant("ep-2 ".repeat(300))),
        CompactionEntry::Episodic(EpisodicEntry::assistant("recent-keep")),
    ];

    // Breakdown classifies omitted WorkMem as episodic (not rigid).
    let before_bd = compute_context_breakdown(
        &ContextBreakdownInput {
            model: Some("claude-sonnet-4"),
            budget_utf16: Some(BUDGET),
            system_text: "",
            instructions_text: "",
            tools_text: "",
            entries: &entries,
        },
        &config,
        TokenizerMode::EmbeddedO200k,
    );
    assert!(
        !before_bd.rigid_over_target,
        "omitted WorkMem must not count toward rigid_over_target"
    );

    // Compaction treats omitted WorkMem consistently with breakdown: it can be
    // bounded/folded while protected PinnedFact and mandatory headers stay verbatim.
    let out = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
        .expect("compaction succeeds by compacting omitted WorkMem + episodic entries");
    assert_eq!(out.status, CompactionStatus::Compacted);
    assert!(out.units_after <= compaction_target(BUDGET));
    assert!(
        entries.iter().any(|e| matches!(
            e,
            CompactionEntry::Rigid(r) if r.kind == RigidKind::SystemContractHeader && r.content == "MANDATORY-SYS"
        )),
        "mandatory SystemContractHeader must survive"
    );
    assert!(
        entries.iter().any(|e| matches!(
            e,
            CompactionEntry::Rigid(r) if r.kind == RigidKind::TaskFraming && r.content == "MANDATORY-TASK"
        )),
        "mandatory TaskFraming must survive"
    );
    assert!(
        entries.iter().any(|e| matches!(
            e,
            CompactionEntry::Rigid(r) if r.kind == RigidKind::PinnedFact && r.content == "PROTECTED-PINNED"
        )),
        "configured PinnedFact must survive"
    );
}

#[tokio::test]
async fn driver_run_with_history_mut_persists_state_across_sequential_turns() {
    let mut history = vec![
        HistoryEntry::rigid(RigidKind::PinnedFact, "CANARY-FACT-42"),
        HistoryEntry::Task("first turn question".to_owned()),
    ];

    // Turn 1
    let c1 = ScriptedConnector::new(vec![response("first turn answer", 0.0)]);
    let (e1, _a1) = common::test_executor(ToolDispatcher::new(), allow_cascade(), HookChain::new());
    let d1 = Driver::new(
        &c1,
        &e1,
        Arc::new(CostTracker::new()),
        CancellationToken::new(),
        DriverConfig::new("scripted"),
    );
    let out1 = d1.run_with_history_mut(&mut history).await;
    assert_eq!(out1.reason, TerminalReason::Completed);
    assert!(
        history
            .iter()
            .any(|e| matches!(e, HistoryEntry::Assistant(text) if text == "first turn answer")),
        "turn 1 reply must be persisted in history"
    );

    // Turn 2 appends a follow-up user turn onto the persisted history.
    history.push(HistoryEntry::Injected("follow-up question".to_owned()));
    let c2 = ScriptedConnector::new(vec![response("second turn answer", 0.0)]);
    let (e2, _a2) = common::test_executor(ToolDispatcher::new(), allow_cascade(), HookChain::new());
    let d2 = Driver::new(
        &c2,
        &e2,
        Arc::new(CostTracker::new()),
        CancellationToken::new(),
        DriverConfig::new("scripted"),
    );
    let out2 = d2.run_with_history_mut(&mut history).await;
    assert_eq!(out2.reason, TerminalReason::Completed);
    let req2 = c2.requests();
    assert_eq!(req2.len(), 1);
    assert!(req2[0].prompt.contains("CANARY-FACT-42"));
    assert!(req2[0].prompt.contains("first turn answer"));
    assert!(req2[0].prompt.contains("follow-up question"));
}
