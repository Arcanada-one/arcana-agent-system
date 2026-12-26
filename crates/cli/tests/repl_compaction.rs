//! Integration tests for REPL persistent history, `/context` breakdown, and
//! `/compact [focus]` manual compaction (ARAS-IMP-01 Commit 3).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use arcana_cli::demo::Session;
use arcana_cli::repl::{classify, run_repl_with_io, Action};
use arcana_core::agent_loop::{Driver, DriverConfig, HistoryEntry};
use arcana_core::compaction::{AutoCompactConfig, RigidKind, TokenCount, TokenizerMode};
use arcana_core::connector::{
    ConnectorError, ConnectorResponse, ExecuteRequest, ModelConnector, Usage,
};
use arcana_core::cost::CostTracker;
use arcana_core::execution::CapabilityExecutor;
use arcana_core::hooks::audit::AuditLog;
use arcana_core::hooks::HookChain;
use arcana_core::permission::PermissionCascade;
use arcana_core::seams::EnvSeam;
use arcana_core::tool::ToolDispatcher;
use assert_cmd::Command;
use async_trait::async_trait;
use predicates::prelude::*;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

const TASK: &str = "implement a greeting in rust: echo the world back";

fn arcana(state: &TempDir) -> Command {
    let mut command = Command::cargo_bin("arcana").unwrap();
    command.env("XDG_STATE_HOME", state.path());
    command.env_remove("ARCANA_AUTO_COMPACT");
    command.env_remove("ARCANA_COMPACT_THRESHOLD");
    command
}

/// Offline connector that records every prompt sent to it and replies from a
/// fixed queue.
struct RecordingConnector {
    prompts: Arc<Mutex<Vec<String>>>,
    replies: Mutex<std::collections::VecDeque<String>>,
}

impl RecordingConnector {
    fn new(replies: &[&str]) -> (Self, Arc<Mutex<Vec<String>>>) {
        let prompts = Arc::new(Mutex::new(Vec::new()));
        let connector = Self {
            prompts: Arc::clone(&prompts),
            replies: Mutex::new(replies.iter().map(|s| (*s).to_owned()).collect()),
        };
        (connector, prompts)
    }
}

#[async_trait]
impl ModelConnector for RecordingConnector {
    async fn execute(&self, req: ExecuteRequest) -> Result<ConnectorResponse, ConnectorError> {
        self.prompts.lock().unwrap().push(req.prompt.clone());
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| "ok".to_owned());
        Ok(ConnectorResponse {
            id: "rec-id".to_owned(),
            connector: req.connector,
            model: req.model.unwrap_or_else(|| "test-model".to_owned()),
            result: reply,
            usage: Usage {
                input_tokens: 10,
                output_tokens: 5,
                total_tokens: 15,
                cost_usd: 0.001,
                ..Usage::default()
            },
            latency_ms: 1,
            status: "success".to_owned(),
            error: None,
            first_dispatch_observation: None,
            finish_reason: Some("stop".to_owned()),
        })
    }
}

/// Minimal empty `EnvSeam` simulating both compaction env vars absent.
#[derive(Debug)]
struct EmptyEnv;

impl EnvSeam for EmptyEnv {
    fn get(&self, _key: &str) -> Option<String> {
        None
    }

    fn get_os(&self, _key: &str) -> Option<OsString> {
        None
    }
}

fn build_test_session(audit_dir: &TempDir, connector: Box<dyn ModelConnector>) -> Session {
    let audit = AuditLog::new(audit_dir.path()).expect("audit log");
    let executor = CapabilityExecutor::new(
        ToolDispatcher::new(),
        PermissionCascade::new(vec![]),
        HookChain::new(),
        audit,
    );
    Session::from_parts(
        connector,
        executor,
        Arc::new(CostTracker::new()),
        audit_dir.path().to_path_buf(),
    )
}

#[test]
fn slash_context_reports_all_six_sections_and_split() {
    let state = TempDir::new().unwrap();
    let assert = arcana(&state)
        .env("ARCANA_PERMISSION_AUTO", "allow")
        .write_stdin(format!("{TASK}\n/context\nexit\n"))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        !stdout.contains("unknown command /context"),
        "/context must be handled as a local command:\n{stdout}"
    );
    for section in [
        "system",
        "instructions",
        "tools",
        "pinned_facts",
        "messages",
        "remaining_headroom",
    ] {
        assert!(
            stdout.contains(section),
            "/context table missing section `{section}`:\n{stdout}"
        );
    }
    assert!(
        stdout.contains("rigid=") && stdout.contains("episodic="),
        "/context must report rigid vs episodic split:\n{stdout}"
    );
    assert!(
        stdout.contains("%_budget") && stdout.contains("%_window"),
        "/context must report budget and window percentages:\n{stdout}"
    );
}

#[test]
fn slash_compact_manual_trigger_and_focus_work_when_auto_compact_disabled() {
    let state = TempDir::new().unwrap();
    let assert = arcana(&state)
        .env("ARCANA_PERMISSION_AUTO", "allow")
        .env("ARCANA_AUTO_COMPACT", "0")
        .write_stdin(format!(
            "{TASK}\nfollow up step one\nfollow up step two\nfollow up step three\n\
             /compact\n/compact greeting\nexit\n"
        ))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        !stdout.contains("unknown command /compact"),
        "/compact must be handled locally:\n{stdout}"
    );
    assert!(
        stdout.contains("arcana: compacted transcript")
            || stdout.contains("arcana: compaction made no changes"),
        "/compact must print a deterministic compaction report even when ARCANA_AUTO_COMPACT=0:\n{stdout}"
    );
    assert!(
        stdout.contains("greeting"),
        "/compact <focus> must accept and reflect the focus keyword:\n{stdout}"
    );
}

#[test]
fn invalid_compaction_env_fails_closed_with_one_plain_sentence() {
    let state = TempDir::new().unwrap();
    let assert = arcana(&state)
        .env("ARCANA_COMPACT_THRESHOLD", "1.5")
        .write_stdin("exit\n")
        .assert()
        .code(1);

    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("INVALID_COMPACTION_CONFIG"),
        "invalid ARCANA_COMPACT_THRESHOLD must fail closed with INVALID_COMPACTION_CONFIG:\n{stderr}"
    );
    assert!(
        stderr.contains("set ARCANA_COMPACT_THRESHOLD between 0 and 1"),
        "refused config must tell the user in one plain sentence what to do:\n{stderr}"
    );

    let bad_flag = arcana(&state)
        .env("ARCANA_AUTO_COMPACT", "maybe")
        .write_stdin("exit\n")
        .assert()
        .code(1);
    let flag_stderr = String::from_utf8_lossy(&bad_flag.get_output().stderr);
    assert!(
        flag_stderr.contains("INVALID_COMPACTION_CONFIG"),
        "invalid ARCANA_AUTO_COMPACT must fail closed:\n{flag_stderr}"
    );
}

#[test]
fn path_like_inputs_still_classify_as_tasks() {
    for path_task in [
        "/etc/hosts",
        "/tmp/work",
        "/path/to/file",
        "/etc/passwd is world-readable, explain why",
        "/compact/report.md",
        "/context/notes.txt",
    ] {
        assert_eq!(
            classify(path_task),
            Action::Task(path_task),
            "path-like input `{path_task}` must stay Action::Task"
        );
    }
}

#[test]
fn repl_help_documents_context_and_compact_commands() {
    let state = TempDir::new().unwrap();
    arcana(&state)
        .write_stdin("/help\nexit\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("/context"))
        .stdout(predicate::str::contains("/compact"));
}

#[test]
fn persistent_multi_turn_history_carries_prior_turns_to_connector() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let audit_dir = TempDir::new().unwrap();
    let (connector, prompts) = RecordingConnector::new(&["reply-one", "reply-two"]);
    let mut session = build_test_session(&audit_dir, Box::new(connector));

    let input = Cursor::new("first task alpha\nsecond task beta\nexit\n");
    let mut out = Vec::new();
    let code = run_repl_with_io(&rt, &mut session, input, &mut out, None);
    assert_eq!(code, 0);

    let recorded = prompts.lock().unwrap();
    assert_eq!(recorded.len(), 2, "two tasks -> two connector calls");
    assert_eq!(recorded[0], "[task] first task alpha\n");
    assert!(
        recorded[1].contains("[task] first task alpha\n")
            && recorded[1].contains("[assistant] reply-one\n")
            && recorded[1].contains("[injected] second task beta\n"),
        "turn 2 must carry persisted turn 1 history:\n{}",
        recorded[1]
    );
    assert_eq!(session.history().len(), 4);
}

#[test]
fn slash_compact_focus_mutates_history_even_when_auto_compact_disabled() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let audit_dir = TempDir::new().unwrap();
    let (connector, _prompts) = RecordingConnector::new(&[]);
    let disabled_cfg = AutoCompactConfig::new(false, 0.80)
        .unwrap()
        .with_keep_recent_entries(2);

    let mut history = vec![
        HistoryEntry::rigid(
            RigidKind::SystemContractHeader,
            "CONTRACT: immutable header",
        ),
        HistoryEntry::Task("Investigate auth token expiry".to_owned()),
        HistoryEntry::rigid_labeled(
            RigidKind::PinnedFact,
            "fact-1",
            "PINNED: token TTL is 900 seconds",
        ),
        HistoryEntry::Assistant(format!("auth token refresh note {}", "a".repeat(600))),
        HistoryEntry::Assistant(format!("unrelated layout note {}", "b".repeat(1_200))),
        HistoryEntry::Assistant(format!("unrelated banner note {}", "c".repeat(1_200))),
        HistoryEntry::Assistant("recent turn one".to_owned()),
        HistoryEntry::Assistant("recent turn two".to_owned()),
    ];
    let rigid_before: Vec<HistoryEntry> =
        history.iter().filter(|e| e.is_rigid()).cloned().collect();
    let initial_len = history.len();

    let mut session = build_test_session(&audit_dir, Box::new(connector))
        .with_auto_compact(Some(disabled_cfg))
        .with_context_budget(6_000)
        .with_history(std::mem::take(&mut history));

    let input = Cursor::new("/compact auth\nexit\n");
    let mut out = Vec::new();
    let code = run_repl_with_io(&rt, &mut session, input, &mut out, None);
    assert_eq!(code, 0);

    let stdout = String::from_utf8(out).unwrap();
    assert!(
        stdout.contains("arcana: compacted transcript"),
        "manual /compact must compact even when ARCANA_AUTO_COMPACT=0:\n{stdout}"
    );
    assert!(
        stdout.contains("ARCANA CHECKPOINT") && stdout.contains("Focus: auth"),
        "manual /compact <focus> must render clean-room checkpoint with focus:\n{stdout}"
    );
    assert!(
        session.history().len() < initial_len,
        "compaction must fold older episodic entries"
    );
    let rigid_after: Vec<HistoryEntry> = session
        .history()
        .iter()
        .filter(|e| e.is_rigid())
        .cloned()
        .collect();
    assert_eq!(
        rigid_after, rigid_before,
        "all rigid entries and Task framing must survive byte-identical"
    );
    assert!(
        session
            .history()
            .iter()
            .any(|e| matches!(e, HistoryEntry::Assistant(text) if text.contains("auth token refresh note"))),
        "focus-matching episodic entry should be retained over unrelated older entries"
    );
}

#[test]
fn refused_slash_compact_prints_one_plain_actionable_sentence_and_preserves_history() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let audit_dir = TempDir::new().unwrap();
    let (connector, _prompts) = RecordingConnector::new(&[]);

    // Budget = 2_000 -> compaction_target = 1_500. Rigid fact = 1_800 > 1_500.
    let seeded = vec![
        HistoryEntry::Task("Tight budget session".to_owned()),
        HistoryEntry::rigid(RigidKind::PinnedFact, "R".repeat(1_800)),
        HistoryEntry::Assistant("episodic reply".to_owned()),
    ];
    let mut session = build_test_session(&audit_dir, Box::new(connector))
        .with_context_budget(2_000)
        .with_history(seeded.clone());

    let input = Cursor::new("/compact\nexit\n");
    let mut out = Vec::new();
    let code = run_repl_with_io(&rt, &mut session, input, &mut out, None);
    assert_eq!(code, 0);

    let stdout = String::from_utf8(out).unwrap();
    assert!(
        stdout.contains("RIGID_OVER_BUDGET"),
        "refused compaction must report RIGID_OVER_BUDGET:\n{stdout}"
    );
    assert!(
        stdout.contains(
            "Compaction was refused because rigid context exceeds the target budget; \
             unpin or shorten non-essential rigid items, raise the context budget, or \
             start a new session."
        ),
        "refused compaction must print one plain actionable sentence:\n{stdout}"
    );
    assert_eq!(
        session.history(),
        seeded.as_slice(),
        "refused compaction must leave session history untouched"
    );
}

#[test]
fn context_breakdown_reports_six_sections_and_explicit_not_measured_fallback() {
    let audit_dir = TempDir::new().unwrap();
    let (connector, _prompts) = RecordingConnector::new(&[]);
    let session = build_test_session(&audit_dir, Box::new(connector))
        .with_context_budget(10_000)
        .with_system_prompt("System contract prompt")
        .with_instructions_text("Operational instructions")
        .with_tools_text("echo: demo tool {\"type\":\"object\"}\n")
        .with_history(vec![
            HistoryEntry::Task("Inspect context sections".to_owned()),
            HistoryEntry::rigid(RigidKind::PinnedFact, "Pinned invariant fact"),
            HistoryEntry::Assistant("Episodic assistant output".to_owned()),
        ]);

    let measured = session.context_breakdown(Some("claude-sonnet-4"), TokenizerMode::EmbeddedO200k);
    assert_eq!(measured.sections().len(), 6);
    assert_eq!(measured.sections_utf16_sum(), 10_000);
    assert_eq!(
        measured.rigid_utf16_units + measured.episodic_utf16_units,
        measured.used_utf16_units
    );
    assert!(measured.system.utf16_units > 0);
    assert!(measured.instructions.utf16_units > 0);
    assert!(measured.tools.utf16_units > 0);
    assert!(measured.pinned_facts.utf16_units > 0);
    assert!(measured.messages.utf16_units > 0);
    assert!(measured.remaining_headroom.utf16_units > 0);
    assert!(measured.used_tokens.is_measured());

    let unmeasured = session.context_breakdown(Some("claude-sonnet-4"), TokenizerMode::Unavailable);
    assert_eq!(unmeasured.sections_utf16_sum(), 10_000);
    assert_eq!(unmeasured.used_tokens, TokenCount::NotMeasured);
    assert_eq!(unmeasured.rigid_tokens, TokenCount::NotMeasured);
    assert_eq!(unmeasured.episodic_tokens, TokenCount::NotMeasured);
    let table = session.render_context_table(Some("claude-sonnet-4"), TokenizerMode::Unavailable);
    assert!(
        table.contains("NOT_MEASURED"),
        "unavailable tokenizer must render explicit NOT_MEASURED:\n{table}"
    );
}

#[test]
fn absent_compaction_env_vars_preserve_legacy_behaviour_byte_for_byte() {
    const BUDGET: usize = 4_000;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // History sits at ~85% of budget (above the 80% auto-compact default,
    // strictly below the 100% legacy hard-budget guard). With both env vars
    // absent, neither single-turn Session::run_task nor REPL turn 1 may
    // trigger threshold auto-compaction, and the wire prompt must match the
    // bare Driver byte for byte.
    let payload_task = format!("legacy-check {}", "x".repeat(3_350));

    let audit_legacy = TempDir::new().unwrap();
    let (legacy_conn, legacy_prompts) = RecordingConnector::new(&["legacy-answer"]);
    let legacy_executor = CapabilityExecutor::new(
        ToolDispatcher::new(),
        PermissionCascade::new(vec![]),
        HookChain::new(),
        AuditLog::new(audit_legacy.path()).unwrap(),
    );
    let mut legacy_cfg = DriverConfig::new("orq");
    legacy_cfg.context_budget_units = BUDGET;
    let legacy_out = rt.block_on(
        Driver::new(
            &legacy_conn,
            &legacy_executor,
            Arc::new(CostTracker::new()),
            CancellationToken::new(),
            legacy_cfg,
        )
        .run(&payload_task),
    );

    let audit_session = TempDir::new().unwrap();
    let (session_conn, session_prompts) = RecordingConnector::new(&["legacy-answer"]);
    let session = build_test_session(&audit_session, Box::new(session_conn))
        .with_auto_compact_from_env_seam(&EmptyEnv)
        .expect("absent env vars succeed")
        .with_context_budget(BUDGET);
    assert_eq!(
        session.auto_compact_config(),
        None,
        "absent env vars must keep auto_compact = None"
    );

    let mut single_cfg = DriverConfig::new("orq");
    single_cfg.context_budget_units = BUDGET;
    let single_out =
        rt.block_on(session.run_task(&payload_task, single_cfg, CancellationToken::new()));

    let (repl_conn, repl_prompts) = RecordingConnector::new(&["legacy-answer"]);
    let audit_repl = TempDir::new().unwrap();
    let mut repl_session = build_test_session(&audit_repl, Box::new(repl_conn))
        .with_auto_compact_from_env_seam(&EmptyEnv)
        .expect("absent env vars succeed")
        .with_context_budget(BUDGET);
    let mut repl_cfg = DriverConfig::new("orq");
    repl_cfg.context_budget_units = BUDGET;
    let repl_out =
        rt.block_on(repl_session.run_repl_turn(&payload_task, repl_cfg, CancellationToken::new()));

    assert_eq!(
        *session_prompts.lock().unwrap(),
        *legacy_prompts.lock().unwrap(),
        "Session::run_task wire prompt must match legacy Driver byte-for-byte"
    );
    assert_eq!(
        *repl_prompts.lock().unwrap(),
        *legacy_prompts.lock().unwrap(),
        "Session::run_repl_turn first-turn wire prompt must match legacy Driver byte-for-byte"
    );
    assert_eq!(single_out.reason, legacy_out.reason);
    assert_eq!(single_out.final_text, legacy_out.final_text);
    assert_eq!(single_out.compactions, 0);
    assert_eq!(single_out.compactions, legacy_out.compactions);
    assert_eq!(single_out.selected_models, legacy_out.selected_models);
    assert_eq!(repl_out.reason, legacy_out.reason);
    assert_eq!(repl_out.final_text, legacy_out.final_text);
    assert_eq!(repl_out.compactions, 0);
    assert_eq!(repl_out.selected_models, legacy_out.selected_models);
}
