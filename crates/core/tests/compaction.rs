//! Commit 1 acceptance and invariant tests for `arcana_core::compaction`.
//!
//! Covers:
//! - Fail-closed `AutoCompactConfig` threshold and env-flag validation;
//! - `ARCANA_AUTO_COMPACT=0` disabling auto-trigger while permitting manual compaction;
//! - Threshold auto-compaction landing within `[compaction_floor, compaction_target]`;
//! - Verbatim survival of `PinnedFact`, `WorkMem`, and every `RigidKind` across N cycles;
//! - `RIGID_OVER_BUDGET` fail-closed error when rigid context exceeds `compaction_target`;
//! - Immutability of system contract & authority framing under pressure;
//! - Multibyte emoji/CJK safety against `MC_FIELD_MAX_UTF16_UNITS`;
//! - 6-section `ContextBreakdown` accounting, rigid/episodic split, and `NOT_MEASURED` fallback;
//! - Focus-directed manual compaction and clean-room checkpoint wording.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::doc_markdown
)]

use std::collections::{BTreeMap, BTreeSet};

use arcana_core::compaction::{
    compact_entries, compute_context_breakdown, entries_utf16_units, lookup_model_window,
    serialize_entries, AutoCompactConfig, CompactionConfigError, CompactionEntry, CompactionError,
    CompactionMode, CompactionStatus, ContextBreakdownInput, EpisodicEntry, ModelWindowSource,
    RigidEntry, RigidKind, TokenCount, TokenizerMode, CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS,
    ENV_AUTO_COMPACT, ENV_COMPACT_THRESHOLD,
};
use arcana_core::prompt_budget::{
    compaction_floor, compaction_target, fits, utf16_units, MC_FIELD_MAX_UTF16_UNITS,
};
use arcana_core::seams::EnvSeam;

#[derive(Debug, Default)]
struct FakeEnv(BTreeMap<String, String>);

impl FakeEnv {
    fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn with_var(mut self, key: &str, value: &str) -> Self {
        self.0.insert(key.to_owned(), value.to_owned());
        self
    }
}

impl EnvSeam for FakeEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }
}

fn make_episodic_turns(count: usize, body_len: usize) -> Vec<CompactionEntry> {
    let mut entries = Vec::with_capacity(count * 3);
    for turn in 0..count {
        entries.push(CompactionEntry::Episodic(EpisodicEntry::assistant(
            format!("turn-{turn}: {}", "analysis ".repeat((body_len / 9).max(1))),
        )));
        entries.push(CompactionEntry::Episodic(EpisodicEntry::tool_call(
            "read",
            format!(r#"{{"path":"src/file_{turn}.rs"}}"#),
        )));
        entries.push(CompactionEntry::Episodic(EpisodicEntry::tool_result(
            "read",
            format!("HEAD-{turn} {} TAIL-{turn}", "x".repeat(body_len)),
        )));
    }
    entries
}

#[test]
fn invalid_compaction_threshold_fails_closed() {
    for bad in [
        0.0,
        -0.0,
        -0.25,
        1.0,
        1.01,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        let err = AutoCompactConfig::new(true, bad)
            .expect_err("threshold outside (0.0, 1.0) or non-finite must fail closed");
        assert!(
            matches!(err, CompactionConfigError::InvalidThreshold { .. }),
            "unexpected error for {bad:?}: {err:?}"
        );
    }

    for bad_env in [
        "0", "0.0", "-0.5", "1", "1.0", "1.5", "NaN", "inf", "-inf", "abc",
    ] {
        let env = FakeEnv::new().with_var(ENV_COMPACT_THRESHOLD, bad_env);
        let err = AutoCompactConfig::from_env_seam(&env)
            .expect_err("invalid ARCANA_COMPACT_THRESHOLD env must fail closed");
        assert!(
            matches!(
                err,
                CompactionConfigError::InvalidThreshold { .. }
                    | CompactionConfigError::InvalidThresholdFormat { .. }
            ),
            "unexpected env error for {bad_env:?}: {err:?}"
        );
    }

    let bad_flag_env = FakeEnv::new().with_var(ENV_AUTO_COMPACT, "maybe");
    let flag_err = AutoCompactConfig::from_env_seam(&bad_flag_env)
        .expect_err("unrecognized ARCANA_AUTO_COMPACT flag must fail closed");
    assert!(matches!(
        flag_err,
        CompactionConfigError::InvalidAutoCompactFlag { .. }
    ));

    // Boundary valid values succeed.
    let ok = AutoCompactConfig::new(true, 0.75).expect("0.75 is valid");
    assert!((ok.threshold - 0.75).abs() < f64::EPSILON);
    assert!(ok.validate().is_ok());
}

#[test]
fn auto_compact_disabled_by_env_while_manual_compact_still_works() {
    const BUDGET: usize = 12_000;
    let env = FakeEnv::new()
        .with_var(ENV_AUTO_COMPACT, "0")
        .with_var(ENV_COMPACT_THRESHOLD, "0.80");
    let config = AutoCompactConfig::from_env_seam(&env).expect("valid env config");
    assert!(
        !config.enabled,
        "ARCANA_AUTO_COMPACT=0 must disable auto trigger"
    );

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "CONTRACT: read-only"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "Inspect module layout"),
    ];
    entries.extend(make_episodic_turns(12, 800));
    let before = entries_utf16_units(&entries);
    assert!(
        before > config.trigger_units(BUDGET),
        "fixture must cross threshold ({before} > {})",
        config.trigger_units(BUDGET)
    );
    let snapshot = entries.clone();

    // Auto mode does not compact when ARCANA_AUTO_COMPACT=0.
    let auto_out = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
        .expect("disabled auto mode returns SkippedDisabled");
    assert_eq!(auto_out.status, CompactionStatus::SkippedDisabled);
    assert_eq!(
        entries, snapshot,
        "disabled auto mode must not mutate entries"
    );

    // Manual mode still compacts on demand.
    let manual_out = compact_entries(
        &mut entries,
        BUDGET,
        &config,
        CompactionMode::Manual { focus: None },
    )
    .expect("manual compaction succeeds even when auto-compact is disabled");
    assert_eq!(manual_out.status, CompactionStatus::Compacted);
    assert!(manual_out.units_after <= compaction_target(BUDGET));
    assert!(manual_out.units_after < before);
}

#[test]
fn auto_compact_triggers_at_threshold_and_lands_within_band() {
    const BUDGET: usize = 40_000;
    let config = AutoCompactConfig::new(true, 0.80).expect("valid config");

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "ARAS AUTHORITY HEADER v1"),
        CompactionEntry::rigid(
            RigidKind::TaskFraming,
            "Verify band-bounded auto-compaction",
        ),
    ];
    entries.extend(make_episodic_turns(20, 1_200));

    let before = entries_utf16_units(&entries);
    assert!(
        before >= config.trigger_units(BUDGET),
        "fixture must cross 80% threshold: before={before}, trigger={}",
        config.trigger_units(BUDGET)
    );

    let outcome = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
        .expect("auto compaction succeeds");
    assert_eq!(outcome.status, CompactionStatus::Compacted);
    assert!(
        outcome.units_after <= compaction_target(BUDGET),
        "must land at or below target: {} > {}",
        outcome.units_after,
        compaction_target(BUDGET)
    );
    assert!(
        outcome.units_after >= compaction_floor(BUDGET),
        "must not collapse below floor: {} < {}",
        outcome.units_after,
        compaction_floor(BUDGET)
    );

    // Recent turns survive intact.
    let rendered = serialize_entries(&entries);
    assert!(
        rendered.contains("turn-19:"),
        "most recent turn must survive"
    );
    assert!(
        rendered.contains("turn-18:"),
        "second-newest turn must survive"
    );
    assert!(fits(&rendered, MC_FIELD_MAX_UTF16_UNITS));
}

#[test]
fn pinned_facts_survive_compaction_verbatim() {
    const BUDGET: usize = 16_000;
    let config = AutoCompactConfig::new(true, 0.80).expect("valid config");

    let pinned_text = "PinnedFact#1: MSRV=1.95; wire_ceiling=100000 UTF-16; emoji=\u{1F600}; cjk=\u{4E2D}\u{6587}";
    let work_mem_text = "WorkMem#1: active_files=[compaction.rs, lib.rs]; invariant=rigid_verbatim";

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "SYSTEM CONTRACT HEADER"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "Preserve pinned facts verbatim"),
        CompactionEntry::rigid_labeled(RigidKind::PinnedFact, "fact-1", pinned_text),
        CompactionEntry::rigid_labeled(RigidKind::WorkMem, "wm-1", work_mem_text),
    ];

    for cycle in 0..4 {
        entries.extend(make_episodic_turns(8, 1_000));
        let out = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
            .expect("compaction cycle must succeed");
        assert_eq!(out.status, CompactionStatus::Compacted, "cycle {cycle}");
        assert!(
            out.units_after <= compaction_target(BUDGET),
            "cycle {cycle}"
        );

        let found_pinned = entries.iter().find_map(|e| match e {
            CompactionEntry::Rigid(r) if r.kind == RigidKind::PinnedFact => {
                Some(r.content.as_str())
            }
            _ => None,
        });
        let found_wm = entries.iter().find_map(|e| match e {
            CompactionEntry::Rigid(r) if r.kind == RigidKind::WorkMem => Some(r.content.as_str()),
            _ => None,
        });
        assert_eq!(
            found_pinned,
            Some(pinned_text),
            "cycle {cycle}: PinnedFact drifted"
        );
        assert_eq!(
            found_wm,
            Some(work_mem_text),
            "cycle {cycle}: WorkMem drifted"
        );
    }
}

#[test]
fn rigid_items_survive_n_cycles_byte_identical() {
    const BUDGET: usize = 24_000;
    const CYCLES: usize = 6;
    let config = AutoCompactConfig::new(true, 0.78).expect("valid config");

    let rigid_items = vec![
        RigidEntry::new(
            RigidKind::SystemContractHeader,
            "SYSTEM-CONTRACT-HEADER: immutable framing",
        ),
        RigidEntry::new(
            RigidKind::TaskFraming,
            "TASK-FRAMING: multi-cycle rigid hash test",
        ),
        RigidEntry::with_label(
            RigidKind::Contract,
            "c-01",
            "CONTRACT: allowlist=[read,grep]",
        ),
        RigidEntry::with_label(RigidKind::Invariant, "inv-10", "INVARIANT: utf16 <= 100000"),
        RigidEntry::with_label(
            RigidKind::AuthoritySnapshot,
            "auth-1",
            "AUTHORITY: sha256=deadbeef",
        ),
        RigidEntry::with_label(RigidKind::PinnedFact, "pf-1", "PINNED: zero-unsafe-forbid"),
        RigidEntry::with_label(RigidKind::WorkMem, "wm-1", "WORKMEM: step=2/3"),
        RigidEntry::with_label(
            RigidKind::ConflictHold,
            "ch-1",
            "CONFLICT-HOLD: keep both sources",
        ),
        RigidEntry::with_label(
            RigidKind::AcceptanceReceiptRef,
            "rcpt-1",
            "RECEIPT: git:ab31112",
        ),
    ];
    let baseline_hashes: Vec<(RigidKind, String)> = rigid_items
        .iter()
        .map(|r| (r.kind, r.content_sha256()))
        .collect();

    let mut entries: Vec<CompactionEntry> = rigid_items
        .into_iter()
        .map(CompactionEntry::Rigid)
        .collect();

    for cycle in 1..=CYCLES {
        entries.extend(make_episodic_turns(10, 1_100));
        let outcome = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
            .expect("N-cycle compaction must succeed");
        assert_eq!(outcome.status, CompactionStatus::Compacted, "cycle {cycle}");
        assert!(
            outcome.units_after <= compaction_target(BUDGET),
            "cycle {cycle}"
        );

        let current_hashes: Vec<(RigidKind, String)> = entries
            .iter()
            .filter_map(|e| match e {
                CompactionEntry::Rigid(r) => Some((r.kind, r.content_sha256())),
                CompactionEntry::Episodic(_) => None,
            })
            .collect();
        assert_eq!(
            current_hashes, baseline_hashes,
            "cycle {cycle}: rigid entries must survive byte-identical in order"
        );

        // At most one checkpoint entry exists across sequential cycles.
        let checkpoints = entries
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    CompactionEntry::Episodic(EpisodicEntry {
                        kind: arcana_core::compaction::EpisodicKind::Checkpoint(_),
                        ..
                    })
                )
            })
            .count();
        assert!(
            checkpoints <= 1,
            "cycle {cycle}: expected <= 1 checkpoint, got {checkpoints}"
        );
    }
}

#[test]
fn rigid_over_budget_fails_closed() {
    const BUDGET: usize = 8_000;
    let target = compaction_target(BUDGET);
    let config = AutoCompactConfig::new(true, 0.80).expect("valid config");

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "SYSTEM CONTRACT"),
        CompactionEntry::rigid(RigidKind::PinnedFact, "R".repeat(target + 250)),
        CompactionEntry::Episodic(EpisodicEntry::assistant("small episodic turn")),
    ];
    let snapshot = entries.clone();

    let err = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
        .expect_err("rigid context exceeding compaction_target must fail closed");
    assert_eq!(err.code(), "RIGID_OVER_BUDGET");
    assert!(err.to_string().contains("RIGID_OVER_BUDGET"));
    assert!(matches!(
        err,
        CompactionError::RigidOverBudget {
            compaction_target: t,
            budget_utf16: BUDGET,
            ..
        } if t == target
    ));
    assert_eq!(
        entries, snapshot,
        "failed compaction must leave entries untouched"
    );

    // Manual compaction also fails closed with RIGID_OVER_BUDGET.
    let manual_err = compact_entries(
        &mut entries,
        BUDGET,
        &config,
        CompactionMode::Manual {
            focus: Some("auth"),
        },
    )
    .expect_err("manual compaction must also fail closed on rigid over budget");
    assert_eq!(manual_err.code(), "RIGID_OVER_BUDGET");
}

#[test]
fn compaction_refuses_to_drop_contract_header() {
    const BUDGET: usize = 10_000;
    // Even if a caller supplies an empty custom rigid_kinds set, SystemContractHeader
    // and TaskFraming remain mandatory immutable.
    let config = AutoCompactConfig::new(true, 0.80)
        .expect("valid config")
        .with_rigid_kinds(BTreeSet::new());
    assert!(config.protects_kind(RigidKind::SystemContractHeader));
    assert!(config.protects_kind(RigidKind::TaskFraming));

    let header = "AUTHORITY-CONTRACT-HEADER: immutable boundary policy";
    let task = "TASK: immutable task statement";
    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, header),
        CompactionEntry::rigid(RigidKind::TaskFraming, task),
    ];
    entries.extend(make_episodic_turns(12, 900));

    let out = compact_entries(&mut entries, BUDGET, &config, CompactionMode::Auto)
        .expect("compaction succeeds while preserving mandatory headers");
    assert_eq!(out.status, CompactionStatus::Compacted);
    assert!(matches!(
        &entries[0],
        CompactionEntry::Rigid(r) if r.kind == RigidKind::SystemContractHeader && r.content == header
    ));
    assert!(matches!(
        &entries[1],
        CompactionEntry::Rigid(r) if r.kind == RigidKind::TaskFraming && r.content == task
    ));

    // If the system contract header alone exceeds compaction_target, fail closed rather than dropping it.
    let mut oversized_header = vec![CompactionEntry::rigid(
        RigidKind::SystemContractHeader,
        "H".repeat(compaction_target(BUDGET) + 100),
    )];
    let err = compact_entries(
        &mut oversized_header,
        BUDGET,
        &config,
        CompactionMode::Manual { focus: None },
    )
    .expect_err("oversized contract header must fail closed, never be dropped");
    assert_eq!(err.code(), "RIGID_OVER_BUDGET");
}

#[test]
fn compaction_never_exceeds_mc_utf16_ceiling() {
    // Request a budget above MC_FIELD_MAX_UTF16_UNITS to verify hard clamping.
    let config = AutoCompactConfig::new(true, 0.80).expect("valid config");
    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "CONTRACT: UTF-16 safe"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "Handle emoji and CJK safely"),
    ];

    // Pathological multibyte turns: U+1F600 (2 UTF-16 units each) + CJK U+4E2D + U+20000 (surrogate pair).
    for turn in 0..8 {
        entries.push(CompactionEntry::Episodic(EpisodicEntry::assistant(
            format!("turn-{turn} {}", "\u{1F600}".repeat(8_000)),
        )));
        entries.push(CompactionEntry::Episodic(EpisodicEntry::tool_result(
            "read",
            format!(
                "{}{}",
                "\u{4E2D}\u{6587}".repeat(4_000),
                "\u{20000}".repeat(5_000)
            ),
        )));
    }
    let before = entries_utf16_units(&entries);
    assert!(
        before > MC_FIELD_MAX_UTF16_UNITS,
        "fixture must exceed 100k UTF-16 wall: {before}"
    );

    let out = compact_entries(
        &mut entries,
        MC_FIELD_MAX_UTF16_UNITS + 50_000,
        &config,
        CompactionMode::Auto,
    )
    .expect("compaction clamps budget to MC_FIELD_MAX_UTF16_UNITS and succeeds");
    assert_eq!(out.budget_utf16, MC_FIELD_MAX_UTF16_UNITS);
    let rendered = serialize_entries(&entries);
    assert!(
        fits(&rendered, MC_FIELD_MAX_UTF16_UNITS),
        "post-compaction prompt exceeded MC ceiling: {} UTF-16 units",
        utf16_units(&rendered)
    );
    assert_eq!(utf16_units(&rendered), out.units_after);
    assert!(out.units_after <= compaction_target(MC_FIELD_MAX_UTF16_UNITS));
}

#[test]
fn context_breakdown_reports_all_six_sections_and_not_measured_fallback() {
    const BUDGET: usize = 20_000;
    let config = AutoCompactConfig::new(true, 0.80).expect("valid config");
    let entries = vec![
        CompactionEntry::rigid(RigidKind::TaskFraming, "Check all 6 sections"),
        CompactionEntry::rigid(RigidKind::Contract, "Contract clause A"),
        CompactionEntry::rigid(RigidKind::PinnedFact, "Pinned fact alpha"),
        CompactionEntry::rigid(RigidKind::WorkMem, "Work memory beta"),
        CompactionEntry::Episodic(EpisodicEntry::assistant("Episodic reply one")),
        CompactionEntry::Episodic(EpisodicEntry::tool_result("grep", "line 1\nline 2")),
    ];

    let input = ContextBreakdownInput {
        model: Some("claude-sonnet-4"),
        budget_utf16: Some(BUDGET),
        system_text: "System prompt framing",
        instructions_text: "Operational instructions",
        tools_text: r#"[{"name":"read"}]"#,
        entries: &entries,
    };

    // Offline embedded tokenizer path.
    let measured = compute_context_breakdown(&input, &config, TokenizerMode::EmbeddedO200k);
    assert_eq!(measured.sections().len(), 6);
    assert_eq!(measured.sections_utf16_sum(), BUDGET);
    assert_eq!(measured.total_accounted_utf16_units, BUDGET);
    assert_eq!(measured.overflow_utf16_units, 0);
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
    assert!(measured.rigid_tokens.is_measured());
    assert!(measured.episodic_tokens.is_measured());
    assert!(measured.used_percent_of_window.is_some());
    assert!(!measured.rigid_over_target);

    let table = measured.render_table(&config);
    for section in [
        "system",
        "instructions",
        "tools",
        "pinned_facts",
        "messages",
        "remaining_headroom",
    ] {
        assert!(
            table.contains(section),
            "table missing section {section}:\n{table}"
        );
    }

    // Tokenizer unavailable path: explicit NOT_MEASURED, never fabricated tokens.
    let unmeasured = compute_context_breakdown(&input, &config, TokenizerMode::Unavailable);
    assert_eq!(unmeasured.sections_utf16_sum(), BUDGET);
    assert_eq!(unmeasured.used_tokens, TokenCount::NotMeasured);
    assert_eq!(unmeasured.rigid_tokens, TokenCount::NotMeasured);
    assert_eq!(unmeasured.episodic_tokens, TokenCount::NotMeasured);
    assert_eq!(
        unmeasured.remaining_headroom.tokens,
        TokenCount::NotMeasured
    );
    assert_eq!(unmeasured.used_percent_of_window, None);
    let unmeasured_table = unmeasured.render_table(&config);
    assert!(
        unmeasured_table.contains("NOT_MEASURED"),
        "unavailable tokenizer must emit NOT_MEASURED:\n{unmeasured_table}"
    );
}

#[test]
fn manual_focus_compaction_prioritizes_non_matching_episodic_entries() {
    const BUDGET: usize = 6_000;
    let config = AutoCompactConfig::new(true, 0.80)
        .expect("valid config")
        .with_keep_recent_entries(2);

    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "SYSTEM HEADER"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "Debug auth token refresh"),
        CompactionEntry::Episodic(EpisodicEntry::assistant(format!(
            "auth token refresh trace: {}",
            "a".repeat(800)
        ))),
        CompactionEntry::Episodic(EpisodicEntry::assistant(format!(
            "unrelated css padding note: {}",
            "b".repeat(1_800)
        ))),
        CompactionEntry::Episodic(EpisodicEntry::assistant(format!(
            "unrelated icon asset note: {}",
            "c".repeat(1_800)
        ))),
        CompactionEntry::Episodic(EpisodicEntry::assistant("recent step 1")),
        CompactionEntry::Episodic(EpisodicEntry::assistant("recent step 2")),
    ];

    let out = compact_entries(
        &mut entries,
        BUDGET,
        &config,
        CompactionMode::Manual {
            focus: Some("auth"),
        },
    )
    .expect("manual focus compaction succeeds");
    assert_eq!(out.status, CompactionStatus::Compacted);
    assert!(out.units_after <= compaction_target(BUDGET));

    let rendered = serialize_entries(&entries);
    assert!(
        rendered.contains("auth token refresh trace"),
        "focus-matching entry should be retained over unrelated older entries:\n{rendered}"
    );
    assert!(
        rendered.contains("Focus: auth"),
        "checkpoint marker should record focus:\n{rendered}"
    );
}

#[test]
fn compaction_markers_clean_room_origin() {
    const BUDGET: usize = 4_000;
    let config = AutoCompactConfig::new(true, 0.80)
        .expect("valid config")
        .with_keep_recent_entries(2);
    let mut entries = vec![
        CompactionEntry::rigid(RigidKind::SystemContractHeader, "SYSTEM"),
        CompactionEntry::rigid(RigidKind::TaskFraming, "TASK"),
    ];
    entries.extend(make_episodic_turns(6, 500));

    let out = compact_entries(
        &mut entries,
        BUDGET,
        &config,
        CompactionMode::Manual {
            focus: Some("diagnostics"),
        },
    )
    .expect("compaction succeeds");
    let checkpoint = out.checkpoint.expect("checkpoint produced");
    let marker = checkpoint.render();

    assert!(marker.starts_with("ARCANA CHECKPOINT"));
    let lower = marker.to_ascii_lowercase();
    for forbidden in [
        "rustagent",
        "claude code",
        "compact_boundary",
        "microcompact_boundary",
        "honest",
        "fair",
        "transparent",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden external or banned string `{forbidden}` found in marker: {marker}"
        );
    }
}

#[test]
fn model_context_window_catalog_known_and_fallback() {
    let claude = lookup_model_window(Some("anthropic/claude-sonnet-4"));
    assert_eq!(claude.source, ModelWindowSource::Catalog);
    assert!(claude.context_window_tokens >= 200_000);

    let gpt = lookup_model_window(Some("GPT-4o"));
    assert_eq!(gpt.source, ModelWindowSource::Catalog);
    assert_eq!(gpt.context_window_tokens, 128_000);

    let unknown = lookup_model_window(Some("custom-unknown-model-v9"));
    assert_eq!(unknown.source, ModelWindowSource::ConservativeDefault);
    assert_eq!(
        unknown.context_window_tokens,
        CONSERVATIVE_DEFAULT_CONTEXT_WINDOW_TOKENS
    );

    let none_model = lookup_model_window(None);
    assert_eq!(none_model.source, ModelWindowSource::ConservativeDefault);
    assert_eq!(
        none_model.effective_utf16_budget(Some(MC_FIELD_MAX_UTF16_UNITS + 9_999)),
        MC_FIELD_MAX_UTF16_UNITS
    );
}
