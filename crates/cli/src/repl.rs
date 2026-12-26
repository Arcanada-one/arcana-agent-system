//! `arcana` with no subcommand — the interactive REPL.
//!
//! This module owns the *interaction* only. The agent loop it drives is the
//! existing one: it builds a single [`Session`] — the
//! same composition `arcana demo` uses (real [`Driver`](arcana_core::agent_loop::Driver), multi-model
//! `ModelPolicy`, fused `CapabilityExecutor` owning the tool dispatcher,
//! permission cascade and audit log) — and runs one task per line against it.
//! **No second agent-loop driver is introduced here**; that was the explicit
//! constraint on this work, since a parallel driver would immediately drift
//! from the audited one.
//!
//! Building the session ONCE (rather than per line) is what makes this a
//! session rather than a loop around `arcana demo`: the audit log is a single
//! append-only file for the whole conversation, and the `CostTracker`
//! accumulates spend across turns instead of resetting on each one.
//!
//! ## Terminal and non-terminal stdin
//!
//! On a TTY the prompt is `rustyline` (already a dependency, and already used
//! by the permission cascade), giving line editing and in-memory history.
//! When stdin is NOT a terminal — a pipe, a heredoc, CI — `rustyline` cannot
//! run, so the REPL reads plain lines from stdin instead. That path is what
//! keeps `echo 'task' | arcana` predictable rather than hanging or erroring,
//! and it is what the tests drive.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;

use arcana_core::agent_loop::{DriverConfig, TerminalReason};
use arcana_core::compaction::{CompactionError, CompactionOutcome, TokenizerMode};
use arcana_core::dispatch::ModelPolicy;

use crate::demo::{PermissionMode, Session};
use crate::usage::TurnSpend;

/// Fallback audit directory when the XDG state home cannot be resolved.
const FALLBACK_STATE_DIR: &str = ".arcana-state";

/// Resolve the directory the interactive session writes its audit log to.
///
/// This is the per-user XDG state home (`~/.local/state/arcana`, honouring
/// `XDG_STATE_HOME`) — the same place `bootstrap::assemble` puts `whoami`'s
/// log, and deliberately NOT a fixed path under the shared system temp dir. A
/// predictable `/tmp` path is both a multi-user hazard on a shared host and a
/// race between concurrent sessions: an earlier revision of this module used
/// one, and ten parallel integration tests promptly raced on it.
fn audit_dir() -> PathBuf {
    xdg::BaseDirectories::with_prefix("arcana")
        .get_state_home()
        .unwrap_or_else(|| PathBuf::from(FALLBACK_STATE_DIR))
}

/// Connector id recorded on interactive turns.
/// Connector the interactive session dispatches through.
///
/// This is a CONNECTOR id, not a route label: `DriverConfig::connector_id` goes
/// straight onto the wire (`agent_loop.rs`, `ExecuteRequest::new`). It used to
/// read `arcana-repl`, which no connector answers to, so every live turn came
/// back `404 Connector "arcana-repl" not found` — collapsed to `ConnectorFatal`
/// with the message discarded, which is why the session appeared to fail for no
/// reason while `curl` to the same endpoint succeeded.
///
/// `orq` is the id every working path already uses: `kb_read.rs` names it as a
/// constant and asserts that every request it issues goes there.
const REPL_CONNECTOR_ID: &str = "orq";

/// The prompt shown on a terminal.
const PROMPT: &str = "arcana> ";

/// What a line of input asks the REPL to do.
///
/// Split out as a pure function so the control vocabulary is unit-testable
/// without a terminal, a connector, or an agent loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    /// Blank or whitespace-only — redisplay the prompt, do not spend a turn.
    Skip,
    /// An explicit exit word.
    Exit,
    /// A task to drive through the agent loop.
    Task(&'a str),
    /// Print local help. Costs nothing and reaches no model.
    Help,
    /// Print a 6-section tabular breakdown of current session context usage.
    Context,
    /// Manually compact episodic conversation history, with an optional focus.
    Compact(Option<&'a str>),
    /// A slash word that is not a command. Refused locally rather than billed.
    Unknown(&'a str),
}

/// Classify one line of REPL input.
///
/// `exit`, `quit` and `:q` are the exit words, matched case-insensitively
/// after trimming.
///
/// ## Slash words
///
/// This REPL deliberately has no command PREFIX — its subject matter is
/// natural-language tasks, and reserving `/` wholesale would break perfectly
/// good input like `/etc/hosts` or `/etc/passwd is world-readable, explain why`.
/// That reasoning still holds and is why the rules below are so narrow.
///
/// What did not hold is passing every slash word to the model. `/help`, `/exit`
/// and `/quit` are near-universal in CLIs, and each was sent as a prompt and
/// BILLED — `/help` returning 381 tokens of the model inventing a feature list
/// for a product it knows nothing about, presented as though it were this CLI's
/// own help. That is worse than the charge: it is the agent describing
/// capabilities it does not have, to the person deciding whether to trust it.
///
/// So the rules are deliberately conservative:
///
/// - an EXACT match against a tiny closed set (`/help`, `/exit`, `/quit`,
///   `/q`, `/context`, `/compact`, or `/compact <focus>`) is a command;
/// - a single slash-led token without a second `/` that is not in that set is
///   refused locally, with no charge, because it is far likelier a mistyped
///   command than a task;
/// - filesystem paths containing a second `/` (such as `/etc/hosts` or
///   `/tmp/work`) and anything with whitespace outside `/compact <focus>`
///   remain tasks.
///
/// A leading-space escape hatch was tried and removed: it made `  exit  ` — a
/// stray space before an exit word — a billed task, which is this very bug in a
/// new costume. A stray leading space is far likelier a typo than an intent to
/// escape. Since only bare single tokens match, anyone wanting the model to
/// discuss `/help` can write it in a sentence, which is how it would be asked
/// anyway.
#[must_use]
pub fn classify(line: &str) -> Action<'_> {
    const COMPACT_CMD: &str = "/compact";

    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Action::Skip;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "exit" | "quit" | ":q" | "/exit" | "/quit" | "/q"
    ) {
        return Action::Exit;
    }
    if matches!(lower.as_str(), "help" | "/help" | "/?" | "?") {
        return Action::Help;
    }
    if lower == "/context" {
        return Action::Context;
    }
    if lower == COMPACT_CMD {
        return Action::Compact(None);
    }
    if let Some(rest) = trimmed.get(COMPACT_CMD.len()..).filter(|rest| {
        trimmed
            .get(..COMPACT_CMD.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(COMPACT_CMD))
            && rest.chars().next().is_some_and(char::is_whitespace)
    }) {
        let focus = rest.trim();
        return Action::Compact((!focus.is_empty()).then_some(focus));
    }
    // Only a bare single-segment slash token (no whitespace and no second `/`,
    // so paths like `/etc/hosts` or `/tmp/work` remain tasks).
    if trimmed.starts_with('/')
        && !trimmed.contains(char::is_whitespace)
        && !trimmed.get(1..).is_some_and(|rest| rest.contains('/'))
    {
        return Action::Unknown(trimmed);
    }
    Action::Task(trimmed)
}

/// The local help text. Printed without reaching a model, so it costs nothing
/// and cannot be invented.
pub(crate) const REPL_HELP: &str = "\
Type a task in plain language and press Enter; the agent works on it and prints
the result. Commands, handled locally and never billed:

  help, /help, ?        this text
  /context              show context budget usage by section
  /compact [focus]      compact episodic history (optional focus keywords)
  exit, quit, /exit     leave the session (Ctrl-D also works)

Anything else is sent to the model. Only these exact commands are intercepted,
so filesystem paths like `/etc/hosts` or `/etc/passwd is world-readable` remain
tasks.";

/// Format the deterministic operator report for `/compact [focus]`.
///
/// On refusal (`Err`), prints the stable machine error code followed by the
/// single plain actionable sentence stating what the operator can do.
#[must_use]
pub fn format_compact_report(
    result: &Result<CompactionOutcome, CompactionError>,
    focus: Option<&str>,
) -> String {
    match result {
        Ok(outcome) => {
            let mut report = outcome.summary_line();
            if let Some(checkpoint) = &outcome.checkpoint {
                report.push_str("\n  ");
                report.push_str(&checkpoint.render());
            } else if let Some(focus_text) = focus.map(str::trim).filter(|s| !s.is_empty()) {
                report.push_str(" (focus: ");
                report.push_str(focus_text);
                report.push(')');
            }
            report
        }
        Err(err) => format!("arcana: {err}"),
    }
}

/// Entry point for the no-subcommand invocation. Returns a process exit code.
///
/// `0` when the session stood up and every turn it ran reached
/// [`TerminalReason::Completed`]. `1` when the session could not be built, or
/// when any turn ended on some other verdict.
///
/// This used to return `0` unconditionally on a clean session end, on the
/// argument that a failed task is a printed result rather than a failed
/// session. That reasoning does not survive contact with a script:
/// `printf 'task\n' | arcana --live` against an out-of-credit key printed
/// `ConnectorFatal` and exited `0`, so `arcana ... && deploy` deployed.
/// `arcana demo` already exits `1` on the identical condition, and two
/// commands wrapping the same driver must not disagree about what failure is.
#[must_use]
pub fn run_repl(live: bool) -> i32 {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("arcana: failed to start async runtime: {err}");
            return 1;
        }
    };

    let Some(mut session) = Session::build(live, false, audit_dir(), PermissionMode::Interactive)
    else {
        return 1;
    };

    // A session runs many billable turns, so it is the surface where an
    // unhandled Ctrl-C costs the most: today it kills the process mid-turn and
    // the operator loses the session, the spend line, and the audit record of
    // the dispatch they are about to be charged for.
    let interrupt = crate::interrupt::Interrupt::install();

    // The normal session banner is a readiness boundary: publish it only once
    // the listener has confirmed registration. Earlier version output is not
    // proof that SIGINT has stopped using the kernel's default disposition.
    let session_label = if interrupt.is_some() {
        "interactive session"
    } else {
        "interactive session (Ctrl-C listener unavailable)"
    };
    println!(
        "arcana {} — {session_label}. `exit` or Ctrl-D to leave.",
        env!("CARGO_PKG_VERSION")
    );
    println!("audit log: {}", session.audit_log_path().display());

    if std::io::stdin().is_terminal() {
        run_terminal(&runtime, &mut session, interrupt.as_ref())
    } else {
        run_piped(&runtime, &mut session, interrupt.as_ref())
    }
}

/// Tracks whether any turn in the session ended on a non-`Completed` verdict.
///
/// Held by the reader loops and folded into the process exit code, so a
/// session whose turns all failed cannot report success.
#[derive(Default)]
struct SessionOutcome {
    any_turn_failed: bool,
    /// Set when a turn ended because the operator pressed Ctrl-C.
    ///
    /// Tracked separately from `any_turn_failed` because a shell reads the two
    /// differently: `1` says this product could not do the job, `130` says the
    /// human stopped it. Collapsing them would make `arcana ... || rollback`
    /// fire a rollback on a deliberate interrupt.
    interrupted: bool,
}

impl SessionOutcome {
    /// `0` when every turn completed, `130` when the operator interrupted one,
    /// `1` when any turn failed for another reason.
    const fn exit_code(&self) -> i32 {
        if self.interrupted {
            crate::interrupt::EXIT_INTERRUPTED
        } else if self.any_turn_failed {
            1
        } else {
            0
        }
    }
}

/// Mutable state threaded through one interactive REPL loop.
struct ReplState {
    spend: arcana_core::cost::CostSnapshot,
    outcome: SessionOutcome,
}

impl ReplState {
    fn new() -> Self {
        Self {
            spend: crate::usage::zero_snapshot(),
            outcome: SessionOutcome::default(),
        }
    }
}

/// Interactive path: `rustyline` owns the prompt, history and key handling.
fn run_terminal(
    runtime: &tokio::runtime::Runtime,
    session: &mut Session,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> i32 {
    use rustyline::error::ReadlineError;

    let mut state = ReplState::new();
    let mut stdout = std::io::stdout();

    let mut editor = match rustyline::DefaultEditor::new() {
        Ok(editor) => editor,
        Err(err) => {
            // A terminal that rustyline cannot drive is not a reason to die:
            // fall back to the plain reader rather than denying the operator a
            // session.
            eprintln!("arcana: line editor unavailable ({err}); falling back to plain input");
            return run_piped(runtime, session, interrupt);
        }
    };

    loop {
        match editor.readline(PROMPT) {
            Ok(line) => {
                let action = classify(&line);
                if let Action::Task(task) = action {
                    // Ignore a history-write failure: losing a history entry
                    // must never abort the operator's session.
                    let _ = editor.add_history_entry(task);
                }
                if !handle_action(action, runtime, session, &mut state, &mut stdout, interrupt) {
                    break;
                }
            }
            // Ctrl-C abandons the current line, as in every other REPL; it does
            // not end the session (Ctrl-D / `exit` do).
            Err(ReadlineError::Interrupted) => {}
            Err(ReadlineError::Eof) => break,
            Err(err) => {
                eprintln!("arcana: input error: {err}");
                return 1;
            }
        }
    }
    println!("bye");
    state.outcome.exit_code()
}

/// Non-terminal path: plain line reads from stdin, no prompt, no history.
fn run_piped(
    runtime: &tokio::runtime::Runtime,
    session: &mut Session,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> i32 {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    run_repl_with_io(runtime, session, stdin.lock(), &mut stdout, interrupt)
}

/// Drive the non-terminal REPL loop over caller-supplied `reader` and `out`.
///
/// Exposed for deterministic integration testing against custom [`Session`]
/// fixtures without spawning a subprocess.
#[must_use]
pub fn run_repl_with_io<R: BufRead, W: Write>(
    runtime: &tokio::runtime::Runtime,
    session: &mut Session,
    reader: R,
    out: &mut W,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> i32 {
    let mut state = ReplState::new();
    for line in reader.lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                eprintln!("arcana: input error: {err}");
                return 1;
            }
        };
        let action = classify(&line);
        if !handle_action(action, runtime, session, &mut state, out, interrupt) {
            break;
        }
    }
    state.outcome.exit_code()
}

/// Execute one classified REPL action. Returns `false` when the session should
/// exit (`Action::Exit`).
fn handle_action<W: Write>(
    action: Action<'_>,
    runtime: &tokio::runtime::Runtime,
    session: &mut Session,
    state: &mut ReplState,
    out: &mut W,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> bool {
    match action {
        Action::Skip => {}
        Action::Exit => return false,
        Action::Help => {
            let _ = writeln!(out, "{REPL_HELP}");
            let _ = out.flush();
        }
        Action::Context => {
            let preferred = crate::models::resolve(None).model;
            let table =
                session.render_context_table(preferred.as_deref(), TokenizerMode::EmbeddedO200k);
            let _ = write!(out, "{table}");
            let _ = out.flush();
        }
        Action::Compact(focus) => {
            let result = session.compact(focus);
            let report = format_compact_report(&result, focus);
            let _ = writeln!(out, "{report}");
            let _ = out.flush();
        }
        Action::Unknown(word) => {
            let _ = writeln!(
                out,
                "unknown command {word} — type /help for commands. Put it in a \
                 sentence if you meant it as a task."
            );
            let _ = out.flush();
        }
        Action::Task(task) => {
            drive(runtime, session, task, state, out, interrupt);
        }
    }
    true
}

/// Run one task through the shared session and print the outcome.
///
/// `state.spend` carries the session's cumulative cost as of the last turn, so
/// the spend line can report THIS turn rather than everything so far.
fn drive<W: Write>(
    runtime: &tokio::runtime::Runtime,
    session: &mut Session,
    task: &str,
    state: &mut ReplState,
    out_writer: &mut W,
    interrupt: Option<&crate::interrupt::Interrupt>,
) {
    // ARAS-0065 — honour the operator's chosen model. Without this the
    // preference would be a file nothing reads: `arcana models use` would
    // report success and change nothing about what the agent actually calls.
    //
    // An EXPLICIT choice pins the policy to that single model. Setting
    // `config.model` alone is not enough: it only supplies the policy's
    // `Default` fallback, so task-typed turns keep routing to the tiered
    // models and the operator's choice is silently ignored on exactly the
    // turns that cost money.
    //
    // With no explicit choice, the tiered policy is left alone — defaulting
    // into single-model would disable cost-tiered dispatch for everyone who
    // never ran `models use`.
    let mut config = DriverConfig::new(REPL_CONNECTOR_ID);
    config.context_budget_units = session.context_budget_units();
    if let Some(chosen) = crate::models::resolve(None).model {
        config.policy = ModelPolicy::single_model(&chosen);
        config.model = Some(chosen);
    }
    // Armed only for the duration of the turn. Between turns the slot is empty
    // and a Ctrl-C leaves the session, which is what a Ctrl-C at a prompt has
    // always meant.
    let (cancel, turn_guard) = crate::interrupt::arm(interrupt);
    let out = runtime.block_on(session.run_repl_turn(task, config, cancel));
    drop(turn_guard);

    // ARAS-0065 — say which model answered. Without this the operator's choice
    // is unobservable: `models use` could silently fail to reach the loop and
    // nothing on screen would differ.
    if !out.selected_models.is_empty() {
        let _ = writeln!(out_writer, "[{}]", out.selected_models.join(" -> "));
    }

    if let Some(text) = out.final_text.as_deref() {
        let _ = writeln!(out_writer, "{text}");
    } else {
        // A run that ended without final text still has to say something, or
        // the operator is left staring at a silent prompt wondering whether
        // anything ran at all.
        let _ = writeln!(out_writer, "(no final text — {})", out.reason);
        if let Some(detail) = out.terminal_detail.as_deref() {
            let _ = writeln!(out_writer, "arcana: {detail}");
        }
    }
    // ARAS-0066 — what this turn cost, and the session so far. Shown even on a
    // failed turn: a turn that burned tokens and then failed still spent money,
    // and hiding that would understate the bill.
    let turn = TurnSpend::between(&state.spend, &out.cost);
    let _ = writeln!(
        out_writer,
        "{}",
        crate::usage::turn_line(&turn, out.cost.total_cost_usd_micros)
    );
    state.spend = out.cost;

    if out.reason == TerminalReason::AbortedByOperator {
        // The spend line above is the point of having waited: it is the exact
        // amount the interrupted dispatch cost, not a hedge about whether it
        // cost anything.
        state.outcome.interrupted = true;
        eprintln!("arcana: turn aborted by the operator; the amount above was charged");
    } else if !out.reason.is_success() {
        state.outcome.any_turn_failed = true;
        eprintln!("arcana: turn ended — {} ({:?})", out.reason, out.reason);
    }
    // Interactive output is read as it appears, so flush rather than waiting
    // for the buffer to fill.
    let _ = out_writer.flush();
}

#[cfg(test)]
mod tests {
    use arcana_core::compaction::CompactionError;

    use super::{classify, format_compact_report, Action, REPL_HELP};

    #[test]
    fn blank_and_whitespace_lines_are_skipped() {
        assert_eq!(classify(""), Action::Skip);
        assert_eq!(classify("   "), Action::Skip);
        assert_eq!(classify("\t \n"), Action::Skip);
    }

    #[test]
    fn slash_commands_are_handled_locally_and_never_billed() {
        // Each of these was sent to the model as a prompt and charged. `/help`
        // returned 381 tokens of invented documentation for this product.
        for word in ["/help", "help", "/?", "?", "/HELP"] {
            assert!(matches!(classify(word), Action::Help), "{word}");
        }
        for word in ["/exit", "/quit", "/q", "/EXIT"] {
            assert!(matches!(classify(word), Action::Exit), "{word}");
        }
        for word in ["/context", "/CONTEXT", "  /context  "] {
            assert_eq!(classify(word), Action::Context, "{word}");
        }
        for word in ["/compact", "/COMPACT", "  /compact  "] {
            assert_eq!(classify(word), Action::Compact(None), "{word}");
        }
        assert_eq!(
            classify("/compact keep auth errors"),
            Action::Compact(Some("keep auth errors"))
        );
        assert_eq!(
            classify("  /COMPACT   sql schema  "),
            Action::Compact(Some("sql schema"))
        );
    }

    #[test]
    fn a_mistyped_command_is_refused_rather_than_charged() {
        assert!(matches!(classify("/halp"), Action::Unknown("/halp")));
        assert!(matches!(classify("/hepl"), Action::Unknown(_)));
        assert!(matches!(
            classify("/compaction"),
            Action::Unknown("/compaction")
        ));
    }

    #[test]
    fn a_task_that_merely_begins_with_a_slash_is_still_a_task() {
        // The REPL's subject is natural language and filesystem paths.
        // Reserving `/` wholesale would break real input.
        for task in [
            "/etc/hosts",
            "/tmp/work",
            "/path/to/file",
            "/compact/notes.md",
            "/context/notes.md",
            "/etc/passwd is world-readable, explain why",
            "/var/log/syslog keeps growing",
        ] {
            assert_eq!(classify(task), Action::Task(task), "{task}");
        }
    }

    #[test]
    fn surrounding_whitespace_never_changes_what_a_line_means() {
        // A leading-space escape hatch was tried and removed: it turned
        // `  exit  ` into a BILLED task, which is this bug in a new costume.
        assert!(matches!(classify("  exit  "), Action::Exit));
        assert!(matches!(classify("  /help "), Action::Help));
        assert!(matches!(classify(" /halp"), Action::Unknown("/halp")));
    }

    #[test]
    fn exit_words_end_the_session_case_insensitively() {
        for word in ["exit", "quit", ":q", "EXIT", "Quit", "  exit  "] {
            assert_eq!(classify(word), Action::Exit, "expected {word:?} to exit");
        }
    }

    #[test]
    fn ordinary_input_is_a_task_and_is_trimmed() {
        assert_eq!(
            classify("  summarise the readme  "),
            Action::Task("summarise the readme")
        );
    }

    #[test]
    fn a_task_that_merely_contains_an_exit_word_is_not_an_exit() {
        // Guards the obvious over-match: substring testing here would silently
        // truncate a real task.
        assert_eq!(
            classify("explain how to exit vim"),
            Action::Task("explain how to exit vim")
        );
    }

    #[test]
    fn refused_compact_report_is_one_plain_actionable_sentence() {
        let err = CompactionError::RigidOverBudget {
            rigid_units: 70_000,
            compaction_target: 67_500,
            budget_utf16: 90_000,
        };
        let rendered = format_compact_report(&Err(err), None);
        assert!(rendered.contains("RIGID_OVER_BUDGET"));
        assert!(rendered.contains("unpin or shorten non-essential rigid items"));
        assert_eq!(rendered.matches('.').count(), 1, "one sentence: {rendered}");
    }

    #[test]
    fn repl_help_is_clean_room_and_lists_new_commands() {
        assert!(REPL_HELP.contains("/context"));
        assert!(REPL_HELP.contains("/compact [focus]"));
        let lower = REPL_HELP.to_ascii_lowercase();
        for forbidden in ["rustagent", "ecosystem", "honest", "fair", "transparent"] {
            assert!(
                !lower.contains(forbidden),
                "forbidden wording `{forbidden}` in REPL_HELP"
            );
        }
    }
}
