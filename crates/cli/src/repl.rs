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
#[derive(Debug, PartialEq, Eq)]
pub enum Action<'a> {
    /// Blank or whitespace-only — redisplay the prompt, do not spend a turn.
    Skip,
    /// An explicit exit word.
    Exit,
    /// A task to drive through the agent loop.
    Task(&'a str),
    /// Print local help. Costs nothing and reaches no model.
    Help,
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
/// good input like `/etc/passwd is world-readable, explain why`. That reasoning
/// still holds and is why the rules below are so narrow.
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
/// - an EXACT match against a tiny closed set is a command;
/// - a single slash-led token that is not in that set is refused locally, with
///   no charge, because it is far likelier a mistyped command than a task;
/// - anything with whitespace in it is a task, slash or not.
///
/// A leading-space escape hatch was tried and removed: it made `  exit  ` — a
/// stray space before an exit word — a billed task, which is this very bug in a
/// new costume. A stray leading space is far likelier a typo than an intent to
/// escape. Since only bare single tokens match, anyone wanting the model to
/// discuss `/help` can write it in a sentence, which is how it would be asked
/// anyway.
#[must_use]
pub fn classify(line: &str) -> Action<'_> {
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
    // Only a bare slash token. `/etc/passwd is world-readable` has whitespace
    // and stays a task.
    if trimmed.starts_with('/') && !trimmed.contains(char::is_whitespace) {
        return Action::Unknown(trimmed);
    }
    Action::Task(trimmed)
}

/// The local help text. Printed without reaching a model, so it costs nothing
/// and cannot be invented.
pub(crate) const REPL_HELP: &str = "\
Type a task in plain language and press Enter; the agent works on it and prints
the result. Commands, handled locally and never billed:

  help, /help, ?     this text
  exit, quit, /exit  leave the session (Ctrl-D also works)

Anything else is sent to the model. Only these exact words are commands, so a
line like `/etc/passwd is world-readable` is still a task.";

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

    let Some(session) = Session::build(live, false, audit_dir(), PermissionMode::Interactive)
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
        run_terminal(&runtime, &session, interrupt.as_ref())
    } else {
        run_piped(&runtime, &session, interrupt.as_ref())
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

/// Interactive path: `rustyline` owns the prompt, history and key handling.
fn run_terminal(
    runtime: &tokio::runtime::Runtime,
    session: &Session,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> i32 {
    use rustyline::error::ReadlineError;

    let mut spend = crate::usage::zero_snapshot();
    let mut outcome = SessionOutcome::default();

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
                match classify(&line) {
                    Action::Skip => {}
                    Action::Exit => break,
                    Action::Help => println!("{REPL_HELP}"),
                    Action::Unknown(word) => println!(
                        "unknown command {word} — type /help for commands. Put it in a \
                         sentence if you meant it as a task."
                    ),
                    Action::Task(task) => {
                        // Ignore a history-write failure: losing a history entry
                        // must never abort the operator's session.
                        let _ = editor.add_history_entry(task);
                        drive(runtime, session, task, &mut spend, &mut outcome, interrupt);
                    }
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
    outcome.exit_code()
}

/// Non-terminal path: plain line reads from stdin, no prompt, no history.
fn run_piped(
    runtime: &tokio::runtime::Runtime,
    session: &Session,
    interrupt: Option<&crate::interrupt::Interrupt>,
) -> i32 {
    let mut spend = crate::usage::zero_snapshot();
    let mut outcome = SessionOutcome::default();
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(err) => {
                eprintln!("arcana: input error: {err}");
                return 1;
            }
        };
        match classify(&line) {
            Action::Skip => {}
            Action::Exit => break,
            Action::Help => println!("{REPL_HELP}"),
            Action::Unknown(word) => println!(
                "unknown command {word} — type /help for commands. Put it in a \
                 sentence if you meant it as a task."
            ),
            Action::Task(task) => {
                drive(runtime, session, task, &mut spend, &mut outcome, interrupt);
            }
        }
    }
    outcome.exit_code()
}

/// Run one task through the shared session and print the outcome.
///
/// `previous` carries the session's cumulative cost as of the last turn, so the
/// spend line can report THIS turn rather than everything so far.
fn drive(
    runtime: &tokio::runtime::Runtime,
    session: &Session,
    task: &str,
    previous: &mut arcana_core::cost::CostSnapshot,
    outcome: &mut SessionOutcome,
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
    if let Some(chosen) = crate::models::resolve(None).model {
        config.policy = ModelPolicy::single_model(&chosen);
        config.model = Some(chosen);
    }
    // Armed only for the duration of the turn. Between turns the slot is empty
    // and a Ctrl-C leaves the session, which is what a Ctrl-C at a prompt has
    // always meant.
    let (cancel, turn_guard) = crate::interrupt::arm(interrupt);
    let out = runtime.block_on(session.run_task(task, config, cancel));
    drop(turn_guard);

    // ARAS-0065 — say which model answered. Without this the operator's choice
    // is unobservable: `models use` could silently fail to reach the loop and
    // nothing on screen would differ.
    if !out.selected_models.is_empty() {
        println!("[{}]", out.selected_models.join(" -> "));
    }

    match out.final_text.as_deref() {
        Some(text) => println!("{text}"),
        // A run that ended without final text still has to say something, or
        // the operator is left staring at a silent prompt wondering whether
        // anything ran at all.
        None => println!("(no final text — {})", out.reason),
    }
    // ARAS-0066 — what this turn cost, and the session so far. Shown even on a
    // failed turn: a turn that burned tokens and then failed still spent money,
    // and hiding that would understate the bill.
    let turn = TurnSpend::between(previous, &out.cost);
    println!(
        "{}",
        crate::usage::turn_line(&turn, out.cost.total_cost_usd_micros)
    );
    *previous = out.cost;

    if out.reason == TerminalReason::AbortedByOperator {
        // The spend line above is the point of having waited: it is the exact
        // amount the interrupted dispatch cost, not a hedge about whether it
        // cost anything.
        outcome.interrupted = true;
        eprintln!("arcana: turn aborted by the operator; the amount above was charged");
    } else if !out.reason.is_success() {
        outcome.any_turn_failed = true;
        eprintln!("arcana: turn ended — {} ({:?})", out.reason, out.reason);
    }
    // Interactive output is read as it appears, so flush rather than waiting
    // for the buffer to fill.
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::{classify, Action};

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
    }

    #[test]
    fn a_mistyped_command_is_refused_rather_than_charged() {
        assert!(matches!(classify("/halp"), Action::Unknown("/halp")));
        assert!(matches!(classify("/hepl"), Action::Unknown(_)));
    }

    #[test]
    fn a_task_that_merely_begins_with_a_slash_is_still_a_task() {
        // The REPL's subject is natural language. Reserving `/` wholesale would
        // break real input, which is why only bare slash TOKENS are commands.
        for task in [
            "/etc/passwd is world-readable, explain why",
            "/var/log/syslog keeps growing",
        ] {
            assert!(matches!(classify(task), Action::Task(_)), "{task}");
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
}
