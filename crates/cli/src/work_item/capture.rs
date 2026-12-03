//! Optional local result retention after task-run admission.
//!
//! The selected parent must remain under the operator's control. Exclusive
//! creation and a final index prevent ordinary overwrites and distinguish
//! partial captures; this is not a hostile-filesystem boundary or a multi-file
//! crash transaction. Neither capture completion nor a local capture id grants
//! authority, verifies source integrity, or accepts a task.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use arcana_core::contract::digest_of;
use serde::Serialize;

use crate::effect::EffectExpectation;
use crate::learning_trace::Trace;
use crate::receipt::{ReadinessReceipt, RunSection};
use crate::run::{verdict_of, RunSummary};

const RECEIPT: &str = "readiness-receipt.json";
const TRACE: &str = "learning-trace.json";
const ANSWER: &str = "final-output.txt";
const INDEX: &str = "capture-index.json";
const PENDING_INDEX: &str = "capture-index.pending";
pub(super) const MISSING_OUTPUT: &str = "FINAL_OUTPUT_MISSING";
const BLANK_OUTPUT: &str = "FINAL_OUTPUT_BLANK";
static NEXT_CAPTURE: AtomicU64 = AtomicU64::new(0);

pub(super) struct Capture {
    directory: PathBuf,
    capture_id: String,
}

pub(super) struct Retained {
    pub index_path: PathBuf,
    pub delivery_refusal: Option<&'static str>,
}

#[derive(Serialize)]
struct Artifact {
    path: &'static str,
    sha256: String,
    bytes: usize,
}

impl Artifact {
    fn of(path: &'static str, bytes: &[u8]) -> Self {
        Self {
            path,
            sha256: digest_of(bytes),
            bytes: bytes.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum OutputState {
    Absent,
    Empty,
    Whitespace,
    Present,
}

impl OutputState {
    fn of(text: Option<&str>) -> Self {
        match text {
            None => Self::Absent,
            Some("") => Self::Empty,
            Some(text) if text.trim().is_empty() => Self::Whitespace,
            Some(_) => Self::Present,
        }
    }
}

#[derive(Serialize)]
struct FinalOutput {
    state: OutputState,
    artifact: Option<Artifact>,
}

/// A local file index, deliberately separate from the unchanged v1 receipts.
#[derive(Serialize)]
struct Index<'a> {
    format_version: u8,
    capture_id: &'a str,
    identity_scope: &'static str,
    capture_complete: bool,
    task_acceptance: &'static str,
    task_id: &'a str,
    contract_digest: &'a str,
    measured_at: &'a str,
    produced_by: &'a str,
    workspace: &'a str,
    worktree_sha: Option<&'a str>,
    trace_id: &'a str,
    native_outcome: &'a RunSection,
    delivery_refusal: Option<&'static str>,
    final_output: FinalOutput,
    receipt: Artifact,
    learning_trace: Artifact,
}

impl Capture {
    pub(super) fn prepare(parent: &Path, workspace: &Path) -> Result<Self, String> {
        let workspace = workspace
            .canonicalize()
            .map_err(|err| format!("cannot resolve capture workspace: {err}"))?;
        if !workspace.is_dir() {
            return Err("the capture workspace must be a directory".into());
        }
        let parent = parent
            .canonicalize()
            .map_err(|err| format!("cannot resolve existing evidence directory: {err}"))?;
        if !parent.is_dir() || parent.to_str().is_none() {
            return Err(
                "the evidence parent must be an existing directory with a UTF-8 path".into(),
            );
        }
        if parent.starts_with(&workspace) {
            return Err("the evidence directory must be outside the workspace".into());
        }
        let capture_id = format!(
            "capture-{:x}-{:x}-{:x}",
            time::OffsetDateTime::now_utc().unix_timestamp_nanos(),
            std::process::id(),
            NEXT_CAPTURE.fetch_add(1, Ordering::Relaxed),
        );
        let directory = parent.join(&capture_id);
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&directory)
            .map_err(|err| format!("cannot reserve a fresh capture directory: {err}"))?;
        let directory = directory
            .canonicalize()
            .map_err(|err| format!("cannot resolve the reserved capture directory: {err}"))?;
        if directory.starts_with(&workspace) || directory.parent() != Some(parent.as_path()) {
            return Err(
                "the reserved capture directory is outside its selected external parent".into(),
            );
        }
        sync_directory(&parent)?;
        Ok(Self {
            directory,
            capture_id,
        })
    }

    pub(super) fn write_receipt(&self, receipt: &ReadinessReceipt) -> Result<PathBuf, String> {
        self.write_new(RECEIPT, &json_bytes(receipt)?)?;
        Ok(self.directory.join(RECEIPT))
    }

    pub(super) fn finish(
        &self,
        summary: &RunSummary,
        receipt: &ReadinessReceipt,
        trace: &Trace,
    ) -> Result<Retained, String> {
        // The existing trace builder reads the receipt from its retained
        // location. Refuse a broken join rather than publishing an index for
        // evidence that no longer describes the supplied run.
        let receipt_path = self.directory.join(RECEIPT);
        let receipt_bytes = fs::read(&receipt_path)
            .map_err(|err| format!("cannot read the retained receipt: {err}"))?;
        let receipt_artifact = Artifact::of(RECEIPT, &receipt_bytes);
        let (completed, reason) = verdict_of(summary);
        if receipt_bytes != json_bytes(receipt)?
            || trace.receipt.digest.as_deref() != Some(receipt_artifact.sha256.as_str())
            || trace.receipt.path != receipt_path.display().to_string()
            || trace.task_id != receipt.task_id
            || trace.contract.digest != receipt.contract_digest
            || trace.recorded_at != receipt.measured_at
            || receipt.run.completed != completed
            || receipt.run.reason != reason
            || trace.outcome.completed != completed
            || trace.outcome.reason != reason
        {
            return Err(
                "the capture's receipt, trace and native outcome do not identify the same result"
                    .into(),
            );
        }

        let text = summary.out.final_text.as_deref();
        let state = OutputState::of(text);
        let final_output = FinalOutput {
            state,
            artifact: text
                .map(|text| self.write_new(ANSWER, text.as_bytes()))
                .transpose()?,
        };
        let trace_artifact = self.write_new(TRACE, &json_bytes(trace)?)?;
        let delivery_refusal = if completed && summary.expectation == EffectExpectation::ReadOnly {
            match state {
                OutputState::Absent => Some(MISSING_OUTPUT),
                OutputState::Empty | OutputState::Whitespace => Some(BLANK_OUTPUT),
                OutputState::Present => None,
            }
        } else {
            None
        };
        let index = Index {
            format_version: 1,
            capture_id: &self.capture_id,
            identity_scope: "local_capture",
            capture_complete: true,
            task_acceptance: "not_assessed",
            task_id: &receipt.task_id,
            contract_digest: &receipt.contract_digest,
            measured_at: &receipt.measured_at,
            produced_by: &receipt.produced_by,
            workspace: &receipt.worktree.path,
            worktree_sha: receipt.worktree.sha.as_deref(),
            trace_id: &trace.trace_id,
            native_outcome: &receipt.run,
            delivery_refusal,
            final_output,
            receipt: receipt_artifact,
            learning_trace: trace_artifact,
        };
        self.publish_index(&json_bytes(&index)?)?;
        Ok(Retained {
            index_path: self.directory.join(INDEX),
            delivery_refusal,
        })
    }

    fn write_new(&self, name: &'static str, bytes: &[u8]) -> Result<Artifact, String> {
        let path = self.directory.join(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&path)
            .map_err(|err| format!("cannot exclusively create {}: {err}", path.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|err| format!("cannot retain {}: {err}", path.display()))?;
        Ok(Artifact::of(name, bytes))
    }

    fn publish_index(&self, bytes: &[u8]) -> Result<(), String> {
        self.write_new(PENDING_INDEX, bytes)?;
        // Sync artifact directory entries before publishing the index. A hard
        // link publishes a fully written file without rename's overwrite.
        sync_directory(&self.directory)?;
        let pending = self.directory.join(PENDING_INDEX);
        let index = self.directory.join(INDEX);
        fs::hard_link(&pending, &index)
            .map_err(|err| format!("cannot exclusively publish the capture index: {err}"))?;
        if let Err(err) = sync_directory(&self.directory) {
            // Best effort: the caller still fails closed if the filesystem
            // cannot confirm persistence. Never emit a completion marker.
            drop(fs::remove_file(&index));
            return Err(err);
        }
        // The published link retains the exact bytes. A leftover staging link
        // is harmless if cleanup fails or reappears after a crash.
        drop(fs::remove_file(pending));
        Ok(())
    }
}

fn json_bytes(value: &impl Serialize) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| format!("cannot serialize result evidence: {err}"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| format!("cannot sync evidence directory {}: {err}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use arcana_connectors::contract_source::FileContractSource;
    use arcana_core::agent_loop::{RunOutput, TerminalReason};
    use arcana_core::contract::{verify, ContractBinding, ContractDocument, ContractTools};
    use tempfile::TempDir;

    // Constructed summaries deliberately test persistence and local delivery,
    // including states the current driver's successful path does not emit.
    // The sibling integration module separately drives the real runtime.
    fn fixture(root: &Path, text: Option<&str>) -> (RunSummary, ReadinessReceipt, ContractBinding) {
        let projection = "Inspect the source and report findings.";
        let document = ContractDocument {
            digest: digest_of(projection.as_bytes()),
            projection: serde_json::json!(projection),
            tools: Some(ContractTools {
                allow: vec!["read".into(), "grep".into()],
            }),
            ..ContractDocument::default()
        };
        let binding = verify(&document.digest, &document).unwrap();
        let before = crate::effect::snapshot(root);
        let summary = crate::run::summarize(
            root,
            &before,
            RunOutput {
                reason: TerminalReason::Completed,
                final_text: text.map(str::to_owned),
                turns: 2,
                tool_calls: 1,
                tool_calls_attempted: 1,
                tool_calls_denied: 0,
                executed_tools: vec!["read".into()],
                cost: crate::usage::zero_snapshot(),
                selected_models: vec!["scripted-model".into()],
                first_dispatch_observation: None,
                compactions: 0,
                terminal_detail: None,
            },
            EffectExpectation::ReadOnly,
        );
        let receipt = crate::receipt::build(
            "task-1",
            &binding,
            &FileContractSource::new(root.join("contract-fixture.json")),
            root,
            &summary,
            &crate::models::resolve(Some("scripted-model")),
            "capture unit test".into(),
            "2026-01-01T00:00:00Z".into(),
            &[],
        );
        (summary, receipt, binding)
    }

    fn trace_for(
        capture: &Capture,
        root: &Path,
        summary: &RunSummary,
        receipt: &ReadinessReceipt,
        binding: &ContractBinding,
    ) -> Trace {
        crate::learning_trace::build(
            &crate::learning_trace::Sources {
                task_id: &receipt.task_id,
                binding,
                contract_source: "file",
                contract_origin: "unit fixture".into(),
                source_is_argana: false,
                worktree_sha: receipt.worktree.sha.clone(),
                receipt_path: &capture.directory.join(RECEIPT),
                audit_path: root.join("absent-audit.log"),
                audit_offset: None,
                produced_by: receipt.produced_by.clone(),
                recorded_at: receipt.measured_at.clone(),
            },
            summary,
            root,
        )
    }

    #[test]
    fn absent_empty_and_whitespace_are_retained_as_distinct_delivery_refusals() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        for (text, state, code) in [
            (None, "absent", MISSING_OUTPUT),
            (Some(""), "empty", BLANK_OUTPUT),
            (Some(" \t\r\n\u{2003}"), "whitespace", BLANK_OUTPUT),
        ] {
            let capture = Capture::prepare(parent.path(), root.path()).unwrap();
            let (summary, receipt, binding) = fixture(root.path(), text);
            capture.write_receipt(&receipt).unwrap();
            let trace = trace_for(&capture, root.path(), &summary, &receipt, &binding);
            let retained = capture.finish(&summary, &receipt, &trace).unwrap();
            assert_eq!(retained.delivery_refusal, Some(code));
            assert_eq!(verdict_of(&summary), (true, "Completed".into()));
            let index: serde_json::Value =
                serde_json::from_slice(&fs::read(retained.index_path).unwrap()).unwrap();
            assert_eq!(index["capture_complete"], true);
            assert_eq!(index["native_outcome"]["completed"], true);
            assert_eq!(index["task_acceptance"], "not_assessed");
            assert_eq!(index["final_output"]["state"], state);
            assert_eq!(index["delivery_refusal"], code);
            if let Some(text) = text {
                assert_eq!(
                    fs::read(capture.directory.join(ANSWER)).unwrap(),
                    text.as_bytes()
                );
                assert_eq!(
                    index["final_output"]["artifact"]["sha256"],
                    digest_of(text.as_bytes())
                );
                assert_eq!(index["final_output"]["artifact"]["bytes"], text.len());
            } else {
                assert!(!capture.directory.join(ANSWER).exists());
                assert!(index["final_output"]["artifact"].is_null());
            }
        }
    }

    #[test]
    fn rejects_inside_missing_and_nondirectory_parents_without_creating_evidence() {
        let root = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let absent = root.path().join("must-not-be-created");
        assert!(Capture::prepare(root.path(), root.path()).is_err());
        assert!(Capture::prepare(&absent, root.path()).is_err());
        assert!(!absent.exists());
        let file = outside.path().join("file");
        fs::write(&file, b"keep").unwrap();
        assert!(Capture::prepare(&file, root.path()).is_err());
        assert_eq!(fs::read(file).unwrap(), b"keep");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_an_external_alias_into_the_workspace_before_creating_a_capture() {
        let root = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let alias = outside.path().join("alias");
        std::os::unix::fs::symlink(root.path(), &alias).unwrap();
        assert!(Capture::prepare(&alias, root.path()).is_err());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn existing_receipt_is_not_overwritten_and_task_text_is_not_a_filename() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let capture = Capture::prepare(parent.path(), root.path()).unwrap();
        let (_, mut receipt, _) = fixture(root.path(), Some("Assessment"));
        receipt.task_id = "../../must-not-escape".into();
        let path = capture.write_receipt(&receipt).unwrap();
        assert_eq!(path, capture.directory.join(RECEIPT));
        let original = fs::read(&path).unwrap();
        receipt.task_id = "changed-task".into();
        assert!(capture.write_receipt(&receipt).is_err());
        assert_eq!(fs::read(path).unwrap(), original);
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_artifact_symlink_cannot_overwrite_its_target() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let capture = Capture::prepare(parent.path(), root.path()).unwrap();
        let victim = parent.path().join("keep.txt");
        fs::write(&victim, b"original").unwrap();
        std::os::unix::fs::symlink(&victim, capture.directory.join(RECEIPT)).unwrap();
        let (_, receipt, _) = fixture(root.path(), Some("Assessment"));
        assert!(capture.write_receipt(&receipt).is_err());
        assert_eq!(fs::read(victim).unwrap(), b"original");
        assert!(!capture.directory.join(INDEX).exists());
    }

    #[test]
    fn failure_after_answer_retention_does_not_publish_an_index() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let capture = Capture::prepare(parent.path(), root.path()).unwrap();
        let (summary, receipt, binding) = fixture(root.path(), Some("Assessment\n"));
        capture.write_receipt(&receipt).unwrap();
        let trace = trace_for(&capture, root.path(), &summary, &receipt, &binding);
        fs::create_dir(capture.directory.join(TRACE)).unwrap();
        assert!(capture.finish(&summary, &receipt, &trace).is_err());
        assert_eq!(
            fs::read(capture.directory.join(ANSWER)).unwrap(),
            b"Assessment\n"
        );
        assert!(!capture.directory.join(INDEX).exists());
        assert!(receipt.run.completed);
    }

    #[test]
    fn publishing_the_index_never_replaces_an_existing_file() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let capture = Capture::prepare(parent.path(), root.path()).unwrap();
        let (summary, receipt, binding) = fixture(root.path(), Some("Assessment"));
        capture.write_receipt(&receipt).unwrap();
        let trace = trace_for(&capture, root.path(), &summary, &receipt, &binding);
        fs::write(capture.directory.join(INDEX), b"preexisting index").unwrap();
        assert!(capture.finish(&summary, &receipt, &trace).is_err());
        assert_eq!(
            fs::read(capture.directory.join(INDEX)).unwrap(),
            b"preexisting index"
        );
        assert!(capture.directory.join(PENDING_INDEX).is_file());
    }

    #[test]
    fn a_changed_receipt_cannot_be_joined_to_the_original_trace() {
        let root = TempDir::new().unwrap();
        let parent = TempDir::new().unwrap();
        let capture = Capture::prepare(parent.path(), root.path()).unwrap();
        let (summary, receipt, binding) = fixture(root.path(), Some("Assessment"));
        let path = capture.write_receipt(&receipt).unwrap();
        let trace = trace_for(&capture, root.path(), &summary, &receipt, &binding);
        fs::write(path, b"different receipt").unwrap();
        assert!(capture.finish(&summary, &receipt, &trace).is_err());
        assert!(!capture.directory.join(ANSWER).exists());
        assert!(!capture.directory.join(INDEX).exists());
    }
}

#[cfg(test)]
#[path = "capture_integration_tests.rs"]
mod integration_tests;
