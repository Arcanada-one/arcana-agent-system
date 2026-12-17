//! `arcana capture export-observation`: turn one completed work-item capture
//! (capture index format v3) into `knowledge-collective-observation/v1`
//! records.
//!
//! What it writes. Three records, one per file, because the shared decoder
//! (`parseKnowledgeObservationJson`) takes exactly one record per frame of at
//! most 65 532 bytes: `run.json`, `attempt.json` and, when the capture holds a
//! non-absent final output, `artifact-final-output.json`, plus `SHA256SUMS`
//! over the files written. Field choices were agreed with the read-adapter
//! owner (Arcana-SWE, collective mail 14920 and 15036); none is copied from a
//! fixture.
//!
//! What it refuses. A dirty or unknown build (the producer `build.commit` must
//! be a real 40-hex commit), a capture that is not format 3 or not complete, a
//! capture without its admitting authority, a final output whose bytes do not
//! match the index, a `measured_at` that is not an RFC 3339 UTC timestamp, a
//! reason or refusal that is not a code (free text could carry a host path),
//! flags that do not match the profile's opaque-id pattern,
//! and an evidence directory that exists and is not empty.
//!
//! How it writes. All files go into a hidden sibling staging directory, which
//! is then renamed onto the evidence directory in one step. A failed write
//! leaves no partial evidence directory: the staging directory is removed,
//! and if that removal fails the refusal names it. A process killed mid-write
//! (for example by `SIGXFSZ` under `ulimit -f`, whose default action ends the
//! process) cannot clean up: no evidence directory appears, but its
//! `.<name>.export-<pid>` sibling stays and may be deleted by hand. A later
//! export with another pid is not blocked by it; one that reuses the same pid
//! is refused with `EVIDENCE_WRITE_FAILED` naming the sibling.
//!
//! What it never does. It reads no clock: every observation time is the
//! capture's own completion time, so exporting the same capture twice yields
//! the same bytes. It never emits the capture's `workspace` (a host path). It
//! asserts no acceptance: every record carries `NOT_MEASURED`.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The profile every record declares.
pub const PROFILE: &str = "knowledge-collective-observation/v1";
/// Revision of this mapping, recorded as `producer.build.adapter_revision`.
pub const ADAPTER_REVISION: &str = "aras-capture-v3-observation-v1";
/// Largest record the shared decoder accepts, in bytes.
pub const MAX_FRAME_BYTES: usize = 65_532;
const SERVICE: &str = "arcana-agent-system";
const REPOSITORY: &str = "Arcanada-one/arcana-agent-system";
const PIN_PATH: &str = "crates/cli/src/work_item/capture.rs";
const FINAL_OUTPUT: &str = "final-output.txt";
const STATUS_PROFILE: &str =
    "knowledge-contract/status-model@ea0c30575d56e793fb2875df47126ab3f6dc30ad";
const AGGREGATION_POLICY: &str = "observation-v1:no-cross-dimension-aggregation";
const RUN_FILE: &str = "run.json";
const ATTEMPT_FILE: &str = "attempt.json";
const ARTIFACT_FILE: &str = "artifact-final-output.json";
const SUMS_FILE: &str = "SHA256SUMS";

/// The build that performs the export.
#[derive(Debug, Clone, Copy)]
pub struct Build<'a> {
    /// Full commit, as stamped by `build.rs`.
    pub commit: &'a str,
    /// Whether the tree had uncommitted changes at build time.
    pub dirty: bool,
}

/// Operator-supplied values the capture does not hold.
#[derive(Debug, Clone)]
pub struct ExportArgs {
    pub capture_dir: PathBuf,
    pub evidence_dir: PathBuf,
    pub view_scope: String,
    pub stream_epoch: String,
    pub environment: String,
    pub retention_policy_ref: String,
}

/// Why an export was refused. A refused export leaves no evidence directory
/// behind, and no file is ever overwritten.
#[derive(Debug, PartialEq, Eq)]
pub enum ExportError {
    BuildUnverifiable,
    FlagInvalid(&'static str),
    CaptureUnreadable(String),
    CaptureFormat(String),
    CaptureIncomplete,
    AuthorityMissing,
    FinalOutputMismatch,
    FrameTooLarge(&'static str, usize),
    EvidenceDirOccupied(String),
    Write(String),
}

impl ExportError {
    /// Stable refusal code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::BuildUnverifiable => "OBSERVATION_BUILD_UNVERIFIABLE",
            Self::FlagInvalid(_) => "OBSERVATION_FLAG_INVALID",
            Self::CaptureUnreadable(_) => "CAPTURE_UNREADABLE",
            Self::CaptureFormat(_) => "CAPTURE_FORMAT_UNSUPPORTED",
            Self::CaptureIncomplete => "CAPTURE_INCOMPLETE",
            Self::AuthorityMissing => "CAPTURE_AUTHORITY_MISSING",
            Self::FinalOutputMismatch => "FINAL_OUTPUT_MISMATCH",
            Self::FrameTooLarge(..) => "OBSERVATION_FRAME_TOO_LARGE",
            Self::EvidenceDirOccupied(_) => "EVIDENCE_DIR_OCCUPIED",
            Self::Write(_) => "EVIDENCE_WRITE_FAILED",
        }
    }
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let detail = match self {
            Self::BuildUnverifiable => {
                "this binary was built from a dirty or unknown tree; producer.build.commit would be unverifiable".to_owned()
            }
            Self::FlagInvalid(flag) => format!("--{flag} must match ^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$ (1-256 bytes)"),
            Self::CaptureUnreadable(why) | Self::CaptureFormat(why) | Self::Write(why) => why.clone(),
            Self::CaptureIncomplete => "capture_complete is not true".to_owned(),
            Self::AuthorityMissing => "the capture index has no admitting authority record".to_owned(),
            Self::FinalOutputMismatch => format!("{FINAL_OUTPUT} bytes do not match the capture index"),
            Self::FrameTooLarge(file, size) => format!("{file} would be {size} bytes, limit {MAX_FRAME_BYTES}"),
            Self::EvidenceDirOccupied(file) => format!("the evidence directory is not empty ({file} exists)"),
        };
        write!(f, "{}: {detail}", self.code())
    }
}

/// Files written, with their sha256.
#[derive(Debug, PartialEq, Eq)]
pub struct ExportSummary {
    pub files: Vec<(String, String)>,
}

/// A reason or refusal code as ARAS writes it (`Completed`,
/// `ClaimedButAbsent`, `FINAL_OUTPUT_BLANK`): a letter, then letters, digits
/// or `_`, at most 64 bytes. Free text, and so a host path, is refused.
fn is_code(value: &str) -> bool {
    let mut chars = value.chars();
    value.len() <= 64
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// An RFC 3339 timestamp in UTC as ARAS writes it (`T` and `Z` upper case),
/// a subset of the decoder's `date-time` format.
fn is_utc_timestamp(value: &str) -> bool {
    value.len() <= 64
        && value.as_bytes().get(10) == Some(&b'T')
        && value.ends_with('Z')
        && time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .is_ok()
}

/// The profile's opaque-identifier rule.
fn is_opaque(value: &str) -> bool {
    let mut chars = value.chars();
    (1..=256).contains(&value.len())
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || "._:/@+-".contains(c))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn str_at<'a>(value: &'a Value, pointer: &str) -> Result<&'a str, ExportError> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| ExportError::CaptureFormat(format!("capture index lacks string {pointer}")))
}

/// Identity facts read from a format-3 capture index.
struct Capture {
    id: String,
    task_id: String,
    project_id: String,
    subject_id: String,
    contract_digest: String,
    completed_at: String,
    completed: bool,
    reason: String,
    /// ARAS's own refusal to deliver (`FINAL_OUTPUT_MISSING`/`FINAL_OUTPUT_BLANK`).
    delivery_refusal: Option<String>,
    /// `sha256-<hex>` and byte count of a re-read, index-matching final output.
    final_output: Option<(String, usize)>,
}

fn read_capture(dir: &Path) -> Result<Capture, ExportError> {
    let index_path = dir.join("capture-index.json");
    let raw = fs::read(&index_path)
        .map_err(|e| ExportError::CaptureUnreadable(format!("{}: {e}", index_path.display())))?;
    let index: Value = serde_json::from_slice(&raw)
        .map_err(|e| ExportError::CaptureUnreadable(format!("capture-index.json: {e}")))?;
    if index.get("format_version").and_then(Value::as_u64) != Some(3) {
        return Err(ExportError::CaptureFormat(
            "format_version is not 3".to_owned(),
        ));
    }
    if index.get("capture_complete").and_then(Value::as_bool) != Some(true) {
        return Err(ExportError::CaptureIncomplete);
    }
    let authority = index
        .get("authority")
        .filter(|a| a.is_object())
        .ok_or(ExportError::AuthorityMissing)?;
    let task_id = str_at(&index, "/task_id")?.to_owned();
    let contract_digest = str_at(&index, "/contract_digest")?.to_owned();
    if str_at(authority, "/task_id")? != task_id
        || str_at(authority, "/contract_digest")? != contract_digest
    {
        return Err(ExportError::CaptureFormat(
            "authority does not name this task and contract".to_owned(),
        ));
    }
    let capture_id = str_at(&index, "/capture_id")?.to_owned();
    let project_id = str_at(authority, "/project_id")?.to_owned();
    let subject_id = str_at(authority, "/subject_id")?.to_owned();
    for (name, id) in [
        ("capture_id", &capture_id),
        ("task_id", &task_id),
        ("project_id", &project_id),
        ("subject_id", &subject_id),
        ("contract_digest", &contract_digest),
    ] {
        if !is_opaque(id) {
            return Err(ExportError::CaptureFormat(format!(
                "{name} is not an opaque identifier"
            )));
        }
    }
    let completed_at = str_at(&index, "/measured_at")?.to_owned();
    if !is_utc_timestamp(&completed_at) {
        return Err(ExportError::CaptureFormat(
            "measured_at is not an RFC 3339 UTC timestamp".to_owned(),
        ));
    }
    let completed = index
        .pointer("/native_outcome/completed")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            ExportError::CaptureFormat("capture index lacks native_outcome.completed".to_owned())
        })?;
    let reason = str_at(&index, "/native_outcome/reason")?.to_owned();
    if !is_code(&reason) {
        return Err(ExportError::CaptureFormat(
            "native_outcome.reason is not a reason code".to_owned(),
        ));
    }
    let delivery_refusal = match index.get("delivery_refusal") {
        Some(Value::Null) => None,
        Some(Value::String(code)) if is_code(code) => Some(code.clone()),
        _ => {
            return Err(ExportError::CaptureFormat(
                "delivery_refusal is not null or a code".to_owned(),
            ))
        }
    };
    // Exact-attempt coverage holds only for an audit the capture owns from
    // byte 0; an unbounded slice may include other attempts (SEMANTICS 68).
    if index.pointer("/audit/origin").and_then(Value::as_str) != Some("capture_owned_directory")
        || index.pointer("/audit/from_byte").and_then(Value::as_u64) != Some(0)
    {
        return Err(ExportError::CaptureFormat(
            "audit is not capture-owned from byte 0; exact attempt coverage cannot be claimed"
                .to_owned(),
        ));
    }
    let final_output = match str_at(&index, "/final_output/state")? {
        "absent" => None,
        _ => Some(final_output(dir, &index)?),
    };
    Ok(Capture {
        id: capture_id,
        task_id,
        project_id,
        subject_id,
        contract_digest,
        completed_at,
        completed,
        reason,
        delivery_refusal,
        final_output,
    })
}

/// Re-read the final output and require it to match the index exactly.
fn final_output(dir: &Path, index: &Value) -> Result<(String, usize), ExportError> {
    if str_at(index, "/final_output/artifact/path")? != FINAL_OUTPUT {
        return Err(ExportError::CaptureFormat(format!(
            "final output path is not {FINAL_OUTPUT}"
        )));
    }
    let claimed = str_at(index, "/final_output/artifact/sha256")?;
    let claimed_bytes = index
        .pointer("/final_output/artifact/bytes")
        .and_then(Value::as_u64);
    let bytes = fs::read(dir.join(FINAL_OUTPUT))
        .map_err(|e| ExportError::CaptureUnreadable(format!("{FINAL_OUTPUT}: {e}")))?;
    let digest = hex(&Sha256::digest(&bytes));
    if claimed != format!("sha256:{digest}") || claimed_bytes != u64::try_from(bytes.len()).ok() {
        return Err(ExportError::FinalOutputMismatch);
    }
    Ok((digest, bytes.len()))
}

fn qualified(kind: &str, authority: &str, namespace: &str, local_id: &str) -> Value {
    json!({"graph_kind": kind, "authority": authority, "namespace": namespace, "local_id": local_id, "revision": null})
}

fn acceptance(claims: &[&str], scope: &str, property: &str) -> Value {
    json!({
        "verdict": "NOT_MEASURED",
        "claim_ids": claims,
        "scope_ref": scope,
        "checks": [],
        "reason": "The producer records the run; acceptance is not assessed by the producer.",
        "observation": {
            "subject_ref": null, "subject_revision": null,
            "assessed_property": property,
            "criterion_revision": null, "method_ref": null, "observer_id": null, "observed_at": null,
            "grounds": [],
            "limits": [
                "Producer-side export of one ARAS capture; acceptance belongs to the task owner.",
                "observed_at, recorded_at and artifact observation times are the capture completion time; the exporter reads no clock.",
                "producer.build names the exporter build; the capture itself was produced by the build named in its index (produced_by)."
            ],
            "source_unknowns": ["subject_ref", "subject_revision", "criterion_revision", "method_ref", "observer_id", "observed_at", "grounds"],
            "upstream_status": {"profile_ref": STATUS_PROFILE, "assessment": "unknown", "reason": "task_acceptance is not_assessed in capture index v3."},
            "aggregation_policy_ref": AGGREGATION_POLICY
        },
        "decision_evidence_ref": null,
        "decision_policy_ref": null
    })
}

/// Build the records, in write order. Pure: same inputs, same bytes.
fn records(cap: &Capture, args: &ExportArgs, commit: &str) -> Vec<(&'static str, Value)> {
    let envelope = |record_type: &str, record_id: String, data: Value| {
        json!({
            "profile": PROFILE,
            "record_type": record_type,
            "record_id": record_id,
            "mode": "live",
            "view_context": {
                "project_id": cap.project_id, "run_id": format!("aras:{}", cap.task_id),
                "authorized_view_scope": args.view_scope, "stream_epoch": args.stream_epoch
            },
            "producer": {
                "service": SERVICE, "instance_id": cap.subject_id,
                "build": {"repository": REPOSITORY, "commit": commit, "adapter_revision": ADAPTER_REVISION}
            },
            "observed_at": cap.completed_at,
            "recorded_at": cap.completed_at,
            "evidence_basis": "native_observation",
            "data": data,
            "required_extensions": ["lossless-decimal-counters/v1"]
        })
    };
    let scope = format!("aras:{}", cap.task_id);
    let native = match &cap.delivery_refusal {
        Some(code) => json!({"authority": SERVICE, "value": "delivery_refused", "reason": code}),
        None => {
            json!({"authority": SERVICE, "value": if cap.completed { "completed" } else { "not_completed" }, "reason": cap.reason})
        }
    };
    let retention = json!({"policy_ref": args.retention_policy_ref, "expires_at": null});
    let artifact_key = cap.final_output.as_ref().map(|(digest, _)| json!({
        "authority": SERVICE, "namespace": cap.project_id,
        "artifact_id": format!("{}/{FINAL_OUTPUT}", cap.id), "revision": format!("sha256-{digest}")
    }));
    let mut out = vec![
        (
            RUN_FILE,
            envelope(
                "run",
                format!("aras-run-{}", cap.id),
                json!({
                    "kind": "agent",
                    "root_task": qualified("work", "muneral", &cap.project_id, &cap.task_id),
                    "owner_subject_id": cap.subject_id,
                    "environment": args.environment,
                    "selected_profile": PROFILE,
                    "source_pins": [{"repository": REPOSITORY, "commit": commit, "path": PIN_PATH}],
                    "budgets": {"policy_ref": "aras:cli/run-flags", "max_attempts": "1"},
                    "retention": retention,
                    "current_cursor": "0",
                    "connection": "disconnected",
                    "freshness": {"state": "stale", "as_of": cap.completed_at, "reason": "One-shot export of a completed ARAS capture."},
                    "native_state": native,
                    "acceptance": acceptance(&["CL12", "CL17"], &scope, "independent-run-acceptance")
                }),
            ),
        ),
        (
            ATTEMPT_FILE,
            envelope(
                "attempt",
                format!("aras-attempt-{}", cap.id),
                json!({
                    "attempt_ref": qualified("processing_execution", SERVICE, &cap.project_id, &cap.id),
                    "task_or_stage_ref": qualified("work", "muneral", &cap.project_id, &cap.task_id),
                    "ordinal": "1", "parent_attempt_ref": null, "retry_of": null, "plan_revision": null,
                    "contract_binding_ref": cap.contract_digest, "context_binding_ref": null,
                    "executor": {"principal_id": cap.subject_id, "instance_id": cap.subject_id}, "lease": null,
                    "started_at": null, "ended_at": cap.completed_at,
                    "native_state": native,
                    "outputs": artifact_key.iter().collect::<Vec<_>>(),
                    "evidence_coverage": "exact_attempt",
                    "evidence_refs": [cap.id],
                    "acceptance": acceptance(&["CL09", "CL17"], &scope, "independent-result-acceptance")
                }),
            ),
        ),
    ];
    if let (Some(key), Some((digest, size))) = (artifact_key, cap.final_output.as_ref()) {
        let data = artifact_data(cap, &key, digest, *size, &retention, &scope);
        out.push((
            ARTIFACT_FILE,
            envelope(
                "artifact",
                format!("aras-artifact-{}-final-output", cap.id),
                data,
            ),
        ));
    }
    out
}

/// The `artifact` record's data for the re-read final output.
fn artifact_data(
    cap: &Capture,
    key: &Value,
    digest: &str,
    size: usize,
    retention: &Value,
    scope: &str,
) -> Value {
    let representation = "text/plain; charset=utf-8";
    let revision = format!("sha256-{digest}");
    json!({
        "artifact": key,
        "profile": "aras-final-output/v1",
        "kind": "final_output",
        "representation": representation,
        "byte_size": size.to_string(),
        "digests": [{
            "algorithm": "sha256", "role": "exact_content", "domain": "raw-bytes",
            "preimage": "exact-complete-representation-bytes", "representation": representation,
            "byte_size": size.to_string(), "value": digest
        }],
        "source_anchors": [],
        "admission_scope_ref": cap.contract_digest,
        "locator": {"kind": "opaque_service", "reference": format!("aras-capture:{}/{FINAL_OUTPUT}", cap.id), "version": revision},
        "storage_identity": "mutable",
        "availability": "retained",
        "access": "allowed",
        "access_observed_at": cap.completed_at,
        "availability_observed_at": cap.completed_at,
        "retention": retention,
        "supersedes": null,
        "acceptance": acceptance(&["CL15", "CL09"], scope, "independent-artifact-acceptance"),
        "upstream_contract_ref": null,
        "upstream_conformance": "NOT_MEASURED"
    })
}

/// Export one capture. See the module documentation for the contract.
///
/// # Errors
/// Every refusal in [`ExportError`].
pub fn export(args: &ExportArgs, build: Build<'_>) -> Result<ExportSummary, ExportError> {
    if build.dirty
        || build.commit.len() != 40
        || !build
            .commit
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    {
        return Err(ExportError::BuildUnverifiable);
    }
    for (flag, value) in [
        ("view-scope", &args.view_scope),
        ("stream-epoch", &args.stream_epoch),
        ("environment", &args.environment),
        ("retention-policy-ref", &args.retention_policy_ref),
    ] {
        if !is_opaque(value) {
            return Err(ExportError::FlagInvalid(flag));
        }
    }
    let cap = read_capture(&args.capture_dir)?;
    let mut frames = Vec::new();
    for (file, record) in records(&cap, args, build.commit) {
        frames.push((file, frame(file, &record)?));
    }
    refuse_occupied(&args.evidence_dir, &frames)?;
    let staging = staging_dir(&args.evidence_dir)?;
    let mut sums = String::new();
    let mut files = Vec::new();
    let written = (|| {
        for (file, bytes) in &frames {
            write_new(&staging.join(file), bytes)?;
            let digest = hex(&Sha256::digest(bytes));
            let _ = writeln!(sums, "{digest}  {file}");
            files.push(((*file).to_owned(), digest));
        }
        write_new(&staging.join(SUMS_FILE), sums.as_bytes())?;
        fs::rename(&staging, &args.evidence_dir).map_err(|e| {
            if args
                .evidence_dir
                .read_dir()
                .is_ok_and(|mut d| d.next().is_some())
            {
                ExportError::EvidenceDirOccupied("a file written during the export".to_owned())
            } else {
                ExportError::Write(format!("{}: {e}", args.evidence_dir.display()))
            }
        })
    })();
    if let Err(error) = written {
        return Err(match fs::remove_dir_all(&staging) {
            Ok(()) => error,
            Err(e) => ExportError::Write(format!(
                "{error}; staging directory {} left in place: {e}",
                staging.display()
            )),
        });
    }
    Ok(ExportSummary { files })
}

/// Refuse an evidence directory that exists and holds anything. An output
/// file is named first, so the refusal says which record would be replaced.
fn refuse_occupied(dir: &Path, frames: &[(&'static str, Vec<u8>)]) -> Result<(), ExportError> {
    let mut names: Vec<String> = match dir.read_dir() {
        Ok(entries) => entries
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()
            .map_err(|e| ExportError::Write(format!("{}: {e}", dir.display())))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ExportError::Write(format!("{}: {e}", dir.display()))),
    };
    names.sort();
    let output = frames
        .iter()
        .map(|(f, _)| *f)
        .chain([SUMS_FILE])
        .find(|f| names.iter().any(|n| n == f));
    match (output, names.first()) {
        (Some(file), _) => Err(ExportError::EvidenceDirOccupied(file.to_owned())),
        (None, Some(other)) => Err(ExportError::EvidenceDirOccupied(other.clone())),
        (None, None) => Ok(()),
    }
}

/// Create the hidden staging directory next to the evidence directory.
fn staging_dir(evidence: &Path) -> Result<PathBuf, ExportError> {
    let name = evidence
        .file_name()
        .ok_or_else(|| ExportError::Write(format!("{}: no directory name", evidence.display())))?;
    let parent = evidence.parent().unwrap_or_else(|| Path::new("."));
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    fs::create_dir_all(parent)
        .map_err(|e| ExportError::Write(format!("{}: {e}", parent.display())))?;
    let staging = parent.join(format!(
        ".{}.export-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    fs::create_dir(&staging)
        .map_err(|e| ExportError::Write(format!("{}: {e}", staging.display())))?;
    Ok(staging)
}

/// Serialize one record, refusing a frame the decoder would refuse. With
/// codes capped at 64 bytes and ids at 256 a valid capture is not expected
/// to reach the limit (not measured at the maxima); the check guards it.
fn frame(file: &'static str, record: &Value) -> Result<Vec<u8>, ExportError> {
    let bytes = serde_json::to_vec(record).map_err(|e| ExportError::Write(e.to_string()))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(ExportError::FrameTooLarge(file, bytes.len()));
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    #[cfg(test)]
    if tests::fail_write_now() {
        return Err(ExportError::Write(format!(
            "{}: injected failure",
            path.display()
        )));
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .map_err(|e| ExportError::Write(format!("{}: {e}", path.display())))
}

/// CLI entry: print one line per file, or the refusal; return the exit code.
#[must_use]
pub fn run(args: &ExportArgs, build: Build<'_>) -> i32 {
    match export(args, build) {
        Ok(summary) => {
            for (file, digest) in summary.files {
                println!("{digest}  {file}");
            }
            0
        }
        Err(error) => {
            eprintln!("arcana capture export-observation: {error}");
            1
        }
    }
}

#[cfg(test)]
#[path = "observation_export_tests.rs"]
mod tests;
