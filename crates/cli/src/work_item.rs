//! `arcana run --work-item <id>` — one Muneral work item, executed under the
//! KC2 contract it is bound to, and a receipt that says so.
//!
//! The order of the first four steps is the whole design, and it is an order of
//! REFUSALS:
//!
//! 1. Read the work item from Muneral.
//! 2. No `contractDigest` → stop. `CONTRACT_MISSING`, before the Model
//!    Connector client is built and therefore before a single token is paid
//!    for. An unbound run that has already spent money is a cost no contract
//!    can justify afterwards, which is why this check cannot live inside the
//!    driver.
//! 3. Fetch the contract under that digest and RE-HASH it. A source that
//!    answers with some other contract, or with bytes that were edited after
//!    they were stamped, gets `CONTRACT_DIGEST_MISMATCH` — also before the
//!    first model call.
//!
//! Between 3 and 4, step 3b asks Muneral for the dependency verdict
//! (`GET /tasks/:id/readiness`). A work item whose dependencies are unfinished,
//! or whose readiness cannot be established, stops there with
//! `WORK_ITEM_NOT_READY` / `WORK_ITEM_READINESS_UNKNOWN`. Readiness is a
//! different instrument from authority: it never grants anything, and
//! `ready: true` only lets the run reach step 4.
//!
//! 4. Authenticate task/project/subject, independent issuer and current
//!    generation through a trusted task-run authority provider. A digest or
//!    Argana source label is not authority. The production mapping is absent:
//!    fail closed before constructing the Model Connector client.
//! 5. Only an admitted continuation may run with the contract's allowlist in
//!    the permission cascade and write a readiness receipt. Effect-time
//!    revocation fencing remains a separate, unsupported runtime gate.
//!
//! What this command never does is write to Muneral. The work item's status is
//! the control plane's to move, and an executor that closed its own work item
//! would be the only witness to its own success.

use std::path::{Path, PathBuf};

use arcana_connectors::contract_source::{
    ArganaContractClient, ContractSource, FileContractSource,
};
use arcana_connectors::muneral::{MuneralClient, WorkItem, WorkItemReadiness};
use arcana_core::contract::{verify, ContractBinding, ContractRefusal};
use arcana_core::contract_authority::{
    admit_then, AdmittedContract, UnavailableContractAuthority, WorkItemScope,
};

use crate::ground_truth::{self, GroundTruth};
use crate::learning_trace;
use crate::receipt;
use crate::run::{RunRequest, DONE_MARKER};

mod capture;

/// Everything `--work-item` adds to a headless run.
pub struct WorkItemRequest {
    /// The Muneral work item id.
    pub id: String,
    /// Read the contract from this file instead of from Argana. The receipt
    /// records which was used. Neither source supplies admission authority.
    pub contract_file: Option<PathBuf>,
    /// Files quoted into the brief as ground truth about this repository, in
    /// the order the dispatcher named them. See [`crate::ground_truth`].
    pub ground_truth: Vec<PathBuf>,
    /// Optional operator-controlled parent for a fresh result capture outside
    /// the workspace. This does not supply task-run authority.
    pub evidence_dir: Option<PathBuf>,
    /// The run itself. `prompt` is overwritten from the work item and the
    /// contract; `contract` is filled in once the binding is verified.
    pub run: RunRequest,
}

/// Entry point. Returns a process exit code.
#[must_use]
pub fn run(request: WorkItemRequest) -> i32 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            return refuse(
                "RUNTIME_UNAVAILABLE",
                &format!("failed to start async runtime: {err}"),
            )
        }
    };
    runtime.block_on(run_async(request))
}

async fn run_async(request: WorkItemRequest) -> i32 {
    let client = match MuneralClient::try_from_env() {
        Ok(client) => client,
        Err(err) => return refuse("MUNERAL_UNAVAILABLE", &err.to_string()),
    };
    let item = match client.work_item(&request.id).await {
        Ok(item) => item,
        Err(err) => return refuse("WORK_ITEM_UNREADABLE", &err.to_string()),
    };
    println!("work item {}: {}", item.id, item.title);

    // Step 2. The refusal that has to happen here and nowhere later.
    let Some(digest) = item.contract_digest.clone() else {
        return refuse(
            ContractRefusal::Missing.code(),
            &ContractRefusal::Missing.to_string(),
        );
    };

    // Step 3.
    let (source, binding) = match bind_contract(request.contract_file.as_deref(), &digest).await {
        Ok(bound) => bound,
        Err(code) => return code,
    };

    // Step 3b. After a verified binding and before the authority gate: the
    // contract refusals above keep their precedence (and cost no readiness
    // request), and a "ready" answer only lets the run reach authority.
    if let Err(code) = require_ready(&client, &request.id).await {
        return code;
    }

    // A matching hash proves bytes, not permission. Neither local file claims,
    // Muneral task revision nor the KB-reader M2M token provides task-run
    // authority. No purpose-correct production adapter is published yet.
    let scope = WorkItemScope {
        task_id: request.id.clone(),
        project_id: item.project_id.clone(),
        subject_id: None,
    };
    match admit_then(
        binding,
        &scope,
        &UnavailableContractAuthority,
        None,
        |admitted| execute_admitted(request, item, source, admitted),
    )
    .await
    {
        Ok(code) => code,
        Err(err) => refuse(err.code(), &err.to_string()),
    }
}

/// Refusal code: Muneral answered, and the work item is not ready.
pub const NOT_READY: &str = "WORK_ITEM_NOT_READY";

/// Refusal code: readiness could not be established.
pub const READINESS_UNKNOWN: &str = "WORK_ITEM_READINESS_UNKNOWN";

/// Step 3b. `Ok` only for a 200 answer about THIS task that agrees with itself
/// and says `ready: true`; every other outcome is a refusal printed here and
/// returned as the exit code.
async fn require_ready(client: &MuneralClient, id: &str) -> Result<(), i32> {
    let readiness = client.readiness(id).await.map_err(|err| {
        refuse(
            READINESS_UNKNOWN,
            &format!("Muneral's readiness for {id} could not be established: {err}"),
        )
    })?;
    judge_readiness(id, &readiness)
}

fn judge_readiness(id: &str, readiness: &WorkItemReadiness) -> Result<(), i32> {
    if readiness.task_id != id {
        return Err(refuse(
            READINESS_UNKNOWN,
            &format!(
                "Muneral answered readiness for another task ({}), not for {id}",
                readiness.task_id
            ),
        ));
    }
    if !readiness.is_consistent() {
        return Err(refuse(
            READINESS_UNKNOWN,
            &format!(
                "Muneral's readiness for {id} contradicts itself: ready={}, {} blocker(s), {} dependenc(ies)",
                readiness.ready,
                readiness.blocked_by.len(),
                readiness.dependency_count
            ),
        ));
    }
    println!(
        "readiness: ready={} dependencies={} blocked_by={}",
        readiness.ready,
        readiness.dependency_count,
        readiness.blocked_by.len()
    );
    if readiness.ready {
        return Ok(());
    }
    Err(refuse(
        NOT_READY,
        &format!(
            "work item {id} is not ready: {} of {} dependenc(ies) block it; refused before the first model call",
            readiness.blocked_by.len(),
            readiness.dependency_count
        ),
    ))
}

async fn execute_admitted(
    mut request: WorkItemRequest,
    item: WorkItem,
    source: Box<dyn ContractSource>,
    admitted: AdmittedContract,
) -> i32 {
    let binding = admitted.binding();

    // Before step 4, and therefore before the first billable call.
    let grounding = match grounding_or_refuse(&request.ground_truth) {
        Ok(grounding) => grounding,
        Err(code) => return code,
    };

    // The model client is constructed only inside this admitted continuation.
    request.run.prompt = task_prompt(&item, binding, &grounding, request.run.expect_effect);
    request.run.contract = Some(binding.clone());

    // Prepare the selected evidence sink before the first billable call. It
    // remains outside the workspace measured by the run; it is not a tool
    // capability or an authority instrument.
    let capture = match request.evidence_dir.as_deref() {
        Some(parent) => match capture::Capture::prepare(parent, &request.run.cwd) {
            Ok(capture) => Some(capture),
            Err(err) => return refuse("EVIDENCE_CAPTURE_FAILED", &err),
        },
        None => None,
    };

    // An explicit capture has its own initialized audit sink. Ordinary runs
    // preserve the shared-path offset, including an honestly unknown offset.
    let (audit_directory, audit_offset) = audit_selection(capture.as_ref());
    let audit_path = audit_directory.join(learning_trace::AUDIT_FILE);

    let summary = match crate::run::execute_with_audit_dir(&request.run, audit_directory).await {
        Ok(summary) => summary,
        Err(err) => return refuse("RUN_NOT_STARTED", &err),
    };

    let root = request
        .run
        .cwd
        .canonicalize()
        .unwrap_or_else(|_| request.run.cwd.clone());
    let built = receipt::build(
        &item.id,
        binding,
        source.as_ref(),
        &root,
        &summary,
        // Resolved again rather than carried from the run: the rule is a pure
        // function of the flag, the environment and two files, so asking it
        // twice in one process cannot disagree with itself — and threading a
        // value through `execute` for the receipt alone would put the model
        // choice into the run's signature, which is where it does not belong.
        &crate::models::resolve(request.run.model.as_deref()),
        produced_by(),
        measured_at(),
        &grounding,
    );
    let retained_receipt = match capture.as_ref() {
        Some(capture) => capture.write_receipt(&built),
        None => receipt::write(&root, &built),
    };
    let receipt_path = match retained_receipt {
        Ok(path) => path,
        Err(err) => {
            if capture.is_some() {
                return refuse("EVIDENCE_CAPTURE_FAILED", &err);
            }
            eprintln!("arcana run: {err}");
            return refuse("RECEIPT_UNWRITABLE", &err);
        }
    };
    println!("receipt: {}", receipt_path.display());

    // The trace links to the actual retained receipt. With an explicit
    // capture, all selected artifacts are required. The legacy path keeps
    // its existing non-fatal trace-write behavior.
    let trace_sources = learning_trace::Sources {
        task_id: &item.id,
        binding,
        contract_source: source.label(),
        contract_origin: source.origin(),
        source_is_argana: source.label() == "argana",
        worktree_sha: built.worktree.sha.clone(),
        receipt_path: &receipt_path,
        audit_path,
        audit_offset,
        produced_by: produced_by(),
        recorded_at: built.measured_at.clone(),
    };
    if let Some(capture) = capture {
        return report_capture(&capture, &summary, &built, trace_sources, &root);
    }
    let trace = learning_trace::build(&trace_sources, &summary, &root);
    match learning_trace::write(&root, &trace) {
        Ok(path) => println!(
            "learning trace: {} ({}, capabilities {:?})",
            path.display(),
            if trace.outcome.negative {
                "negative"
            } else {
                "positive"
            },
            trace.capability_set,
        ),
        Err(err) => eprintln!("arcana run: the learning trace was not written: {err}"),
    }

    crate::run::report_run(&summary, &root)
}

/// Select the same audit route for production and native component controls.
/// A capture's zero is measured after exclusive setup, never guessed from a
/// missing shared log. The legacy route retains its original uncertainty.
fn audit_selection(capture: Option<&capture::Capture>) -> (PathBuf, Option<u64>) {
    if let Some(capture) = capture {
        (
            capture.audit_dir().to_path_buf(),
            Some(capture.audit_offset()),
        )
    } else {
        let directory = crate::run::audit_dir();
        let offset = learning_trace::audit_offset(&directory.join(learning_trace::AUDIT_FILE));
        (directory, offset)
    }
}

/// Derive the trace from the exact sealed audit snapshot and retain that join.
/// This is evidence persistence after execution, not task acceptance.
fn finish_capture(
    capture: &capture::Capture,
    summary: &crate::run::RunSummary,
    receipt: &receipt::ReadinessReceipt,
    mut sources: learning_trace::Sources<'_>,
    root: &Path,
) -> Result<(capture::Retained, learning_trace::Trace), String> {
    let audit = capture.retain_audit()?;
    sources.audit_path = audit.path().to_path_buf();
    sources.audit_offset = Some(audit.offset());
    let trace = learning_trace::build_from_audit_bytes(&sources, summary, root, audit.bytes())?;
    let retained = capture.finish(summary, receipt, &trace, &audit)?;
    Ok((retained, trace))
}

/// Retain the selected evidence and report delivery separately from the
/// original native outcome.
fn report_capture(
    capture: &capture::Capture,
    summary: &crate::run::RunSummary,
    receipt: &receipt::ReadinessReceipt,
    sources: learning_trace::Sources<'_>,
    root: &Path,
) -> i32 {
    let retained = match finish_capture(capture, summary, receipt, sources, root) {
        Ok((retained, _trace)) => retained,
        Err(err) => return refuse("EVIDENCE_CAPTURE_FAILED", &err),
    };
    println!("result capture: {}", retained.index_path.display());
    match retained.delivery_refusal {
        Some(capture::MISSING_OUTPUT) => refuse(
            "FINAL_OUTPUT_MISSING",
            "the native run completed without a final assessment; the capture records that absence",
        ),
        Some(_) => refuse(
            "FINAL_OUTPUT_BLANK",
            "the native run completed with an empty or whitespace-only assessment; the exact bytes were retained",
        ),
        None => crate::run::report_run(summary, root),
    }
}

/// Steps 2b and 3: pick the contract source, fetch the document under `digest`,
/// and re-hash it.
///
/// Returns the process exit code of the refusal, because every failure here is a
/// refusal before the first model call and they all print the same way.
async fn bind_contract(
    contract_file: Option<&Path>,
    digest: &str,
) -> Result<(Box<dyn ContractSource>, ContractBinding), i32> {
    let source: Box<dyn ContractSource> = resolve_source(contract_file)
        .map_err(|refusal| refuse(refusal.code(), &refusal.to_string()))?;
    println!(
        "contract {digest} from {} ({})",
        source.origin(),
        source.label()
    );
    let binding = fetch_and_verify(source.as_ref(), digest)
        .await
        .map_err(|refusal| refuse(refusal.code(), &refusal.to_string()))?;
    println!(
        "contract verified: {} re-hashed over its {}; tools {:?} (from {})",
        binding.digest(),
        binding.preimage().as_str(),
        binding.allowlist(),
        binding.allowlist_source().as_str(),
    );
    Ok((source, binding))
}

/// Read the declared grounding, and say on stdout what was quoted.
///
/// Grounding that cannot be read must not become a run that silently had none,
/// so the refusal is returned as the process exit code — before the contract is
/// used and before the first billable call.
fn grounding_or_refuse(paths: &[PathBuf]) -> Result<Vec<GroundTruth>, i32> {
    let grounding = ground_truth::load(paths)
        .map_err(|refusal| refuse(refusal.code(), &refusal.to_string()))?;
    for item in &grounding {
        println!(
            "ground truth: {} ({}, {} bytes)",
            item.path, item.sha256, item.bytes
        );
    }
    Ok(grounding)
}

/// The prompt a contract-bound run is given.
///
/// The contract's projection goes in verbatim and FIRST, because it is the
/// authority on what the work is; the work item's own text follows as the
/// instance. The allowlist is stated in words as well as enforced in the
/// cascade — pilot A2-231 spent 78 turns on a restriction nobody had told the
/// model about, and an enforced-but-undisclosed allowlist is that failure with
/// a different noun.
fn task_prompt(
    item: &WorkItem,
    binding: &ContractBinding,
    grounding: &[GroundTruth],
    expectation: crate::effect::EffectExpectation,
) -> String {
    let admitted = binding
        .allowlist()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let delivery = match expectation {
        crate::effect::EffectExpectation::Artefact => {
            "HOW THIS RUN IS JUDGED. Not by your closing message. The working directory is digested before \
your first turn and again after your last one, and the two digests are compared. If they are \
equal the run is recorded `NoEffect` and fails, however the work is described. If your closing \
message names a file that is not on disk, the run is recorded `ClaimedButAbsent` and fails — a \
path you name is a claim you are held to. Writing a probe or placeholder file to check that \
writing works does not count and does not help.\n\
\n\
So: produce the deliverable with a `write` call, in one piece, before you say anything about \
it. Write the whole file in a single call rather than describing its sections — a description \
of a file is not a file. Then, and only then, say in plain text which path you wrote.\n"
        }
        crate::effect::EffectExpectation::ReadOnly => {
            "READ-ONLY ASSESSMENT. Inspect the relevant sources through the permitted tools and return \
the assessment itself as nonempty plain text. An unchanged working directory is allowed; \
no file write is required to deliver this answer. Cite what you inspected and distinguish \
findings from unknowns. You may discuss a missing file without claiming to have created it. \
Do not create a placeholder file merely to demonstrate activity. The declared expectation \
does not grant tools or establish source integrity; the contract and workspace rules still apply.\n"
        }
    };
    format!(
        "You are executing Muneral work item {id} under the KC2 contract {digest}.\n\
\n\
THE CONTRACT (authoritative — it defines the work and its limits):\n\
{projection}\n\
\n\
THE WORK ITEM:\n\
{title}\n\
{description}\n\
{grounding}\n\
CONTRACT TOOL ALLOWLIST. This contract admits exactly these tools: {admitted}. A call to any \
other tool is refused by the permission cascade and recorded; it is not a call to re-send in \
another shape, and it cannot be argued into the contract.\n\
\n\
{delivery}",
        id = item.id,
        digest = binding.digest(),
        projection = binding.projection(),
        title = item.title,
        description = item.description.as_deref().unwrap_or(""),
        grounding = ground_truth::render(grounding),
    )
}

/// Pick the contract source: the operator's file, or Argana.
fn resolve_source(file: Option<&Path>) -> Result<Box<dyn ContractSource>, ContractRefusal> {
    if let Some(path) = file {
        return Ok(Box::new(FileContractSource::new(path)));
    }
    match ArganaContractClient::try_from_env()? {
        Some(client) => Ok(Box::new(client)),
        // Fail closed and say what would fix it. Inventing a default Argana
        // url would point the run at a host that is not serving contracts and
        // report the result as a transport failure.
        None => Err(ContractRefusal::Unavailable {
            detail: format!(
                "no contract source is configured: set {} to Argana's root, or pass \
                 --contract-file with the contract document",
                arcana_connectors::contract_source::ENV_ARGANA_URL
            ),
        }),
    }
}

async fn fetch_and_verify(
    source: &dyn ContractSource,
    digest: &str,
) -> Result<ContractBinding, ContractRefusal> {
    let document = source.fetch(digest).await?;
    verify(digest, &document)
}

/// `arcana <version> (<git sha>)` — what produced the receipt.
fn produced_by() -> String {
    format!(
        "arcana {} ({})",
        env!("CARGO_PKG_VERSION"),
        env!("ARCANA_GIT_SHA")
    )
}

/// RFC 3339, UTC. `None` from the clock is impossible on a working host, and
/// an empty string would be a receipt that claims no measurement time — so the
/// fallback says exactly that instead.
fn measured_at() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "not_measured".to_owned())
}

/// The stderr line a typed refusal prints: `arcana run: <CODE>: <detail>`.
///
/// The code is printed ONCE. `ContractRefusal`'s own `Display` already opens
/// with the code (`CONTRACT_MISSING: the work item carries no contractDigest,
/// …`), and every contract call site passes that string as the detail, so
/// until this stripped it an operator read
/// `arcana run: CONTRACT_MISSING: CONTRACT_MISSING: …`. Measured while
/// building `crates/cli/tests/printed_output.rs`: writing down the one shape
/// this program prints is what made the doubled one visible.
///
/// Public because it is the ONE definition of that shape. A documentation page
/// that quotes a refusal is checked against this function
/// (`crates/cli/tests/printed_output.rs`), not against a second spelling of the
/// format in a test — A2-292's first live page printed
/// `Error: CONTRACT_MISSING: …`, which no build of this program has ever
/// produced, and every check in CI was green on it.
#[must_use]
pub fn refusal_line(code: &str, detail: &str) -> String {
    format!("arcana run: {code}: {}", undoubled(code, detail))
}

/// `detail` with a leading `<CODE>: ` removed, when it is the same code.
fn undoubled<'a>(code: &str, detail: &'a str) -> &'a str {
    detail
        .strip_prefix(code)
        .and_then(|rest| rest.strip_prefix(": "))
        .unwrap_or(detail)
}

/// The done-marker line a typed refusal prints, marker included.
///
/// `reason` and `code` carry the same code on purpose: a runner that branches
/// on either reads the same thing.
#[must_use]
pub fn refusal_marker(code: &str, detail: &str) -> String {
    format!(
        "{DONE_MARKER} {}",
        serde_json::json!({
            "completed": false,
            "reason": code,
            "code": code,
            "error": undoubled(code, detail),
        })
    )
}

/// Print a typed refusal, its done-marker, and return exit code `1`.
///
/// The code is the first token on stderr and is repeated in the marker, so a
/// runner can branch on `CONTRACT_MISSING` without parsing a sentence.
fn refuse(code: &str, detail: &str) -> i32 {
    eprintln!("{}", refusal_line(code, detail));
    println!("{}", refusal_marker(code, detail));
    1
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod prompt_tests {
    use super::*;
    use arcana_core::contract::{digest_of, ContractDocument, ContractTools};

    fn prompt(expectation: crate::effect::EffectExpectation) -> String {
        let projection = "Inspect the repository and explain the evidence.";
        let document = ContractDocument {
            digest: digest_of(projection.as_bytes()),
            projection: serde_json::json!(projection),
            tools: Some(ContractTools {
                allow: vec!["read".into(), "grep".into()],
            }),
            ..ContractDocument::default()
        };
        let binding = verify(&document.digest, &document).unwrap();
        let item = serde_json::from_value(serde_json::json!({
            "id": "synthetic-task",
            "title": "Assess the source",
            "description": "State what is known and what is missing."
        }))
        .unwrap();
        task_prompt(&item, &binding, &[], expectation)
    }

    #[test]
    fn a_read_only_brief_requests_the_assessment_without_a_mandatory_write() {
        let text = prompt(crate::effect::EffectExpectation::ReadOnly);
        assert!(text.contains("READ-ONLY ASSESSMENT"));
        assert!(text.contains("assessment itself as nonempty plain text"));
        assert!(text.contains("An unchanged working directory is allowed"));
        assert!(text.contains("You may discuss a missing file"));
        assert!(!text.contains("produce the deliverable with a `write` call"));
        assert!(!text.contains("`NoEffect`"));
        assert!(!text.contains("`ClaimedButAbsent`"));
    }

    #[test]
    fn the_artifact_brief_retains_its_delivery_and_contract_requirements() {
        let artifact = prompt(crate::effect::EffectExpectation::Artefact);
        let read_only = prompt(crate::effect::EffectExpectation::ReadOnly);
        assert!(artifact.contains("produce the deliverable with a `write` call"));
        assert!(artifact.contains("`NoEffect`"));
        assert!(artifact.contains("`ClaimedButAbsent`"));
        let common_end = "HOW THIS RUN IS JUDGED";
        let common = artifact.split_once(common_end).unwrap().0;
        assert!(read_only.starts_with(common));
        assert!(common.contains("Inspect the repository and explain the evidence."));
        assert!(common.find("THE CONTRACT").unwrap() < common.find("THE WORK ITEM").unwrap());
        assert!(common.contains("CONTRACT TOOL ALLOWLIST"));
    }
}
