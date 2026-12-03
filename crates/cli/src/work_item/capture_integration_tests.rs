//! Actual driver/tool/receipt/trace/capture composition with a scripted model.
//! No task-run authority provider or production model is instantiated here.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use arcana_connectors::contract_source::FileContractSource;
use arcana_core::connector::{
    ConnectorError, ConnectorResponse, ExecuteRequest, ModelConnector, Usage,
};
use arcana_core::contract::{verify, ContractDocument};
use async_trait::async_trait;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use crate::effect;
use crate::learning_trace;
use crate::receipt;
use crate::run::{assemble, driver_config, summarize, RunRequest};
use crate::workspace::WorkspacePolicy;

const TASK: &str = "synthetic-retention-task";
const SEED: &[u8] = b"# Protected source fixture\n";
const FIRST: &str = "README.md: source inspected.\nВывод с точными байтами.  \n";
const SECOND: &str = "README.md: second assessment; earlier evidence must remain.\n";

struct ScriptedRead {
    answer: &'static str,
    turn: AtomicUsize,
}

#[async_trait]
impl ModelConnector for ScriptedRead {
    async fn execute(&self, _request: ExecuteRequest) -> Result<ConnectorResponse, ConnectorError> {
        let turn = self.turn.fetch_add(1, Ordering::SeqCst);
        let result = if turn == 0 {
            format!(
                "```tool_call\n{}\n```",
                json!({"name":"read","input":{"path":"README.md"}})
            )
        } else {
            self.answer.to_owned()
        };
        Ok(ConnectorResponse {
            id: format!("synthetic-capture-{turn}"),
            connector: "scripted".to_owned(),
            model: "synthetic-capture-model".to_owned(),
            result,
            usage: Usage {
                input_tokens: 1,
                output_tokens: 1,
                total_tokens: 2,
                cost_usd: 0.0,
            },
            latency_ms: 0,
            status: "success".to_owned(),
            error: None,
            first_dispatch_observation: None,
        })
    }
}

fn artifact(directory: &Path, name: &str) -> Value {
    let bytes = fs::read(directory.join(name)).unwrap();
    json!({"path":name,"bytes":bytes.len(),"sha256":digest_of(&bytes),
           "utf8":String::from_utf8(bytes).unwrap()})
}

fn verify_retained_files(
    capture: &Capture,
    retained: &Retained,
    work: &Path,
    answer: &str,
    expected_completed: bool,
) -> Value {
    let bytes = fs::read(&retained.index_path).unwrap();
    let index: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(index["capture_complete"], true);
    assert_eq!(index["identity_scope"], "local_capture");
    assert_eq!(index["task_acceptance"], "not_assessed");
    assert_eq!(index["native_outcome"]["completed"], expected_completed);
    assert_eq!(index["final_output"]["state"], "present");
    assert_eq!(index["workspace"], work.display().to_string());
    assert_eq!(index["final_output"]["artifact"]["bytes"], answer.len());
    assert_eq!(
        index["final_output"]["artifact"]["sha256"],
        digest_of(answer.as_bytes())
    );
    assert_eq!(
        fs::read(capture.directory.join(ANSWER)).unwrap(),
        answer.as_bytes()
    );
    for (field, name) in [("receipt", RECEIPT), ("learning_trace", TRACE)] {
        let actual = fs::read(capture.directory.join(name)).unwrap();
        assert_eq!(index[field]["bytes"], actual.len());
        assert_eq!(index[field]["sha256"], digest_of(&actual));
    }
    index
}

fn read_request(
    work: &Path,
    binding: arcana_core::contract::ContractBinding,
    expectation: EffectExpectation,
) -> RunRequest {
    RunRequest {
        cwd: work.to_path_buf(),
        prompt: "Inspect README.md; return the assessment as final text.".to_owned(),
        max_turns: 4,
        max_cost_usd: None,
        model: Some("synthetic-capture-model".to_owned()),
        request_timeout: None,
        context_budget: None,
        tool_result_budget: None,
        save_transcript: None,
        contract: Some(binding),
        expect_effect: expectation,
    }
}

async fn capture_read(
    work: &Path,
    evidence: &Path,
    contract_path: &Path,
    answer: &'static str,
    expectation: EffectExpectation,
) -> (PathBuf, Value) {
    let audit = TempDir::new().unwrap();
    let audit_path = audit.path().join(learning_trace::AUDIT_FILE);
    let contract: ContractDocument =
        serde_json::from_slice(&fs::read(contract_path).unwrap()).unwrap();
    let binding = verify(&contract.digest, &contract).unwrap();
    let capture = Capture::prepare(evidence, work).unwrap();
    let protected_before = fs::read(work.join("README.md")).unwrap();
    let policy = Arc::new(WorkspacePolicy::new(work).unwrap());
    let workspace = assemble(
        work,
        &policy,
        Box::new(ScriptedRead {
            answer,
            turn: AtomicUsize::new(0),
        }),
        audit.path().to_path_buf(),
        Some(binding.clone()),
    )
    .unwrap();
    let request = read_request(work, binding.clone(), expectation);
    let config = driver_config(&request, &workspace.tools, work);
    assert!(config.require_action);
    let audit_offset = learning_trace::audit_offset(&audit_path);
    let before = effect::snapshot(work);
    let out = workspace
        .session
        .run_task(&request.prompt, config, CancellationToken::new())
        .await;
    let summary = summarize(work, &before, out, expectation);
    let expected_completed = expectation == EffectExpectation::ReadOnly;
    assert_eq!(verdict_of(&summary).0, expected_completed);
    assert_eq!(summary.effect.tree_changed, Some(false));
    assert_eq!(summary.out.executed_tools, ["read"]);
    assert_eq!(summary.out.final_text.as_deref(), Some(answer));
    let built = receipt::build(
        TASK,
        &binding,
        &FileContractSource::new(contract_path),
        work,
        &summary,
        &crate::models::resolve(request.model.as_deref()),
        "synthetic-capture-control".to_owned(),
        // Same task AND timestamp deliberately test per-capture separation.
        "2026-12-04T00:00:00Z".to_owned(),
        &[],
    );
    let retained_receipt = capture.write_receipt(&built).unwrap();
    let trace = learning_trace::build(
        &learning_trace::Sources {
            task_id: TASK,
            binding: &binding,
            contract_source: "file",
            contract_origin: contract_path.display().to_string(),
            source_is_argana: false,
            worktree_sha: built.worktree.sha.clone(),
            receipt_path: &retained_receipt,
            audit_path: audit_path.clone(),
            audit_offset,
            produced_by: "synthetic-capture-control".to_owned(),
            recorded_at: built.measured_at.clone(),
        },
        &summary,
        work,
    );
    assert!(trace.capability_witness.agrees);
    let retained = capture.finish(&summary, &built, &trace).unwrap();
    assert_eq!(retained.delivery_refusal, None);
    let protected_after = fs::read(work.join("README.md")).unwrap();
    assert_eq!(protected_before, SEED);
    assert_eq!(protected_after, protected_before);
    assert!(!work.join("receipts").exists());
    let index = verify_retained_files(&capture, &retained, work, answer, expected_completed);
    let audit_bytes = fs::read(&audit_path).unwrap();
    let observation = json!({
        "case": if expected_completed { "read-only-capture" } else { "artefact-negative-capture" },
        "native_outcome": {"completed":verdict_of(&summary).0,"reason":verdict_of(&summary).1},
        "native_effect": summary.effect,
        "exact_final_output": answer,
        "artifacts": [artifact(&capture.directory, ANSWER), artifact(&capture.directory, RECEIPT),
                      artifact(&capture.directory, TRACE), artifact(&capture.directory, INDEX)],
        "audit": {"path":audit_path.display().to_string(),"bytes":audit_bytes.len(),
            "sha256":digest_of(&audit_bytes),"utf8":String::from_utf8(audit_bytes).unwrap(),
            "scope":"exact synthetic audit retained before temporary directory cleanup"},
        "protected_source": {"path":"README.md","before_bytes":protected_before.len(),
            "after_bytes":protected_after.len(),"before_sha256":digest_of(&protected_before),
            "after_sha256":digest_of(&protected_after),"after_scope":"after full capture.finish"},
        "task_acceptance":"not_assessed","authority":"not supplied; component-only composition",
        "connector":"scripted; actual driver, cascade, read tool, audit, receipt, trace and capture",
    });
    println!("CAPTURE_OBSERVATION {observation}");
    (capture.directory, index)
}

#[tokio::test]
async fn actual_reads_retain_separate_bundles_and_protected_sources_after_capture() {
    let work = TempDir::new().unwrap();
    let evidence = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let root = work.path().canonicalize().unwrap();
    fs::write(root.join("README.md"), SEED).unwrap();
    let projection = "Inspect sources with read; return a bounded assessment.";
    let contract_path = inputs.path().join("contract.json");
    fs::write(
        &contract_path,
        json!({"digest":digest_of(projection.as_bytes()),
        "projection":projection,"tools":{"allow":["read"]}})
        .to_string(),
    )
    .unwrap();
    let (first, first_index) = capture_read(
        &root,
        evidence.path(),
        &contract_path,
        FIRST,
        EffectExpectation::ReadOnly,
    )
    .await;
    let first_receipt = fs::read(first.join(RECEIPT)).unwrap();
    let (second, second_index) = capture_read(
        &root,
        evidence.path(),
        &contract_path,
        SECOND,
        EffectExpectation::ReadOnly,
    )
    .await;
    assert_ne!(first, second);
    assert_ne!(first_index["capture_id"], second_index["capture_id"]);
    // The existing trace-id semantics are preserved, not silently upgraded.
    assert_eq!(first_index["trace_id"], second_index["trace_id"]);
    assert_eq!(fs::read(first.join(RECEIPT)).unwrap(), first_receipt);
    assert_eq!(fs::read(first.join(ANSWER)).unwrap(), FIRST.as_bytes());
    let (negative, negative_index) = capture_read(
        &root,
        evidence.path(),
        &contract_path,
        FIRST,
        EffectExpectation::Artefact,
    )
    .await;
    assert_ne!(negative, first);
    assert_eq!(negative_index["native_outcome"]["reason"], "NoEffect");
    assert_eq!(negative_index["capture_complete"], true);
    assert_eq!(fs::read_dir(evidence.path()).unwrap().count(), 3);
    assert_eq!(fs::read(root.join("README.md")).unwrap(), SEED);
}
