//! Prompt, native-effect and admission controls for opt-in result retention.
//! The only model below is scripted; the CLI case stops at unavailable authority.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arcana_cli::cli::Cli;
use arcana_cli::effect::{self, EffectExpectation};
use arcana_cli::run::{assemble, driver_config, summarize, system_prompt, verdict_of, RunRequest};
use arcana_cli::workspace::WorkspacePolicy;
use arcana_core::connector::{
    ConnectorError, ConnectorResponse, ExecuteRequest, ModelConnector, Usage,
};
use arcana_core::contract::digest_of;
use assert_cmd::Command;
use async_trait::async_trait;
use clap::Parser;
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// An absolute credentials directory that holds no task-run authority file,
/// so the run never reads this host's real composition-root file and never
/// calls the production verification route.
const NO_AUTHORITY_CONFIG: &str = "/nonexistent-aras-test-credentials";

const TASK: &str = "00000000-0000-4000-8000-000000000014";
const SEED: &[u8] = b"# Protected public-source fixture\n";
const ANSWER: &str = "README.md: inspected fixture.\nНеизвестное отмечено.  \n";

fn request(root: &Path, expectation: EffectExpectation) -> RunRequest {
    RunRequest {
        cwd: root.to_path_buf(),
        prompt: "Read README.md and return the assessment.".to_owned(),
        max_turns: 4,
        max_cost_usd: None,
        model: Some("scripted-retention-model".to_owned()),
        request_timeout: None,
        context_budget: None,
        tool_result_budget: None,
        save_transcript: None,
        contract: None,
        expect_effect: expectation,
    }
}

#[test]
fn regression_read_only_driver_prompt_requests_the_assessment_itself() {
    let work = TempDir::new().unwrap();
    let read = driver_config(
        &request(work.path(), EffectExpectation::ReadOnly),
        &[],
        work.path(),
    );
    let artifact = driver_config(
        &request(work.path(), EffectExpectation::Artefact),
        &[],
        work.path(),
    );
    let read_prompt = read.system_prompt.as_deref().unwrap();
    assert!(
        read_prompt.contains("assessment itself"),
        "R14C_READ_ONLY_PROMPT_MISSING: {read_prompt}"
    );
    assert!(!read_prompt.contains("summary of what you changed"));
    assert!(read.require_action);
    assert!(artifact.require_action);
    assert_eq!(
        artifact.system_prompt,
        Some(system_prompt(&[], work.path()))
    );
    assert!(artifact
        .system_prompt
        .unwrap()
        .contains("summary of what you changed"));
}

#[test]
fn regression_evidence_option_is_available_only_with_a_work_item() {
    let parsed = Cli::try_parse_from([
        "arcana",
        "run",
        "--cwd",
        ".",
        "--work-item",
        TASK,
        "--read-only",
        "--evidence-dir",
        "../evidence",
    ]);
    assert!(
        parsed.is_ok(),
        "R14C_EVIDENCE_OPTION_MISSING: {}",
        parsed.err().unwrap()
    );
    let without_item = Cli::try_parse_from([
        "arcana",
        "run",
        "--cwd",
        ".",
        "--prompt",
        "read sources",
        "--evidence-dir",
        "../evidence",
    ]);
    assert_eq!(
        without_item.err().map(|error| error.kind()),
        Some(clap::error::ErrorKind::ArgumentConflict)
    );
    let stdin = Cli::try_parse_from([
        "arcana",
        "run",
        "--cwd",
        ".",
        "--prompt-stdin",
        "--evidence-dir",
        "../evidence",
    ]);
    assert_eq!(
        stdin.err().map(|error| error.kind()),
        Some(clap::error::ErrorKind::ArgumentConflict)
    );
    let missing = Cli::try_parse_from([
        "arcana",
        "run",
        "--cwd",
        ".",
        "--evidence-dir",
        "../evidence",
    ]);
    assert_eq!(
        missing.err().map(|error| error.kind()),
        Some(clap::error::ErrorKind::MissingRequiredArgument)
    );
}

struct ScriptedModel {
    turn: AtomicUsize,
}

#[async_trait]
impl ModelConnector for ScriptedModel {
    async fn execute(&self, _request: ExecuteRequest) -> Result<ConnectorResponse, ConnectorError> {
        let turn = self.turn.fetch_add(1, Ordering::SeqCst);
        let result = if turn == 0 {
            format!(
                "```tool_call\n{}\n```",
                json!({"name":"read","input":{"path":"README.md"}})
            )
        } else {
            ANSWER.to_owned()
        };
        Ok(ConnectorResponse {
            id: format!("synthetic-retention-{turn}"),
            connector: "scripted".to_owned(),
            model: "scripted-retention-model".to_owned(),
            result,
            usage: Usage {
                input_tokens: 1,
                output_tokens: 1,
                total_tokens: 2,
                cost_usd: 0.0,
                ..Usage::default()
            },
            latency_ms: 0,
            status: "success".to_owned(),
            error: None,
            first_dispatch_observation: None,
            finish_reason: None,
        })
    }
}

#[tokio::test]
async fn actual_read_keeps_legacy_effect_expectations_and_exact_final_text() {
    for (expectation, completed, reason) in [
        (EffectExpectation::ReadOnly, true, "Completed"),
        (EffectExpectation::Artefact, false, "NoEffect"),
    ] {
        let work = TempDir::new().unwrap();
        let audit = TempDir::new().unwrap();
        std::fs::write(work.path().join("README.md"), SEED).unwrap();
        let policy = Arc::new(WorkspacePolicy::new(work.path()).unwrap());
        let workspace = assemble(
            work.path(),
            &policy,
            Box::new(ScriptedModel {
                turn: AtomicUsize::new(0),
            }),
            audit.path().to_path_buf(),
            None,
        )
        .unwrap();
        let request = request(work.path(), expectation);
        let config = driver_config(&request, &workspace.tools, work.path());
        let before = effect::snapshot(work.path());
        let out = workspace
            .session
            .run_task(&request.prompt, config, CancellationToken::new())
            .await;
        let summary = summarize(work.path(), &before, out, expectation);
        assert_eq!(verdict_of(&summary), (completed, reason.to_owned()));
        assert_eq!(summary.effect.tree_changed, Some(false));
        assert_eq!(summary.out.executed_tools, ["read"]);
        assert_eq!(summary.out.final_text.as_deref(), Some(ANSWER));
        assert_eq!(std::fs::read(work.path().join("README.md")).unwrap(), SEED);
    }
}

#[tokio::test]
async fn selecting_evidence_does_not_bypass_authority_or_create_a_capture() {
    let server = MockServer::start().await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let inputs = TempDir::new().unwrap();
    let evidence = TempDir::new().unwrap();
    std::fs::write(work.path().join("README.md"), SEED).unwrap();
    let key = inputs.path().join("muneral.key");
    std::fs::write(&key, "mun_sk_fixture_only\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let projection = "Read the protected source and return an assessment.";
    let digest = digest_of(projection.as_bytes());
    let contract = inputs.path().join("contract.json");
    std::fs::write(
        &contract,
        json!({"digest":digest,"projection":projection}).to_string(),
    )
    .unwrap();
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tasks/{TASK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id":TASK,"projectId":"synthetic-project","title":"Read sources","contractDigest":digest
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tasks/{TASK}/readiness")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "taskId":TASK,"ready":true,"dependencyCount":0,"blockedBy":[]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let output = Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", &key)
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK, "--read-only", "--contract-file"])
        .arg(&contract)
        .arg("--evidence-dir")
        .arg(evidence.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!output.status.success());
    assert!(
        stderr.contains("CONTRACT_AUTHORITY_UNAVAILABLE"),
        "{stderr}"
    );
    assert!(!stderr.contains("ARCANA_MC_TOKEN"), "{stderr}");
    assert!(stdout.contains("\"completed\":false"), "{stdout}");
    assert!(!stdout.contains("\"completed\":true"));
    assert_eq!(std::fs::read_dir(evidence.path()).unwrap().count(), 0);
    assert!(!work.path().join("receipts").exists());
    assert_eq!(std::fs::read(work.path().join("README.md")).unwrap(), SEED);
}
