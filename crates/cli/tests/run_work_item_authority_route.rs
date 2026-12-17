//! `arcana run --work-item` reaches the task-run authority through the
//! composition-root file, end to end through the binary.
//!
//! The file sits in a temporary `CREDENTIALS_DIRECTORY` and points at a local
//! stub of the verification route (plain http to loopback is the only
//! non-https root the client accepts). No real instrument, key, Auth Arcana
//! instance or Model Connector is involved: `ARCANA_MC_TOKEN` is removed, so an
//! admitted run stops at the Model Connector client, after authority.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use arcana_connectors::task_run_authority::ADMISSION_BOUNDARY;
use arcana_core::contract::digest_of;
use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::{json, Value};
use tempfile::TempDir;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TASK: &str = "0f7a3c51-5d1e-4c55-9a43-6f1b2a9d7e10";
const PROJECT: &str = "fixture-project";
const SUBJECT: &str = "incarnation:fixture:executor:host-1";
const ISSUER: &str = "https://auth.fixture.invalid";
const AUDIENCE: &str = "urn:arcanada:task-run-authority";
const PIN: &str = "fixture-verifier-pin";
const INSTRUMENT: &str = "fixture-instrument-not-a-real-token";
const VERIFY: &str = "/api/v1/task-run/authority/verify";

fn private_file(file: &Path, text: &str) {
    std::fs::write(file, text).unwrap();
    std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Fixture {
    server: MockServer,
    work: TempDir,
    state: TempDir,
    inputs: TempDir,
    credentials: TempDir,
    digest: String,
}

impl Fixture {
    async fn new() -> Self {
        let server = MockServer::start().await;
        let inputs = TempDir::new().unwrap();
        let credentials = TempDir::new().unwrap();
        private_file(&inputs.path().join("muneral.key"), "mun_sk_fixture_only\n");
        let bytes = format!(
            "{}{}",
            json!({"tools": {"allow": ["read"]}}),
            json!({"revisions": []})
        );
        let digest = digest_of(bytes.as_bytes());
        std::fs::write(
            inputs.path().join("contract.json"),
            json!({"digest": digest, "canonical_bytes": bytes}).to_string(),
        )
        .unwrap();
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/tasks/{TASK}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": TASK, "projectId": PROJECT, "title": "Authority route fixture",
                "contractDigest": digest,
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/api/v1/tasks/{TASK}/readiness")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "taskId": TASK, "ready": true, "dependencyCount": 0, "blockedBy": [],
            })))
            .expect(1)
            .mount(&server)
            .await;
        Self {
            server,
            work: TempDir::new().unwrap(),
            state: TempDir::new().unwrap(),
            inputs,
            credentials,
            digest,
        }
    }

    fn write_config(&self, config: &Value) {
        private_file(
            &self.credentials.path().join("aras-task-run-authority.json"),
            &config.to_string(),
        );
    }

    fn good_config(&self) -> Value {
        let instrument = self.credentials.path().join("instrument.jwt");
        private_file(&instrument, INSTRUMENT);
        json!({
            "root": self.server.uri(),
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "verifier_pin": PIN,
            "subject_id": SUBJECT,
            "instrument_file": instrument,
        })
    }

    fn expected_request(&self) -> Value {
        json!({
            "instrument": INSTRUMENT,
            "expected": {
                "contract_digest": self.digest,
                "task_id": TASK,
                "project_id": PROJECT,
                "subject_id": SUBJECT,
                "issuer": ISSUER,
                "audience": AUDIENCE,
                "verifier_pin": PIN,
            }
        })
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("arcana").unwrap();
        command
            .env_remove("ARCANA_MC_TOKEN")
            .env("XDG_STATE_HOME", self.state.path())
            .env("CREDENTIALS_DIRECTORY", self.credentials.path())
            .env(
                "ARCANA_MUNERAL_URL",
                format!("{}/api/v1", self.server.uri()),
            )
            .env(
                "ARCANA_MUNERAL_KEY_FILE",
                self.inputs.path().join("muneral.key"),
            )
            .args(["run", "--cwd"])
            .arg(self.work.path())
            .args(["--work-item", TASK, "--contract-file"])
            .arg(self.inputs.path().join("contract.json"));
        command
    }

    fn assert_nothing_written(&self) {
        assert!(!self.work.path().join("receipts").exists());
        assert_eq!(std::fs::read_dir(self.work.path()).unwrap().count(), 0);
    }
}

#[tokio::test]
async fn a_refusal_from_the_route_refuses_the_run_with_its_code() {
    let fixture = Fixture::new().await;
    fixture.write_config(&fixture.good_config());
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .and(body_json(fixture.expected_request()))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cache-control", "no-store")
                .set_body_json(json!({
                    "code": "CONTRACT_SUBJECT_MISMATCH",
                    "message": "server text is never shown",
                })),
        )
        .expect(1)
        .mount(&fixture.server)
        .await;
    fixture
        .command()
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_SUBJECT_MISMATCH"))
        .stderr(predicate::str::contains(INSTRUMENT).not())
        .stderr(predicate::str::contains("server text is never shown").not());
    fixture.assert_nothing_written();
}

#[tokio::test]
async fn a_verified_answer_admits_and_the_run_moves_past_authority() {
    let fixture = Fixture::new().await;
    fixture.write_config(&fixture.good_config());
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .and(body_json(fixture.expected_request()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "contract_digest": fixture.digest,
            "task_id": TASK,
            "project_id": PROJECT,
            "subject_id": SUBJECT,
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "verifier_pin": PIN,
            "issuer_principal": "fixture-independent-principal",
            "issuer_incarnation": "fixture-independent-incarnation",
            "proposer_lineage": ["fixture-proposer", "fixture-proposer-incarnation"],
            "executor_lineage": [SUBJECT, "fixture-executor-incarnation"],
            "signature_verified": true,
            "standing_verified": true,
            "issued_generation": 3,
            "current_generation": 3,
            "revoked": false,
            "verified_at": "2026-12-17T03:00:00.000Z",
            "admission_boundary": ADMISSION_BOUNDARY,
        })))
        .expect(1)
        .mount(&fixture.server)
        .await;
    // Admitted: the next gate is the Model Connector client, whose token is
    // absent here. No CONTRACT_* refusal may appear.
    fixture
        .command()
        .assert()
        .failure()
        .stderr(predicate::str::contains("ARCANA_MC_TOKEN"))
        .stderr(predicate::str::contains("CONTRACT_").not())
        .stderr(predicate::str::contains(INSTRUMENT).not());
}

#[tokio::test]
async fn an_unloadable_file_is_unavailable_and_never_calls_the_route() {
    let fixture = Fixture::new().await;
    let mut config = fixture.good_config();
    config["kid"] = json!("stray-field");
    fixture.write_config(&config);
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&fixture.server)
        .await;
    fixture
        .command()
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_AUTHORITY_UNAVAILABLE"))
        .stderr(predicate::str::contains(
            "TASK_RUN_AUTHORITY_CONFIG_MALFORMED",
        ))
        .stderr(predicate::str::contains(fixture.credentials.path().to_str().unwrap()).not());
    fixture.assert_nothing_written();
}

#[tokio::test]
async fn an_absent_file_is_unavailable_and_never_calls_the_route() {
    let fixture = Fixture::new().await;
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&fixture.server)
        .await;
    fixture
        .command()
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_AUTHORITY_UNAVAILABLE"))
        .stderr(predicate::str::contains("TASK_RUN_AUTHORITY_CONFIG_FILE"));
    fixture.assert_nothing_written();
}
