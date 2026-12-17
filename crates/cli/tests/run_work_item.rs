//! `arcana run --work-item` refuses before it spends anything.
//!
//! Every case here ends before the first model call, and that is the point: a
//! run bound to nothing, or bound to a contract that is not the one the work
//! item names, must cost zero. The evidence is negative and has to be stated
//! as such — `ARCANA_MC_TOKEN` is absent in every case, so a refusal that
//! happened at or after the connector would say `ARCANA_MC_TOKEN` on stderr.
//! Asserting that it does NOT is what makes "before any model call" a
//! measurement rather than a claim.
//!
//! The run that DOES happen is not here: it needs the live Model Connector and
//! costs money, so it is the card's single real run and its receipt.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::json;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TASK: &str = "b1227e82-da2b-4fee-aff6-b4ba8c6b01e3";
const PROJECTION: &str = "Role: reviewer. Deliverable: one review note.";

/// The same helper the binary uses, so the fixtures cannot drift from the rule
/// under test.
use arcana_core::contract::digest_of;

/// An absolute credentials directory that holds no task-run authority file,
/// so the run never reads this host's real composition-root file and never
/// calls the production verification route.
const NO_AUTHORITY_CONFIG: &str = "/nonexistent-aras-test-credentials";

fn key_file(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.path().join("muneral.key");
    std::fs::write(&path, "mun_sk_test\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

async fn muneral_serving(task: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tasks/{TASK}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(task))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn a_successful_response_for_another_task_is_refused_before_readiness_or_logging() {
    const OTHER: &str = "fixture-foreign-task";
    const TITLE: &str = "foreign task title must not be logged";
    let named = digest_of(PROJECTION.as_bytes());
    let server = muneral_serving(json!({
        "id": OTHER, "title": TITLE, "contractDigest": named,
    }))
    .await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tasks/{TASK}/readiness")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "taskId": TASK, "ready": true, "dependencyCount": 0, "blockedBy": [],
        })))
        .mount(&server)
        .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();
    let contract = keys.path().join("contract.json");
    std::fs::write(
        &contract,
        json!({"digest": named, "projection": PROJECTION}).to_string(),
    )
    .unwrap();

    // A valid contract and ready=true would reach the authority gate without
    // the identity guard. Count HTTP requests; no model endpoint is configured.
    let output = Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK, "--contract-file"])
        .arg(&contract)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stdout}");
    assert!(
        stderr.starts_with("arcana run: WORK_ITEM_IDENTITY_MISMATCH:"),
        "{stderr}"
    );
    assert!(
        stdout.contains("\"code\":\"WORK_ITEM_IDENTITY_MISMATCH\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"completed\":false"), "{stdout}");
    assert!(!stdout.contains("work item "), "{stdout}");
    assert!(!stdout.contains("contract "), "{stdout}");
    for text in [&stdout, &stderr] {
        assert!(!text.contains(OTHER), "{text}");
        assert!(!text.contains(TITLE), "{text}");
        assert!(!text.contains("CONTRACT_AUTHORITY_UNAVAILABLE"), "{text}");
        assert!(!text.contains("ARCANA_MC_TOKEN"), "{text}");
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "no readiness or other HTTP requests");
    assert_eq!(requests[0].method.as_str(), "GET");
    assert_eq!(requests[0].url.path(), format!("/api/v1/tasks/{TASK}"));
    assert!(!work.path().join("receipts").exists());
    assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_work_item_without_a_contract_digest_is_refused_before_any_model_call() {
    let server = muneral_serving(json!({"id": TASK, "title": "an unbound work item"})).await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();

    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_MISSING"))
        // The negative half: the Model Connector was never asked for.
        .stderr(predicate::str::contains("ARCANA_MC_TOKEN").not())
        .stdout(predicate::str::contains("\"completed\":false"));

    // And nothing was written where a receipt would go.
    assert!(!work.path().join("receipts").exists());
}

#[tokio::test]
async fn a_contract_whose_bytes_do_not_hash_to_the_digest_is_refused_before_any_model_call() {
    let named = digest_of(PROJECTION.as_bytes());
    let server = muneral_serving(json!({
        "id": TASK, "title": "a bound work item", "contractDigest": named,
    }))
    .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();

    // The file claims the digest the work item names and holds other bytes —
    // a contract edited after it was stamped.
    let contract = keys.path().join("contract.json");
    std::fs::write(
        &contract,
        json!({"digest": named, "projection": "Role: deployer. Production access."}).to_string(),
    )
    .unwrap();

    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .arg("--contract-file")
        .arg(&contract)
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_DIGEST_MISMATCH"))
        .stderr(predicate::str::contains("ARCANA_MC_TOKEN").not());

    assert!(!work.path().join("receipts").exists());
}

#[tokio::test]
async fn a_contract_the_source_does_not_hold_is_a_not_found_not_a_mismatch() {
    let named = digest_of(b"a contract nobody stored");
    let server = muneral_serving(json!({
        "id": TASK, "title": "a bound work item", "contractDigest": named,
    }))
    .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();
    let contract = keys.path().join("contract.json");
    std::fs::write(
        &contract,
        json!({"digest": digest_of(PROJECTION.as_bytes()), "projection": PROJECTION}).to_string(),
    )
    .unwrap();

    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .arg("--contract-file")
        .arg(&contract)
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_NOT_FOUND"));
}

#[tokio::test]
async fn with_no_contract_source_configured_the_run_says_what_would_fix_it() {
    let server = muneral_serving(json!({
        "id": TASK, "title": "a bound work item",
        "contractDigest": digest_of(PROJECTION.as_bytes()),
    }))
    .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();

    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env_remove("ARCANA_ARGANA_URL")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_SOURCE_UNAVAILABLE"))
        .stderr(predicate::str::contains("--contract-file"));
}

#[tokio::test]
async fn an_unsupported_contract_profile_is_refused_before_any_contract_source_is_used() {
    let server = muneral_serving(json!({
        "id": TASK, "title": "a bound work item",
        "contractDigest": digest_of(PROJECTION.as_bytes()),
    }))
    .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();

    // No contract source is configured: a refusal after source resolution
    // would say CONTRACT_SOURCE_UNAVAILABLE instead.
    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env_remove("ARCANA_ARGANA_URL")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .args(["--contract-profile", "arcanada-kc2-tools/v2"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CONTRACT_READER_UNSUPPORTED"))
        .stderr(predicate::str::contains("CONTRACT_SOURCE_UNAVAILABLE").not())
        .stdout(predicate::str::contains("contract sha256:").not());
}

#[tokio::test]
async fn a_strict_profile_binding_prints_the_reader_line() {
    // SYNTHETIC member-only contract, base64 preimage of
    // {"tools":{"allow":["read"],"profile":"arcanada-kc2-tools/v1"}}{"revisions":[]}
    const BYTES: &str =
        r#"{"tools":{"allow":["read"],"profile":"arcanada-kc2-tools/v1"}}{"revisions":[]}"#;
    const B64: &str = "eyJ0b29scyI6eyJhbGxvdyI6WyJyZWFkIl0sInByb2ZpbGUiOiJhcmNhbmFkYS1rYzItdG9vbHMvdjEifX17InJldmlzaW9ucyI6W119";
    let named = digest_of(BYTES.as_bytes());
    let server = muneral_serving(json!({
        "id": TASK, "title": "a bound work item", "contractDigest": named,
    }))
    .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();
    let contract = keys.path().join("contract.json");
    std::fs::write(
        &contract,
        json!({"digest": named, "canonical": {"bytes_b64": B64}}).to_string(),
    )
    .unwrap();

    // The run stops later (readiness is not served); the binding line is the
    // evidence here, not the run.
    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .arg("--contract-file")
        .arg(&contract)
        .args(["--contract-profile", "arcanada-kc2-tools/v1"])
        .assert()
        .failure()
        .stdout(predicate::str::contains(
            "contract reader: route strict; profile arcanada-kc2-tools/v1; capability strict:arcanada-kc2-tools/v1;",
        ))
        .stdout(predicate::str::contains("tools {\"read\"} (from contract)"))
        .stderr(predicate::str::contains("ARCANA_MC_TOKEN").not());
}

#[tokio::test]
async fn a_foreign_work_item_is_refused_with_the_servers_reason() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/api/v1/tasks/{TASK}")))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "agent is not assigned to this task", "statusCode": 403
        })))
        .mount(&server)
        .await;
    let work = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let keys = TempDir::new().unwrap();

    Command::cargo_bin("arcana")
        .unwrap()
        .env_remove("ARCANA_MC_TOKEN")
        .env("XDG_STATE_HOME", state.path())
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .env("ARCANA_MUNERAL_URL", format!("{}/api/v1", server.uri()))
        .env("ARCANA_MUNERAL_KEY_FILE", key_file(&keys))
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--work-item", TASK])
        .assert()
        .failure()
        .stderr(predicate::str::contains("WORK_ITEM_UNREADABLE"))
        .stderr(predicate::str::contains("not assigned"));
}

#[test]
fn a_work_item_and_a_literal_prompt_cannot_both_be_given() {
    let work = TempDir::new().unwrap();
    Command::cargo_bin("arcana")
        .unwrap()
        .env("CREDENTIALS_DIRECTORY", NO_AUTHORITY_CONFIG)
        .args(["run", "--cwd"])
        .arg(work.path())
        .args(["--prompt", "do nothing", "--work-item", TASK])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}
