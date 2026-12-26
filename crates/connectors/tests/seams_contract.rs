//! Flagship offline behavioral contract test suite for `arcana-connectors`.
//!
//! Verifies `ModelConnectorClient` and `TaskRunAuthorityClient` error, retry,
//! and response-parse paths strictly offline via `HttpSeam` without binding
//! any sockets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arcana_connectors::seams::{
    HttpError, HttpMethod, HttpRequest, HttpResponse, HttpSeam, SystemSeams,
};
use arcana_connectors::task_run_authority::ADMISSION_BOUNDARY;
use arcana_connectors::{ApiKey, ModelConnectorClient, TaskRunAuthorityClient};
use arcana_core::connector::{
    ConnectorError, ExecuteRequest, IdempotencyKey, ModelConnector, IDEMPOTENCY_CONFLICT,
    IDEMPOTENCY_HEADER,
};
use arcana_core::contract::{digest_of, verify, ContractDocument};
use arcana_core::contract_authority::{
    AuthorityRefusal, AuthorityTrust, ContractAuthorityProvider, WorkItemScope,
};
use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

#[derive(Debug)]
struct ScriptedHttp {
    responses: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl ScriptedHttp {
    fn new(responses: Vec<Result<HttpResponse, HttpError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpSeam for ScriptedHttp {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(HttpError::Transport {
                    detail: "scripted HTTP queue empty".to_owned(),
                })
            })
    }
}

fn json_response(status: u16, body: &serde_json::Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(body).unwrap(),
    }
}

fn valid_authority_body(digest: &str) -> serde_json::Value {
    json!({
        "contract_digest": digest,
        "task_id": "task-47",
        "project_id": "proj-aras",
        "subject_id": "agent-exec",
        "issuer": "https://auth.arcanada.ai",
        "audience": "arcana-agent",
        "verifier_pin": "pin-v1",
        "issuer_principal": "kc-issuer",
        "issuer_incarnation": "inc-1",
        "proposer_lineage": ["proposer-1"],
        "executor_lineage": ["agent-exec"],
        "signature_verified": true,
        "standing_verified": true,
        "issued_generation": 4,
        "current_generation": 4,
        "revoked": false,
        "verified_at": "2026-12-26T11:00:00Z",
        "admission_boundary": ADMISSION_BOUNDARY,
    })
}

fn model_connector_script() -> Vec<Result<HttpResponse, HttpError>> {
    vec![
        Ok(json_response(
            201,
            &json!({
                "id": "req-1",
                "connector": "orq",
                "model": "gpt-5.4",
                "result": "offline-answer",
                "usage": {
                    "inputTokens": 12,
                    "outputTokens": 8,
                    "totalTokens": 20,
                    "costUsd": 0.001
                },
                "latencyMs": 42,
                "status": "success"
            }),
        )),
        Ok(json_response(200, &json!({"status": "success"}))),
        Ok(json_response(
            409,
            &json!({
                "id": "req-2",
                "connector": "orq",
                "model": "gpt-5.4",
                "result": "",
                "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0, "costUsd": 0.0},
                "latencyMs": 1,
                "status": "error",
                "error": {
                    "type": IDEMPOTENCY_CONFLICT,
                    "message": "request still in flight",
                    "retryable": true,
                    "recommendation": "retry"
                }
            }),
        )),
        Ok(json_response(
            429,
            &json!({
                "id": "req-3",
                "connector": "orq",
                "model": "gpt-5.4",
                "result": "",
                "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0, "costUsd": 0.0},
                "latencyMs": 1,
                "status": "rate_limited",
                "error": {
                    "type": "rate_limited",
                    "message": "slow down",
                    "retryable": true,
                    "recommendation": "wait",
                    "retryAfter": 7
                }
            }),
        )),
        Ok(HttpResponse {
            status: 502,
            headers: vec![("content-type".to_owned(), "text/html".to_owned())],
            body: b"<html><body>502 Bad Gateway</body></html>".to_vec(),
        }),
        Ok(HttpResponse {
            status: 201,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: b"not-json".to_vec(),
        }),
        Err(HttpError::Timeout {
            is_connect: false,
            detail: "read deadline reached".to_owned(),
        }),
        Err(HttpError::Connect {
            detail: "connection refused".to_owned(),
        }),
    ]
}

async fn verify_model_connector_offline() {
    let mc_http = Arc::new(ScriptedHttp::new(model_connector_script()));
    let mc = ModelConnectorClient::with_http_seam(
        Url::parse("https://connector.arcanada.ai").unwrap(),
        ApiKey::new("mc-offline-token"),
        Duration::from_secs(30),
        Duration::from_secs(60),
        Duration::from_secs(10),
        Arc::clone(&mc_http) as Arc<dyn HttpSeam>,
    )
    .expect("ModelConnectorClient builds with HttpSeam");

    let mut req1 = ExecuteRequest::new("orq", "ping");
    req1.idempotency_key = Some(IdempotencyKey::for_turn(7, 1));
    let ok = mc.execute(req1).await.expect("201 parses");
    assert_eq!(ok.result, "offline-answer");
    assert_eq!(ok.usage.total_tokens, 20);

    let err_200 = mc
        .execute(ExecuteRequest::new("orq", "p2"))
        .await
        .expect_err("200 rejected");
    assert!(matches!(err_200, ConnectorError::UnexpectedStatus(200)));

    let err_409 = mc
        .execute(ExecuteRequest::new("orq", "p3"))
        .await
        .expect_err("409 conflict");
    assert!(err_409.is_idempotency_conflict());
    assert!(err_409.is_transient());

    let err_429 = mc
        .execute(ExecuteRequest::new("orq", "p4"))
        .await
        .expect_err("429 rate limited");
    assert!(err_429.is_transient());
    assert_eq!(err_429.retry_after_secs(), Some(7));

    let err_502 = mc
        .execute(ExecuteRequest::new("orq", "p5"))
        .await
        .expect_err("502 gateway");
    assert!(err_502.is_edge_gateway_failure());
    assert!(err_502.is_transient());

    let err_non_json = mc
        .execute(ExecuteRequest::new("orq", "p6"))
        .await
        .expect_err("201 non-json");
    assert!(matches!(
        err_non_json,
        ConnectorError::UpstreamNonJson { bytes: 8, .. }
    ));

    let err_timeout = mc
        .execute(ExecuteRequest::new("orq", "p7"))
        .await
        .expect_err("timeout");
    assert!(matches!(err_timeout, ConnectorError::Timeout(_)));
    assert!(err_timeout.is_transient());

    let err_connect = mc
        .execute(ExecuteRequest::new("orq", "p8"))
        .await
        .expect_err("connect");
    assert!(matches!(err_connect, ConnectorError::Transport(_)));
    assert!(!err_connect.is_transient());

    let mc_sent = mc_http.requests();
    assert_eq!(mc_sent.len(), 8);
    assert_eq!(mc_sent[0].method, HttpMethod::Post);
    assert_eq!(mc_sent[0].url, "https://connector.arcanada.ai/execute");
    assert!(mc_sent[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "Bearer mc-offline-token"));
    assert!(mc_sent[0]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case(IDEMPOTENCY_HEADER)
            && v == IdempotencyKey::for_turn(7, 1).as_str()));
    let dbg = format!("{:?}", mc_sent[0]);
    assert!(
        !dbg.contains("mc-offline-token"),
        "Debug leaked bearer token: {dbg}"
    );
}

async fn verify_task_run_authority_offline() {
    let text = r#"{"role":"offline-contract","tools":{"allow":["read"]}}{"revisions":[]}"#;
    let digest = digest_of(text.as_bytes());
    let doc: ContractDocument = serde_json::from_value(json!({
        "digest": digest,
        "canonical_bytes": text,
    }))
    .unwrap();
    let binding = verify(&digest, &doc).unwrap();
    let trust = AuthorityTrust {
        issuer: "https://auth.arcanada.ai".to_owned(),
        audience: "arcana-agent".to_owned(),
        verifier_pin: "pin-v1".to_owned(),
    };
    let scope = WorkItemScope {
        task_id: "task-47".to_owned(),
        project_id: Some("proj-aras".to_owned()),
        subject_id: Some("agent-exec".to_owned()),
    };

    let mut wrong_boundary = valid_authority_body(&digest);
    wrong_boundary["admission_boundary"] = json!("wrong_boundary");

    let mut missing_field = valid_authority_body(&digest);
    missing_field.as_object_mut().unwrap().remove("revoked");

    let auth_http = Arc::new(ScriptedHttp::new(vec![
        Ok(json_response(200, &valid_authority_body(&digest))),
        Ok(json_response(200, &wrong_boundary)),
        Ok(json_response(200, &missing_field)),
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: vec![b'a'; 65 * 1024],
        }),
        Ok(json_response(
            403,
            &json!({"code": "CONTRACT_REVOKED", "message": "ignored"}),
        )),
        Ok(json_response(
            403,
            &json!({"code": "CONTRACT_SUBJECT_MISMATCH", "message": "ignored"}),
        )),
        Ok(json_response(
            500,
            &json!({"code": "CONTRACT_REVOKED", "message": "ignored"}),
        )),
        Err(HttpError::Timeout {
            is_connect: false,
            detail: "authority timed out".to_owned(),
        }),
    ]));

    let auth = TaskRunAuthorityClient::with_http_seam(
        &Url::parse("https://auth.arcanada.ai").unwrap(),
        SecretString::from("secret-instrument-value"),
        &trust,
        Arc::clone(&auth_http) as Arc<dyn HttpSeam>,
    )
    .expect("TaskRunAuthorityClient builds with HttpSeam");

    let proof = auth
        .authenticate(&binding, &scope)
        .await
        .expect("200 proof succeeds");
    assert_eq!(proof.contract_digest, digest);
    assert_eq!(proof.issued_generation, 4);
    assert!(proof.signature_verified && proof.standing_verified && !proof.revoked);

    for expected in [
        AuthorityRefusal::Unavailable,
        AuthorityRefusal::Unavailable,
        AuthorityRefusal::Unavailable,
        AuthorityRefusal::Revoked,
        AuthorityRefusal::SubjectMismatch,
        AuthorityRefusal::Unavailable,
        AuthorityRefusal::Unavailable,
    ] {
        assert_eq!(
            auth.authenticate(&binding, &scope).await.err(),
            Some(expected)
        );
    }

    let incomplete_scope = WorkItemScope {
        task_id: "task-47".to_owned(),
        project_id: None,
        subject_id: Some("agent-exec".to_owned()),
    };
    assert_eq!(
        auth.authenticate(&binding, &incomplete_scope).await.err(),
        Some(AuthorityRefusal::Unavailable)
    );
    assert_eq!(auth_http.requests().len(), 8);
}

#[tokio::test]
async fn offline_connector_contract_tests() {
    verify_model_connector_offline().await;
    verify_task_run_authority_offline().await;
    let _sys = SystemSeams::new();
}
