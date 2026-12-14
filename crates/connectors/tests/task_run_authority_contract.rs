//! What `TaskRunAuthorityClient` does with each answer the task-run authority
//! verification route can give, against a local stub of that route.
//!
//! The stub answers in the route's wire shapes: a 200 body with the
//! `AuthenticatedContractAuthority` fields plus `verified_at` and
//! `admission_boundary`, and `{ code, message }` refusals with
//! `cache-control: no-store`. No real instrument, key or Auth Arcana instance
//! is involved.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arcana_connectors::task_run_authority::{
    TaskRunAuthorityClient, TaskRunAuthorityConfigError, ADMISSION_BOUNDARY,
};
use arcana_core::contract::{digest_of, verify, ContractBinding, ContractDocument};
use arcana_core::contract_authority::{
    admit_then, AuthorityRefusal, AuthorityTrust, ContractAuthorityProvider, WorkItemScope,
};
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const VERIFY: &str = "/api/v1/task-run/authority/verify";
const INSTRUMENT: &str = "stub-instrument-not-a-real-token";

fn binding() -> ContractBinding {
    let text = r#"{"role":"stub","tools":{"allow":["read"]}}{"revisions":[]}"#;
    let digest = digest_of(text.as_bytes());
    let doc: ContractDocument = serde_json::from_value(json!({
        "digest": digest, "canonical_bytes": text,
    }))
    .unwrap();
    verify(&digest, &doc).unwrap()
}

fn scope() -> WorkItemScope {
    WorkItemScope {
        task_id: "stub-task".into(),
        project_id: Some("stub-project".into()),
        subject_id: Some("stub-executor".into()),
    }
}

fn trust() -> AuthorityTrust {
    AuthorityTrust {
        issuer: "https://auth.stub.invalid".into(),
        audience: "urn:arcanada:task-run-authority".into(),
        verifier_pin: "stub-verifier-pin".into(),
    }
}

fn client_with_timeout(server: &MockServer, timeout: Duration) -> TaskRunAuthorityClient {
    TaskRunAuthorityClient::with_request_timeout(
        &Url::parse(&server.uri()).unwrap(),
        SecretString::from(INSTRUMENT.to_owned()),
        &trust(),
        timeout,
    )
    .unwrap()
}

fn client(server: &MockServer) -> TaskRunAuthorityClient {
    client_with_timeout(server, Duration::from_secs(5))
}

fn expected_request() -> Value {
    json!({
        "instrument": INSTRUMENT,
        "expected": {
            "contract_digest": binding().digest(),
            "task_id": "stub-task",
            "project_id": "stub-project",
            "subject_id": "stub-executor",
            "issuer": "https://auth.stub.invalid",
            "audience": "urn:arcanada:task-run-authority",
            "verifier_pin": "stub-verifier-pin",
        }
    })
}

fn verified() -> Value {
    json!({
        "contract_digest": binding().digest(),
        "task_id": "stub-task",
        "project_id": "stub-project",
        "subject_id": "stub-executor",
        "issuer": "https://auth.stub.invalid",
        "audience": "urn:arcanada:task-run-authority",
        "verifier_pin": "stub-verifier-pin",
        "issuer_principal": "stub-independent-principal",
        "issuer_incarnation": "stub-independent-incarnation",
        "proposer_lineage": ["stub-proposer", "stub-proposer-incarnation"],
        "executor_lineage": ["stub-executor", "stub-executor-incarnation"],
        "signature_verified": true,
        "standing_verified": true,
        "issued_generation": 7,
        "current_generation": 7,
        "revoked": false,
        "verified_at": "2026-12-14T10:00:00.000Z",
        "admission_boundary": ADMISSION_BOUNDARY,
    })
}

fn refusal(status: u16, code: &str) -> ResponseTemplate {
    ResponseTemplate::new(status)
        .insert_header("cache-control", "no-store")
        .set_body_json(json!({ "code": code, "message": "server text is never shown" }))
}

async fn answer(server: &MockServer, response: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn outcome(server: &MockServer) -> Option<AuthorityRefusal> {
    client(server)
        .authenticate(&binding(), &scope())
        .await
        .err()
}

#[tokio::test]
async fn a_200_is_requested_in_the_exact_wire_shape_and_admits() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(VERIFY))
        .and(body_json(expected_request()))
        .respond_with(ResponseTemplate::new(200).set_body_json(verified()))
        .expect(1)
        .mount(&server)
        .await;
    let provider = client(&server);
    let trust = trust();
    let admitted = admit_then(
        binding(),
        &scope(),
        &provider,
        Some(&trust),
        |a| async move {
            (
                a.authority().current_generation(),
                a.authority().subject_id().to_owned(),
            )
        },
    )
    .await
    .unwrap();
    assert_eq!(admitted, (7, "stub-executor".to_owned()));
    // The instrument travels in the body only, never as a bearer header.
    let requests = server.received_requests().await.unwrap();
    assert!(requests[0].headers.get("authorization").is_none());
}

#[tokio::test]
async fn each_of_the_five_wire_codes_maps_one_to_one() {
    for (status, code, expected) in [
        (
            403,
            "CONTRACT_SUBJECT_MISMATCH",
            AuthorityRefusal::SubjectMismatch,
        ),
        (
            403,
            "CONTRACT_ISSUER_UNVERIFIED",
            AuthorityRefusal::IssuerUnverified,
        ),
        (
            401,
            "CONTRACT_ISSUER_UNVERIFIED",
            AuthorityRefusal::IssuerUnverified,
        ),
        (
            403,
            "CONTRACT_ISSUER_NOT_INDEPENDENT",
            AuthorityRefusal::IssuerNotIndependent,
        ),
        (403, "CONTRACT_REVOKED", AuthorityRefusal::Revoked),
        (
            503,
            "CONTRACT_AUTHORITY_UNAVAILABLE",
            AuthorityRefusal::Unavailable,
        ),
    ] {
        let server = MockServer::start().await;
        answer(&server, refusal(status, code)).await;
        assert_eq!(outcome(&server).await, Some(expected), "{status} {code}");
        assert_eq!(expected.code(), code);
    }
}

#[tokio::test]
async fn unknown_codes_and_foreign_error_bodies_fail_closed() {
    let cases = [
        refusal(403, "CONTRACT_SOMETHING_NEW"),
        refusal(403, "contract_revoked"),
        ResponseTemplate::new(403).set_body_string("<html>forbidden</html>"),
        ResponseTemplate::new(403),
        // The route's schema validation and rate limit answer in other shapes.
        ResponseTemplate::new(400).set_body_json(json!({
            "type": "about:blank", "title": "Bad Request", "status": 400
        })),
        ResponseTemplate::new(429).set_body_json(json!({"statusCode": 429})),
        ResponseTemplate::new(404),
    ];
    for response in cases {
        let server = MockServer::start().await;
        answer(&server, response).await;
        assert_eq!(outcome(&server).await, Some(AuthorityRefusal::Unavailable));
    }
}

#[tokio::test]
async fn any_5xx_is_unavailable_even_with_a_policy_code() {
    for status in [500, 502, 503, 504] {
        let server = MockServer::start().await;
        answer(&server, refusal(status, "CONTRACT_REVOKED")).await;
        assert_eq!(
            outcome(&server).await,
            Some(AuthorityRefusal::Unavailable),
            "{status}"
        );
    }
}

#[tokio::test]
async fn a_non_200_success_a_redirect_or_a_bad_200_body_is_not_a_proof() {
    let mut missing = verified();
    missing
        .as_object_mut()
        .unwrap()
        .remove("current_generation");
    let mut boundary = verified();
    boundary["admission_boundary"] = json!("effect_time_lease");
    let mut stringly = verified();
    stringly["signature_verified"] = json!("true");
    let cases = [
        ResponseTemplate::new(201).set_body_json(verified()),
        ResponseTemplate::new(302).insert_header("location", "https://elsewhere.invalid/"),
        ResponseTemplate::new(307).insert_header("location", "https://elsewhere.invalid/"),
        ResponseTemplate::new(200).set_body_string("not json"),
        ResponseTemplate::new(200).set_body_json(missing),
        ResponseTemplate::new(200).set_body_json(boundary),
        ResponseTemplate::new(200).set_body_json(stringly),
        ResponseTemplate::new(200).set_body_string("x".repeat(70 * 1024)),
    ];
    for response in cases {
        let server = MockServer::start().await;
        answer(&server, response).await;
        assert_eq!(outcome(&server).await, Some(AuthorityRefusal::Unavailable));
    }
}

#[tokio::test]
async fn a_timeout_or_a_refused_connection_is_unavailable() {
    let server = MockServer::start().await;
    answer(
        &server,
        ResponseTemplate::new(200)
            .set_body_json(verified())
            .set_delay(Duration::from_secs(2)),
    )
    .await;
    let slow = client_with_timeout(&server, Duration::from_millis(200));
    assert_eq!(
        slow.authenticate(&binding(), &scope()).await.err(),
        Some(AuthorityRefusal::Unavailable)
    );

    // Bind, learn the port, drop the listener: nothing answers there.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let closed = TaskRunAuthorityClient::new(
        &Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        SecretString::from(INSTRUMENT.to_owned()),
        &trust(),
    )
    .unwrap();
    assert_eq!(
        closed.authenticate(&binding(), &scope()).await.err(),
        Some(AuthorityRefusal::Unavailable)
    );
}

#[tokio::test]
async fn an_incomplete_scope_sends_no_request() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(verified()))
        .expect(0)
        .mount(&server)
        .await;
    let provider = client(&server);
    for scope in [
        WorkItemScope {
            subject_id: None,
            ..scope()
        },
        WorkItemScope {
            subject_id: Some(String::new()),
            ..scope()
        },
        WorkItemScope {
            project_id: None,
            ..scope()
        },
        WorkItemScope {
            task_id: String::new(),
            ..scope()
        },
    ] {
        assert_eq!(
            provider.authenticate(&binding(), &scope).await.err(),
            Some(AuthorityRefusal::Unavailable)
        );
    }
}

/// A 200 is the server's claim, not admission: `admit_then` still qualifies it
/// against the binding, scope and trust, and the continuation never runs.
#[tokio::test]
async fn a_200_that_does_not_qualify_never_reaches_the_continuation() {
    let mut digest = verified();
    digest["contract_digest"] = json!("sha256:0000");
    let mut pin = verified();
    pin["verifier_pin"] = json!("another-pin");
    let mut stale = verified();
    stale["current_generation"] = json!(8);
    let mut unsigned = verified();
    unsigned["signature_verified"] = json!(false);
    let mut overlap = verified();
    overlap["issuer_principal"] = json!("stub-proposer");
    let mut other_task = verified();
    other_task["task_id"] = json!("another-task");
    for (body, expected) in [
        (digest, AuthorityRefusal::IssuerUnverified),
        (pin, AuthorityRefusal::IssuerUnverified),
        (unsigned, AuthorityRefusal::IssuerUnverified),
        (stale, AuthorityRefusal::Revoked),
        (overlap, AuthorityRefusal::IssuerNotIndependent),
        (other_task, AuthorityRefusal::SubjectMismatch),
    ] {
        let server = MockServer::start().await;
        answer(&server, ResponseTemplate::new(200).set_body_json(body)).await;
        let provider = client(&server);
        let trust = trust();
        let ran = AtomicBool::new(false);
        let result = admit_then(binding(), &scope(), &provider, Some(&trust), |_| async {
            ran.store(true, Ordering::SeqCst);
        })
        .await;
        assert_eq!(result.err(), Some(expected));
        assert!(!ran.load(Ordering::SeqCst));
    }
}

#[test]
fn the_instrument_never_appears_in_debug_output() {
    let provider = TaskRunAuthorityClient::new(
        &Url::parse("https://auth.stub.invalid/").unwrap(),
        SecretString::from(INSTRUMENT.to_owned()),
        &trust(),
    )
    .unwrap();
    let shown = format!("{provider:?}");
    assert!(!shown.contains(INSTRUMENT), "{shown}");
    assert!(shown.contains("REDACTED"));
    assert_eq!(
        provider.endpoint().as_str(),
        "https://auth.stub.invalid/api/v1/task-run/authority/verify"
    );
}

#[test]
fn construction_refuses_insecure_roots_and_empty_configuration() {
    let build = |root: &str, instrument: &str, trust: &AuthorityTrust| {
        TaskRunAuthorityClient::new(
            &Url::parse(root).unwrap(),
            SecretString::from(instrument.to_owned()),
            trust,
        )
        .err()
    };
    assert_eq!(
        build("http://auth.stub.invalid/", INSTRUMENT, &trust()),
        Some(TaskRunAuthorityConfigError::InsecureRoot)
    );
    assert_eq!(
        build("https://auth.stub.invalid/", "  ", &trust()),
        Some(TaskRunAuthorityConfigError::EmptyInstrument)
    );
    let mut no_pin = trust();
    no_pin.verifier_pin = String::new();
    assert_eq!(
        build("https://auth.stub.invalid/", INSTRUMENT, &no_pin),
        Some(TaskRunAuthorityConfigError::IncompleteTrust)
    );
}
