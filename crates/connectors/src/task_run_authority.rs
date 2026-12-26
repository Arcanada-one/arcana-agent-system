//! `TaskRunAuthorityClient` — the HTTP adapter for Auth Arcana's task-run
//! authority verification route (`POST /api/v1/task-run/authority/verify`).
//!
//! It implements [`ContractAuthorityProvider`]: it sends the run's
//! task-run authority instrument together with what the run expects
//! (contract digest, task, project, subject, issuer, audience, verifier pin),
//! and turns the answer into an [`AuthenticatedContractAuthority`] or an
//! [`AuthorityRefusal`]. It decides nothing itself. Every proof it returns is
//! qualified again by [`arcana_core::contract_authority::admit_then`] against
//! the binding, the scope and the trusted configuration.
//!
//! ## Wire contract
//!
//! - **200 OK** carries the `AuthenticatedContractAuthority` fields one to
//!   one, plus `verified_at` and `admission_boundary`. The boundary must be
//!   `point_in_time_admission_only`. Any other 2xx is not a proof.
//! - **Refusals** are `{ code, message }`. `code` is exactly one of the five
//!   [`AuthorityRefusal::code`] strings, and maps onto that variant. The
//!   server's `message` is never read: the displayed text is ARAS's own.
//! - **Fail closed.** Every other answer is [`AuthorityRefusal::Unavailable`]:
//!   - any 5xx, whatever its body says;
//!   - an unknown code, or an error body that is not `{ code }` (a validation
//!     400, a rate-limit 429, an HTML error page);
//!   - a redirect, which is never followed;
//!   - a 200 body that is too large, malformed, or missing a field;
//!   - a timeout, or any transport failure.
//!
//! ## Gate-set in force
//!
//! - The provider is constructed only by the trusted composition root. It has
//!   no environment constructor: its endpoint, instrument and trust values
//!   never come from a contract, a flag, a task payload or an environment
//!   override.
//! - The instrument is a [`SecretString`]. It travels only in the request
//!   body, and it never enters `Debug` output, a log line or an error.
//! - The scope must name a project and a subject, or no request is sent.
//! - Only `https`, or plain `http` to a loopback address (local test doubles),
//!   is accepted as an endpoint.
//!
//! ## Deferred
//!
//! - The production run still wires
//!   [`arcana_core::contract_authority::UnavailableContractAuthority`].
//!   This client replaces it only once the verification route is live and one
//!   real verify call has passed, in a separate change.
//! - The instrument, the authenticated subject and the trust configuration
//!   come from one protected composition-root file, loaded by
//!   [`crate::task_run_authority_config::load`]. How the run locates that
//!   file is part of the same later change.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use arcana_core::contract::ContractBinding;
use arcana_core::contract_authority::{
    AuthenticatedContractAuthority, AuthorityRefusal, AuthorityTrust, ContractAuthorityProvider,
    WorkItemScope,
};
use arcana_core::seams::{HttpError, HttpMethod, HttpRequest, HttpSeam};
use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::seams::ReqwestHttpSeam;

/// The route, relative to the Auth Arcana root.
pub const VERIFY_PATH: [&str; 5] = ["api", "v1", "task-run", "authority", "verify"];

/// The only admission boundary a 200 answer may declare.
pub const ADMISSION_BOUNDARY: &str = "point_in_time_admission_only";

const USER_AGENT: &str = concat!("arcana-agent/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Larger answers are not read to the end; they fail closed.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Why the client could not be built. Construction happens in the composition
/// root, before any run, so this is a configuration error and never a refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TaskRunAuthorityConfigError {
    #[error("the Auth Arcana root must be https (plain http only to a loopback address)")]
    InsecureRoot,
    #[error("the Auth Arcana root cannot carry a path")]
    UnusableRoot,
    #[error("the issuer, audience and verifier pin must all be non-empty")]
    IncompleteTrust,
    #[error("the task-run authority instrument is empty")]
    EmptyInstrument,
    #[error("the HTTP client could not be built")]
    Client,
}

/// HTTP adapter for the task-run authority verification route.
pub struct TaskRunAuthorityClient {
    http: Arc<dyn HttpSeam>,
    endpoint: Url,
    instrument: SecretString,
    issuer: String,
    audience: String,
    verifier_pin: String,
}

impl fmt::Debug for TaskRunAuthorityClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskRunAuthorityClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("instrument", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("verifier_pin", &self.verifier_pin)
            .finish_non_exhaustive()
    }
}

impl TaskRunAuthorityClient {
    /// Build over the Auth Arcana root, the run's instrument and the trusted
    /// configuration. The same `trust` must be handed to `admit_then`.
    ///
    /// # Errors
    /// [`TaskRunAuthorityConfigError`] for an insecure or unusable root, an
    /// empty instrument or trust value, or an HTTP client that cannot be built.
    pub fn new(
        auth_root: &Url,
        instrument: SecretString,
        trust: &AuthorityTrust,
    ) -> Result<Self, TaskRunAuthorityConfigError> {
        Self::with_request_timeout(auth_root, instrument, trust, DEFAULT_REQUEST_TIMEOUT)
    }

    /// [`Self::new`] with an explicit whole-request timeout.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn with_request_timeout(
        auth_root: &Url,
        instrument: SecretString,
        trust: &AuthorityTrust,
        request_timeout: Duration,
    ) -> Result<Self, TaskRunAuthorityConfigError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(request_timeout)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| TaskRunAuthorityConfigError::Client)?;
        Self::with_http_seam(
            auth_root,
            instrument,
            trust,
            Arc::new(ReqwestHttpSeam::new(http)),
        )
    }

    /// Build over an explicit [`HttpSeam`] implementation.
    ///
    /// Production constructors attach [`ReqwestHttpSeam`]; offline contract
    /// tests inject an in-memory double without binding sockets.
    ///
    /// # Errors
    /// [`TaskRunAuthorityConfigError`] for an insecure or unusable root, or an
    /// empty instrument or trust value.
    pub fn with_http_seam(
        auth_root: &Url,
        instrument: SecretString,
        trust: &AuthorityTrust,
        http: Arc<dyn HttpSeam>,
    ) -> Result<Self, TaskRunAuthorityConfigError> {
        if !root_is_secure(auth_root) {
            return Err(TaskRunAuthorityConfigError::InsecureRoot);
        }
        if trust.issuer.is_empty() || trust.audience.is_empty() || trust.verifier_pin.is_empty() {
            return Err(TaskRunAuthorityConfigError::IncompleteTrust);
        }
        if instrument.expose_secret().trim().is_empty() {
            return Err(TaskRunAuthorityConfigError::EmptyInstrument);
        }
        let mut endpoint = auth_root.clone();
        {
            let mut path = endpoint
                .path_segments_mut()
                .map_err(|()| TaskRunAuthorityConfigError::UnusableRoot)?;
            path.pop_if_empty();
            for segment in VERIFY_PATH {
                path.push(segment);
            }
        }
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        Ok(Self {
            http,
            endpoint,
            instrument,
            issuer: trust.issuer.clone(),
            audience: trust.audience.clone(),
            verifier_pin: trust.verifier_pin.clone(),
        })
    }

    /// The full verification URL this client posts to.
    #[must_use]
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }
}

fn root_is_secure(root: &Url) -> bool {
    match root.scheme() {
        "https" => true,
        "http" => match root.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            None => false,
        },
        _ => false,
    }
}

#[derive(Serialize)]
struct VerifyRequest<'a> {
    instrument: &'a str,
    expected: Expected<'a>,
}

#[derive(Serialize)]
struct Expected<'a> {
    contract_digest: &'a str,
    task_id: &'a str,
    project_id: &'a str,
    subject_id: &'a str,
    issuer: &'a str,
    audience: &'a str,
    verifier_pin: &'a str,
}

/// The 200 body as sent. Private: wire data never becomes a core type except
/// through the field-by-field conversion below. No field has a default, so a
/// missing or mistyped field fails decoding and so fails closed.
#[derive(Deserialize)]
struct VerifiedWire {
    contract_digest: String,
    task_id: String,
    project_id: String,
    subject_id: String,
    issuer: String,
    audience: String,
    verifier_pin: String,
    issuer_principal: String,
    issuer_incarnation: String,
    proposer_lineage: Vec<String>,
    executor_lineage: Vec<String>,
    signature_verified: bool,
    standing_verified: bool,
    issued_generation: u64,
    // Present, possibly null: serde would otherwise default a missing Option.
    #[serde(deserialize_with = "Option::deserialize")]
    current_generation: Option<u64>,
    revoked: bool,
    #[allow(dead_code)]
    verified_at: String,
    admission_boundary: String,
}

#[derive(Deserialize)]
struct RefusalWire {
    code: String,
}

fn refusal_from_code(code: &str) -> AuthorityRefusal {
    match code {
        "CONTRACT_SUBJECT_MISMATCH" => AuthorityRefusal::SubjectMismatch,
        "CONTRACT_ISSUER_UNVERIFIED" => AuthorityRefusal::IssuerUnverified,
        "CONTRACT_ISSUER_NOT_INDEPENDENT" => AuthorityRefusal::IssuerNotIndependent,
        "CONTRACT_REVOKED" => AuthorityRefusal::Revoked,
        // CONTRACT_AUTHORITY_UNAVAILABLE and every unknown code.
        _ => AuthorityRefusal::Unavailable,
    }
}

/// Classify one answer. Pure, so every branch is testable without a server.
fn classify(status: u16, body: &[u8]) -> Result<AuthenticatedContractAuthority, AuthorityRefusal> {
    if status == 200 {
        let wire: VerifiedWire =
            serde_json::from_slice(body).map_err(|_| AuthorityRefusal::Unavailable)?;
        if wire.admission_boundary != ADMISSION_BOUNDARY {
            return Err(AuthorityRefusal::Unavailable);
        }
        return Ok(AuthenticatedContractAuthority {
            contract_digest: wire.contract_digest,
            task_id: wire.task_id,
            project_id: wire.project_id,
            subject_id: wire.subject_id,
            issuer: wire.issuer,
            audience: wire.audience,
            verifier_pin: wire.verifier_pin,
            issuer_principal: wire.issuer_principal,
            issuer_incarnation: wire.issuer_incarnation,
            proposer_lineage: wire.proposer_lineage,
            executor_lineage: wire.executor_lineage,
            signature_verified: wire.signature_verified,
            standing_verified: wire.standing_verified,
            issued_generation: wire.issued_generation,
            current_generation: wire.current_generation,
            revoked: wire.revoked,
        });
    }
    if (400..500).contains(&status) {
        return Err(serde_json::from_slice::<RefusalWire>(body)
            .map_or(AuthorityRefusal::Unavailable, |wire| {
                refusal_from_code(&wire.code)
            }));
    }
    // 5xx whatever it says, 1xx/3xx, and every 2xx other than 200.
    Err(AuthorityRefusal::Unavailable)
}

#[async_trait]
impl ContractAuthorityProvider for TaskRunAuthorityClient {
    async fn authenticate(
        &self,
        binding: &ContractBinding,
        scope: &WorkItemScope,
    ) -> Result<AuthenticatedContractAuthority, AuthorityRefusal> {
        let project = scope.project_id.as_deref().filter(|v| !v.is_empty());
        let subject = scope.subject_id.as_deref().filter(|v| !v.is_empty());
        let (Some(project_id), Some(subject_id)) = (project, subject) else {
            tracing::debug!(
                reason = "scope_incomplete",
                "task-run authority not requested"
            );
            return Err(AuthorityRefusal::Unavailable);
        };
        if scope.task_id.is_empty() {
            tracing::debug!(
                reason = "scope_incomplete",
                "task-run authority not requested"
            );
            return Err(AuthorityRefusal::Unavailable);
        }
        let request = VerifyRequest {
            instrument: self.instrument.expose_secret(),
            expected: Expected {
                contract_digest: binding.digest(),
                task_id: &scope.task_id,
                project_id,
                subject_id,
                issuer: &self.issuer,
                audience: &self.audience,
                verifier_pin: &self.verifier_pin,
            },
        };
        let Ok(body) = serde_json::to_vec(&request) else {
            return Err(AuthorityRefusal::Unavailable);
        };
        let response = match self
            .http
            .send_bounded(
                HttpRequest {
                    method: HttpMethod::Post,
                    url: self.endpoint.as_str().to_owned(),
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body,
                    timeout: None,
                },
                MAX_BODY_BYTES,
            )
            .await
        {
            Ok(response) => response,
            Err(err) => {
                // Log only the error class, never the URL or instrument.
                let reason = match err {
                    HttpError::Timeout { .. } => "timeout",
                    HttpError::Connect { .. } => "connect",
                    HttpError::BodyTooLarge { .. } => "body_too_large",
                    HttpError::Body { .. }
                    | HttpError::Builder { .. }
                    | HttpError::Transport { .. } => "transport",
                };
                tracing::debug!(reason, "task-run authority unreachable");
                return Err(AuthorityRefusal::Unavailable);
            }
        };
        let status = response.status;
        let outcome = classify(status, &response.body);
        match &outcome {
            Ok(_) => tracing::debug!(status, "task-run authority answered with a proof"),
            Err(refusal) => {
                tracing::debug!(status, code = refusal.code(), "task-run authority refused");
            }
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use serde_json::json;

    fn verified() -> serde_json::Value {
        json!({
            "contract_digest": "d", "task_id": "t", "project_id": "p",
            "subject_id": "s", "issuer": "i", "audience": "a", "verifier_pin": "v",
            "issuer_principal": "ip", "issuer_incarnation": "ii",
            "proposer_lineage": ["pp"], "executor_lineage": ["s"],
            "signature_verified": true, "standing_verified": true,
            "issued_generation": 3, "current_generation": 3, "revoked": false,
            "verified_at": "2026-12-14T00:00:00.000Z",
            "admission_boundary": ADMISSION_BOUNDARY,
        })
    }

    fn bytes(v: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    #[test]
    fn a_200_converts_every_field() {
        let proof = classify(200, &bytes(&verified())).unwrap();
        assert_eq!(proof.contract_digest, "d");
        assert_eq!(proof.executor_lineage, vec!["s".to_owned()]);
        assert_eq!(proof.issued_generation, 3);
        assert_eq!(proof.current_generation, Some(3));
        assert!(proof.signature_verified && proof.standing_verified && !proof.revoked);
    }

    #[test]
    fn each_wire_code_maps_one_to_one() {
        for refusal in [
            AuthorityRefusal::SubjectMismatch,
            AuthorityRefusal::IssuerUnverified,
            AuthorityRefusal::IssuerNotIndependent,
            AuthorityRefusal::Revoked,
            AuthorityRefusal::Unavailable,
        ] {
            assert_eq!(refusal_from_code(refusal.code()), refusal);
        }
    }

    #[test]
    fn a_5xx_is_unavailable_whatever_its_code() {
        let body = bytes(&json!({"code": "CONTRACT_REVOKED", "message": "m"}));
        for status in [500, 502, 503, 504] {
            assert_eq!(
                classify(status, &body).err(),
                Some(AuthorityRefusal::Unavailable)
            );
        }
    }

    #[test]
    fn a_wrong_boundary_or_a_missing_or_mistyped_field_fails_closed() {
        let mut wrong = verified();
        wrong["admission_boundary"] = json!("effect_time_lease");
        assert_eq!(
            classify(200, &bytes(&wrong)).err(),
            Some(AuthorityRefusal::Unavailable)
        );
        let mut missing = verified();
        missing.as_object_mut().unwrap().remove("revoked");
        assert_eq!(
            classify(200, &bytes(&missing)).err(),
            Some(AuthorityRefusal::Unavailable)
        );
        let mut mistyped = verified();
        mistyped["signature_verified"] = json!("true");
        assert_eq!(
            classify(200, &bytes(&mistyped)).err(),
            Some(AuthorityRefusal::Unavailable)
        );
        let mut absent = verified();
        absent.as_object_mut().unwrap().remove("current_generation");
        assert_eq!(
            classify(200, &bytes(&absent)).err(),
            Some(AuthorityRefusal::Unavailable)
        );
        let mut null = verified();
        null["current_generation"] = json!(null);
        assert_eq!(
            classify(200, &bytes(&null)).unwrap().current_generation,
            None
        );
        let mut negative = verified();
        negative["issued_generation"] = json!(-1);
        assert_eq!(
            classify(200, &bytes(&negative)).err(),
            Some(AuthorityRefusal::Unavailable)
        );
    }

    #[test]
    fn only_200_is_a_proof() {
        for status in [201, 202, 204, 301, 302, 307] {
            assert_eq!(
                classify(status, &bytes(&verified())).err(),
                Some(AuthorityRefusal::Unavailable)
            );
        }
    }

    #[test]
    fn the_root_must_be_https_or_loopback_http() {
        for ok in [
            "https://auth.example/",
            "http://127.0.0.1:9/",
            "http://[::1]:9/",
            "http://localhost:9/",
        ] {
            assert!(root_is_secure(&Url::parse(ok).unwrap()), "{ok}");
        }
        for bad in [
            "http://auth.example/",
            "http://10.0.0.1/",
            "ftp://127.0.0.1/",
        ] {
            assert!(!root_is_secure(&Url::parse(bad).unwrap()), "{bad}");
        }
    }
}
