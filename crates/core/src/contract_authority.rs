//! Work-item admission is distinct from hashing contract bytes.
//!
//! The provider and trust configuration belong to the trusted composition root,
//! never to a contract, command-line flag, task payload or environment override.
//! This follows KC2's trusted-provider boundary, but is a task-run consumer port,
//! not an implementation of its promotion-only authority protocol. Production
//! task-read mapping is absent; the shipped provider fails closed.
//! Admission is point-in-time. It does not implement an effect-time revocation
//! fence, consume a nonce, or grant a reservation, billing or provider capability.

use async_trait::async_trait;
use std::future::Future;

use crate::contract::ContractBinding;

/// Expected scope from authenticated caller/control-plane context.
/// Task revision and contract JSON are not an authenticated subject or epoch.
#[derive(Debug, Clone)]
pub struct WorkItemScope {
    pub task_id: String,
    pub project_id: Option<String>,
    pub subject_id: Option<String>,
}

/// Trusted issuer configuration. No default issuer or audience is invented.
pub struct AuthorityTrust {
    pub issuer: String,
    pub audience: String,
    pub verifier_pin: String,
}

/// Output of a purpose-correct Auth/KC verifier, NOT deserializable claims.
/// The adapter must authenticate the contract digest and all scope fields,
/// resolve issuer standing and principal/incarnation lineage independently,
/// including the acting subject and its full incarnation/ancestor chain
/// transitively in executor lineage (not only immediate actor aliases),
/// and read current revocation/generation state in that same authority domain.
/// Public fields permit adapters to implement this port; only the trusted
/// composition root may supply one. Synthetic adapters prove predicates only.
pub struct AuthenticatedContractAuthority {
    pub contract_digest: String,
    pub task_id: String,
    pub project_id: String,
    pub subject_id: String,
    pub issuer: String,
    pub audience: String,
    pub verifier_pin: String,
    pub issuer_principal: String,
    pub issuer_incarnation: String,
    pub proposer_lineage: Vec<String>,
    pub executor_lineage: Vec<String>,
    pub signature_verified: bool,
    pub standing_verified: bool,
    pub issued_generation: u64,
    pub current_generation: Option<u64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityRefusal {
    #[error("CONTRACT_SUBJECT_MISMATCH: contract task/project/subject does not match this run")]
    SubjectMismatch,
    #[error(
        "CONTRACT_ISSUER_UNVERIFIED: issuer signature, standing or trusted binding is unverified"
    )]
    IssuerUnverified,
    #[error("CONTRACT_ISSUER_NOT_INDEPENDENT: issuer belongs to proposer/executor lineage")]
    IssuerNotIndependent,
    #[error(
        "CONTRACT_REVOKED: contract authority is revoked or its generation is no longer current"
    )]
    Revoked,
    #[error("CONTRACT_AUTHORITY_UNAVAILABLE: authenticated task-run authority/current generation is unavailable")]
    Unavailable,
}

impl AuthorityRefusal {
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::SubjectMismatch => "CONTRACT_SUBJECT_MISMATCH",
            Self::IssuerUnverified => "CONTRACT_ISSUER_UNVERIFIED",
            Self::IssuerNotIndependent => "CONTRACT_ISSUER_NOT_INDEPENDENT",
            Self::Revoked => "CONTRACT_REVOKED",
            Self::Unavailable => "CONTRACT_AUTHORITY_UNAVAILABLE",
        }
    }
}

#[async_trait]
pub trait ContractAuthorityProvider: Send + Sync {
    /// Authenticate exact digest/scope and resolve current authority state.
    /// Never echo document claims into an authenticated proof. Errors must be
    /// typed and sanitized; provider credentials must not enter diagnostics.
    async fn authenticate(
        &self,
        binding: &ContractBinding,
        scope: &WorkItemScope,
    ) -> Result<AuthenticatedContractAuthority, AuthorityRefusal>;
}

/// Production default until the existing Auth/KC owners publish a task-run
/// instrument and its authentic verification/current-generation interface.
pub struct UnavailableContractAuthority;

#[async_trait]
impl ContractAuthorityProvider for UnavailableContractAuthority {
    async fn authenticate(
        &self,
        _binding: &ContractBinding,
        _scope: &WorkItemScope,
    ) -> Result<AuthenticatedContractAuthority, AuthorityRefusal> {
        Err(AuthorityRefusal::Unavailable)
    }
}

/// Immutable facts returned by the verifier and qualified against the binding,
/// scope, trust and current generation. This is point-in-time evidence, not a
/// live lease. Its private fields and absent Deserialize implementation keep
/// document or wire data from manufacturing the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuthoritySnapshot {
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
    issued_generation: u64,
    current_generation: u64,
}

impl VerifiedAuthoritySnapshot {
    #[must_use]
    pub fn contract_digest(&self) -> &str {
        &self.contract_digest
    }
    #[must_use]
    pub fn task_id(&self) -> &str {
        &self.task_id
    }
    #[must_use]
    pub fn project_id(&self) -> &str {
        &self.project_id
    }
    #[must_use]
    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }
    #[must_use]
    pub fn verifier_pin(&self) -> &str {
        &self.verifier_pin
    }
    #[must_use]
    pub fn issuer_principal(&self) -> &str {
        &self.issuer_principal
    }
    #[must_use]
    pub fn issuer_incarnation(&self) -> &str {
        &self.issuer_incarnation
    }
    #[must_use]
    pub fn proposer_lineage(&self) -> &[String] {
        &self.proposer_lineage
    }
    #[must_use]
    pub fn executor_lineage(&self) -> &[String] {
        &self.executor_lineage
    }
    #[must_use]
    pub fn issued_generation(&self) -> u64 {
        self.issued_generation
    }
    #[must_use]
    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }
}

/// Only admission constructs this token. A digest-only binding cannot call
/// the work-item continuation. This is not a transferable/live effect lease.
pub struct AdmittedContract {
    binding: ContractBinding,
    authority: VerifiedAuthoritySnapshot,
}

impl AdmittedContract {
    #[must_use]
    pub fn binding(&self) -> &ContractBinding {
        &self.binding
    }

    #[must_use]
    pub fn authority(&self) -> &VerifiedAuthoritySnapshot {
        &self.authority
    }
}

fn qualify(
    binding: &ContractBinding,
    scope: &WorkItemScope,
    trust: Option<&AuthorityTrust>,
    proof: &AuthenticatedContractAuthority,
) -> Result<(), AuthorityRefusal> {
    let trust = trust.ok_or(AuthorityRefusal::Unavailable)?;
    let project = scope.project_id.as_deref().filter(|v| !v.is_empty());
    let subject = scope.subject_id.as_deref().filter(|v| !v.is_empty());
    let (Some(project), Some(subject)) = (project, subject) else {
        return Err(AuthorityRefusal::Unavailable);
    };
    if !proof.signature_verified
        || !proof.standing_verified
        || proof.issuer_principal.is_empty()
        || proof.issuer_incarnation.is_empty()
        || trust.issuer.is_empty()
        || trust.audience.is_empty()
        || trust.verifier_pin.is_empty()
        || proof.issuer != trust.issuer
        || proof.audience != trust.audience
        || proof.verifier_pin != trust.verifier_pin
        || proof.contract_digest != binding.digest()
    {
        return Err(AuthorityRefusal::IssuerUnverified);
    }
    if scope.task_id.is_empty()
        || proof.task_id != scope.task_id
        || proof.project_id != project
        || proof.subject_id != subject
    {
        return Err(AuthorityRefusal::SubjectMismatch);
    }
    // An adapter omission cannot turn the actual actor into an independent issuer.
    if proof.issuer_principal == subject || proof.issuer_incarnation == subject {
        return Err(AuthorityRefusal::IssuerNotIndependent);
    }
    // Both principal and incarnation must be independent of BOTH lineages.
    if proof.proposer_lineage.is_empty()
        || proof.executor_lineage.is_empty()
        || proof
            .proposer_lineage
            .iter()
            .chain(&proof.executor_lineage)
            .any(String::is_empty)
    {
        return Err(AuthorityRefusal::Unavailable);
    }
    if proof
        .proposer_lineage
        .iter()
        .chain(&proof.executor_lineage)
        .any(|id| id == &proof.issuer_principal || id == &proof.issuer_incarnation)
    {
        return Err(AuthorityRefusal::IssuerNotIndependent);
    }
    // Even an otherwise independent issuer must name the actual run executor.
    // Completeness of its transitive incarnation chain remains the adapter's duty.
    if !proof.executor_lineage.iter().any(|id| id == subject) {
        return Err(AuthorityRefusal::SubjectMismatch);
    }
    let generation = proof
        .current_generation
        .ok_or(AuthorityRefusal::Unavailable)?;
    if proof.revoked || proof.issued_generation != generation {
        return Err(AuthorityRefusal::Revoked);
    }
    Ok(())
}

/// The continuation (including construction of a model client) cannot run
/// before successful authority verification. Tests can make it panic to prove
/// refusal ordering without constructing or contacting a provider.
///
/// # Errors
/// Returns a typed authority refusal without invoking `continue_run`.
pub async fn admit_then<F, Fut, T>(
    binding: ContractBinding,
    scope: &WorkItemScope,
    provider: &dyn ContractAuthorityProvider,
    trust: Option<&AuthorityTrust>,
    continue_run: F,
) -> Result<T, AuthorityRefusal>
where
    F: FnOnce(AdmittedContract) -> Fut,
    Fut: Future<Output = T>,
{
    let proof = provider.authenticate(&binding, scope).await?;
    qualify(&binding, scope, trust, &proof)?;
    let Some(current_generation) = proof.current_generation else {
        return Err(AuthorityRefusal::Unavailable);
    };
    let authority = VerifiedAuthoritySnapshot {
        contract_digest: proof.contract_digest,
        task_id: proof.task_id,
        project_id: proof.project_id,
        subject_id: proof.subject_id,
        issuer: proof.issuer,
        audience: proof.audience,
        verifier_pin: proof.verifier_pin,
        issuer_principal: proof.issuer_principal,
        issuer_incarnation: proof.issuer_incarnation,
        proposer_lineage: proof.proposer_lineage,
        executor_lineage: proof.executor_lineage,
        issued_generation: proof.issued_generation,
        current_generation,
    };
    Ok(continue_run(AdmittedContract { binding, authority }).await)
}
