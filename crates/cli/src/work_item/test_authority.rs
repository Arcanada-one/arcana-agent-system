//! Test-only route to a `VerifiedAuthoritySnapshot`.
//!
//! The snapshot has private fields on purpose: only `admit_then` builds one.
//! Capture tests obtain it the same way, through a fixture provider and trust
//! that pass every qualification check, rather than through a constructor
//! that would let production code forge an admission.

use arcana_core::contract::ContractBinding;
use arcana_core::contract_authority::{
    admit_then, AuthenticatedContractAuthority, AuthorityRefusal, AuthorityTrust,
    ContractAuthorityProvider, VerifiedAuthoritySnapshot, WorkItemScope,
};
use async_trait::async_trait;

pub(crate) const PROJECT: &str = "fixture-project";
pub(crate) const SUBJECT: &str = "fixture-executor";
pub(crate) const ISSUER: &str = "fixture-issuer";
pub(crate) const AUDIENCE: &str = "fixture-task-run";
pub(crate) const PIN: &str = "fixture-verifier-v1";
pub(crate) const GENERATION: u64 = 7;

struct Provider;

#[async_trait]
impl ContractAuthorityProvider for Provider {
    async fn authenticate(
        &self,
        binding: &ContractBinding,
        scope: &WorkItemScope,
    ) -> Result<AuthenticatedContractAuthority, AuthorityRefusal> {
        Ok(AuthenticatedContractAuthority {
            contract_digest: binding.digest().to_owned(),
            task_id: scope.task_id.clone(),
            project_id: PROJECT.into(),
            subject_id: SUBJECT.into(),
            issuer: ISSUER.into(),
            audience: AUDIENCE.into(),
            verifier_pin: PIN.into(),
            issuer_principal: "fixture-principal".into(),
            issuer_incarnation: "fixture-incarnation".into(),
            proposer_lineage: vec!["fixture-proposer".into()],
            executor_lineage: vec![SUBJECT.into()],
            signature_verified: true,
            standing_verified: true,
            issued_generation: GENERATION,
            current_generation: Some(GENERATION),
            revoked: false,
        })
    }
}

/// The snapshot an admitted run of `task` under `binding` carries.
///
/// Runs on its own thread and runtime so sync tests and `#[tokio::test]`
/// bodies can both call it.
pub(crate) fn admitted_snapshot(
    binding: &ContractBinding,
    task: &str,
) -> VerifiedAuthoritySnapshot {
    let binding = binding.clone();
    let scope = WorkItemScope {
        task_id: task.to_owned(),
        project_id: Some(PROJECT.into()),
        subject_id: Some(SUBJECT.into()),
    };
    std::thread::spawn(move || {
        let trust = AuthorityTrust {
            issuer: ISSUER.into(),
            audience: AUDIENCE.into(),
            verifier_pin: PIN.into(),
        };
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("test runtime")
            .block_on(admit_then(
                binding,
                &scope,
                &Provider,
                Some(&trust),
                |admitted| async move { admitted.authority().clone() },
            ))
            .expect("the fixture authority qualifies")
    })
    .join()
    .expect("snapshot thread")
}
