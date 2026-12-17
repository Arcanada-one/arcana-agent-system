//! Read-only check of the task-run authority configuration on this host.
//!
//! `arcana authority-config` finds the file the way the composition root will
//! ([`arcana_connectors::task_run_authority_config::locate`]), loads it and the
//! instrument it names under the credential-file policy, and prints one JSON
//! observation. It makes no network call and no verify call. `arcana run
//! --work-item` loads the same file the same way: when it loads, the run asks
//! the verification route named here; when it is refused, the run refuses with
//! `CONTRACT_AUTHORITY_UNAVAILABLE`. A host operator runs it to learn which of
//! the two a run on this host will meet, without a task.
//!
//! The observation never carries the instrument or a parser message. On
//! success it names the verify endpoint and the public trust values (issuer,
//! audience, verifier pin), so they can be compared with the published ones.

use arcana_connectors::task_run_authority_config::{self, TaskRunAuthorityLoadError};
use serde_json::{json, Value};
use std::path::Path;

const SCHEMA: &str = "TaskRunAuthorityConfigObservation/v1";

/// Locate, load and print. Exit 0 when the configuration loads, 1 when it is
/// refused (a missing file included).
#[must_use]
pub fn run() -> i32 {
    let (observation, code) = observe(&task_run_authority_config::locate());
    println!("{observation}");
    code
}

/// The observation for one path, and the exit code that goes with it.
#[must_use]
pub fn observe(path: &Path) -> (Value, i32) {
    let base = json!({
        "schema": SCHEMA,
        "path": path.to_string_lossy(),
        "verify_call": "not_made",
    });
    let mut observation = base;
    let extra = match task_run_authority_config::load(path) {
        Ok(setup) => json!({
            "state": "loaded",
            "work_item_authority": "verification_route",
            "endpoint": setup.client.endpoint().as_str(),
            "issuer": setup.trust.issuer,
            "audience": setup.trust.audience,
            "verifier_pin": setup.trust.verifier_pin,
        }),
        Err(error) => json!({
            "state": "refused",
            "work_item_authority": "unavailable",
            "code": error.code(),
            "file_code": file_code(&error),
        }),
    };
    let exit = i32::from(extra["state"] != "loaded");
    if let (Some(target), Some(source)) = (observation.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    (observation, exit)
}

/// The credential-file reason, when the refusal came from one of the files.
fn file_code(error: &TaskRunAuthorityLoadError) -> Option<&'static str> {
    match error {
        TaskRunAuthorityLoadError::ConfigFile(inner)
        | TaskRunAuthorityLoadError::InstrumentFile(inner) => Some(inner.code()),
        _ => None,
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const INSTRUMENT: &str = "stub-instrument-not-a-real-token";

    fn write(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn config(dir: &Path, instrument_mode: u32) -> std::path::PathBuf {
        let instrument = dir.join("instrument.jwt");
        write(&instrument, INSTRUMENT, instrument_mode);
        let config = dir.join("aras-task-run-authority.json");
        let body = json!({
            "root": "https://auth.example",
            "issuer": "https://auth.example",
            "audience": "urn:example:task-run-authority",
            "verifier_pin": "stub-pin",
            "subject_id": "incarnation:example:executor:host-1",
            "instrument_file": instrument,
        });
        write(&config, &body.to_string(), 0o600);
        config
    }

    #[test]
    fn a_ready_file_is_reported_loaded_without_the_instrument_or_subject() {
        let dir = tempfile::tempdir().unwrap();
        let (observation, exit) = observe(&config(dir.path(), 0o600));
        assert_eq!(exit, 0);
        assert_eq!(observation["schema"], SCHEMA);
        assert_eq!(observation["state"], "loaded");
        assert_eq!(
            observation["endpoint"],
            "https://auth.example/api/v1/task-run/authority/verify"
        );
        assert_eq!(observation["issuer"], "https://auth.example");
        assert_eq!(observation["audience"], "urn:example:task-run-authority");
        assert_eq!(observation["verifier_pin"], "stub-pin");
        assert_eq!(observation["verify_call"], "not_made");
        assert_eq!(observation["work_item_authority"], "verification_route");
        let printed = observation.to_string();
        assert!(!printed.contains(INSTRUMENT));
        assert!(!printed.contains("incarnation:example"));
    }

    #[test]
    fn a_missing_file_is_refused_with_the_file_reason() {
        let dir = tempfile::tempdir().unwrap();
        let (observation, exit) = observe(&dir.path().join("absent.json"));
        assert_eq!(exit, 1);
        assert_eq!(observation["state"], "refused");
        assert_eq!(observation["code"], "TASK_RUN_AUTHORITY_CONFIG_FILE");
        assert_eq!(observation["file_code"], "CREDENTIAL_FILE_MISSING");
        assert_eq!(observation["work_item_authority"], "unavailable");
        assert!(observation.get("issuer").is_none());
    }

    #[test]
    fn an_exposed_instrument_is_refused_and_never_printed() {
        let dir = tempfile::tempdir().unwrap();
        let (observation, exit) = observe(&config(dir.path(), 0o644));
        assert_eq!(exit, 1);
        assert_eq!(observation["code"], "TASK_RUN_AUTHORITY_INSTRUMENT_FILE");
        assert_eq!(
            observation["file_code"],
            "CREDENTIAL_FILE_UNSAFE_PERMISSIONS"
        );
        assert!(!observation.to_string().contains(INSTRUMENT));
    }

    #[test]
    fn a_malformed_file_has_no_file_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aras-task-run-authority.json");
        write(&path, "{\"root\": 1}", 0o600);
        let (observation, exit) = observe(&path);
        assert_eq!(exit, 1);
        assert_eq!(observation["code"], "TASK_RUN_AUTHORITY_CONFIG_MALFORMED");
        assert!(observation["file_code"].is_null());
    }
}
