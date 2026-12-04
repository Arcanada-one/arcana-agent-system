//! This exact regression also compiles against the original PR299 capture.
//! Its failure there measures the absent pre-execution audit sink, without
//! depending on any of the new audit-selection or retention APIs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use tempfile::TempDir;

#[test]
fn prepare_reserves_measured_empty_audit_before_execution() {
    let work = TempDir::new().unwrap();
    let evidence = TempDir::new().unwrap();
    let capture = Capture::prepare(evidence.path(), work.path()).unwrap();
    let path = capture.directory.join("audit").join("audit.log");
    let metadata = fs::symlink_metadata(&path);
    assert!(
        metadata
            .as_ref()
            .is_ok_and(|value| value.is_file() && !value.file_type().is_symlink()),
        "CAPTURE_AUDIT_PREEXECUTION_LOG_MISSING: prepare must reserve a regular audit file before any run"
    );
    assert_eq!(
        metadata.unwrap().len(),
        0,
        "CAPTURE_AUDIT_PREEXECUTION_LOG_NOT_EMPTY"
    );
    assert_eq!(fs::read(path).unwrap(), [] as [u8; 0]);
    assert!(!capture.directory.join("capture-index.json").exists());
}
