//! Flagship offline behavioral contract test suite for `arcana-tools` seams.
//!
//! Exercises `BashTool` via an injected offline `SubprocessSeam` (zero `/bin/sh`
//! processes spawned) and checks `ToolSeams::system()` parity.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use arcana_core::permission::RuleLayer;
use arcana_core::tool::ToolError;
use arcana_tools::bash::BashTool;
use arcana_tools::seams::{
    SeamError, SubprocessOutput, SubprocessRequest, SubprocessSeam, SubprocessTermination,
    ToolSeams,
};
use async_trait::async_trait;
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[derive(Debug)]
struct FakeSubprocess {
    responses: Mutex<VecDeque<Result<SubprocessOutput, SeamError>>>,
    requests: Mutex<Vec<SubprocessRequest>>,
}

impl FakeSubprocess {
    fn new(responses: Vec<Result<SubprocessOutput, SeamError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<SubprocessRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl SubprocessSeam for FakeSubprocess {
    async fn run(
        &self,
        request: SubprocessRequest,
        _cancel: CancellationToken,
    ) -> Result<SubprocessOutput, SeamError> {
        self.requests.lock().unwrap().push(request);
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(SeamError::Subprocess("fake queue empty".to_owned())))
    }
}

#[tokio::test]
async fn bash_tool_offline_subprocess_seam_contract() {
    let work = TempDir::new().unwrap();
    let sandbox_home = work.path().join("sandbox-home");
    std::fs::create_dir_all(&sandbox_home).unwrap();

    let fake = Arc::new(FakeSubprocess::new(vec![
        Ok(SubprocessOutput {
            stdout: b"hello-from-seam\n".to_vec(),
            stderr: Vec::new(),
            exit_code: Some(0),
            success: true,
            termination: SubprocessTermination::Exited,
        }),
        Ok(SubprocessOutput {
            stdout: Vec::new(),
            stderr: b"permission denied\n".to_vec(),
            exit_code: Some(126),
            success: false,
            termination: SubprocessTermination::Exited,
        }),
        Ok(SubprocessOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
            exit_code: None,
            success: false,
            termination: SubprocessTermination::TimedOut,
        }),
        Ok(SubprocessOutput {
            stdout: Vec::new(),
            stderr: b"killed\n".to_vec(),
            exit_code: None,
            success: false,
            termination: SubprocessTermination::Signal(9),
        }),
    ]));

    let bash = BashTool::new()
        .in_directory(work.path())
        .with_home(&sandbox_home)
        .with_subprocess_seam(Arc::clone(&fake) as Arc<dyn SubprocessSeam>);
    let harness = common::Harness::new(bash);

    // 1. Success path.
    let ok = harness
        .execute(json!({"command": "echo hi", "timeout_seconds": 12}))
        .await
        .expect("ok subprocess");
    assert_eq!(ok.content, "hello-from-seam\n");
    assert_eq!(ok.metadata.as_ref().unwrap()["exit_code"], 0);

    // 2. Non-zero exit code path.
    let err_exit = harness
        .execute(json!({"command": "false"}))
        .await
        .expect_err("non-zero exit fails");
    assert!(
        err_exit.to_string().contains("exit 126: permission denied"),
        "unexpected error: {err_exit}"
    );

    // 3. Timeout path.
    let err_timeout = harness
        .execute(json!({"command": "sleep 99", "timeout_seconds": 7}))
        .await
        .expect_err("timeout fails");
    assert!(
        err_timeout.to_string().contains("timeout after 7s"),
        "unexpected timeout error: {err_timeout}"
    );

    // 4. Signal termination path.
    let err_sig = harness
        .execute(json!({"command": "kill -9 $$"}))
        .await
        .expect_err("signal fails");
    assert!(
        err_sig.to_string().contains("signal 9: killed"),
        "unexpected signal error: {err_sig}"
    );

    // Verify CleanEnv and /bin/sh -c invocation arguments captured offline.
    let recorded = fake.requests();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].program, std::path::Path::new("/bin/sh"));
    assert_eq!(
        recorded[0].args,
        vec![
            std::ffi::OsString::from("-c"),
            std::ffi::OsString::from("echo hi")
        ]
    );
    assert_eq!(recorded[0].timeout, std::time::Duration::from_secs(12));
    assert!(recorded[0].env.vars().any(|(k, _)| k == "PATH"));
    assert!(recorded[0].env.vars().all(|(k, _)| k != "ARCANA_MC_TOKEN"));
}

#[tokio::test]
async fn bash_tool_rule_denial_short_circuits_before_subprocess_seam() {
    let work = TempDir::new().unwrap();
    let fake = Arc::new(FakeSubprocess::new(Vec::new()));
    let rules_file = work.path().join("permissions.toml");
    std::fs::write(
        &rules_file,
        "schema_version = 1\n\n[tool.bash]\ndeny_commands = [\"^rm -rf\"]\n",
    )
    .unwrap();
    let rule_layer = Arc::new(RuleLayer::load(None, Some(&rules_file)).unwrap());
    let bash = BashTool::with_rules(rule_layer)
        .in_directory(work.path())
        .with_subprocess_seam(Arc::clone(&fake) as Arc<dyn SubprocessSeam>);
    let harness = common::Harness::new(bash);

    let err = harness
        .execute(json!({"command": "rm -rf /tmp/fake"}))
        .await
        .expect_err("denied command must fail");
    assert!(
        matches!(err, ToolError::PermissionDenied(_)),
        "expected PermissionDenied, got: {err:?}"
    );
    assert!(
        fake.requests().is_empty(),
        "denied command must never reach SubprocessSeam"
    );
}

#[test]
fn tool_seams_system_bundle_constructs_cleanly() {
    let seams = ToolSeams::system();
    assert!(seams.clock().now_utc().year() >= 2025);
    assert_eq!(seams.env().get("ARCANA_NONEXISTENT_TOOL_SEAM_KEY"), None);
}
