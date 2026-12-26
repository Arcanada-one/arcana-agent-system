//! Core dependency-seam behavioral contract tests.
//!
//! Covers production `SystemSeams` parity (`system_seams_default_parity`),
//! fail-closed environment lookup (`missing_env_key_returns_none_never_panics`),
//! and cross-crate `TestSeams` verification when `--features test-seams` is
//! explicitly enabled.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arcana_core::cost::{CostTracker, CostWindow};
use arcana_core::permission::interactive::{AutoFromEnv, InteractiveDirective};
use arcana_core::permission::{LayerDecision, PermissionLayer};
use arcana_core::seams::{
    os_value_to_utf8, EnvSeam, FsSeam, SeamError, SubprocessRequest, SubprocessTermination,
    SystemEnv, SystemFs, SystemSeams,
};
use arcana_execution_boundary::{CleanEnv, SAFE_SYSTEM_PATH};
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn system_seams_default_parity() {
    let seams = SystemSeams::new();

    // 1. Real OS monotonic + UTC clock parity.
    let t0 = seams.clock().now_instant();
    let utc = seams.clock().now_utc();
    assert!(utc.year() >= 2025, "system UTC clock year must be sane");
    let rfc3339 = seams
        .clock()
        .now_utc_rfc3339()
        .expect("system UTC clock formats RFC 3339");
    assert!(
        rfc3339.ends_with('Z') || rfc3339.contains('+'),
        "RFC 3339 timestamp must include offset: {rfc3339}"
    );
    seams.clock().sleep(Duration::from_millis(1)).await;
    assert!(seams.clock().now_instant() >= t0);

    // 2. CleanEnv / declared env parity (no ambient credential leakage).
    let sandbox_dir = TempDir::new().unwrap();
    let clean = CleanEnv::build(sandbox_dir.path(), SAFE_SYSTEM_PATH).expect("clean env builds");
    let clean_env_seam = SystemEnv::from_clean_env(clean.clone());
    assert_eq!(
        clean_env_seam.get("PATH").as_deref(),
        Some(SAFE_SYSTEM_PATH)
    );
    assert_eq!(clean_env_seam.get("TZ").as_deref(), Some("UTC"));
    assert_eq!(clean_env_seam.get("LANG").as_deref(), Some("C.UTF-8"));
    assert_eq!(clean_env_seam.get("ARCANA_MC_TOKEN"), None);

    // 3. Path-scoped filesystem seam parity (allows inside root, refuses escape).
    let work_dir = TempDir::new().unwrap();
    let scoped_fs = SystemFs::scoped(work_dir.path().to_path_buf());
    scoped_fs
        .write_bytes(Path::new("probe.txt"), b"seam-parity")
        .expect("write inside scoped root");
    assert_eq!(
        scoped_fs
            .read_to_string(Path::new("probe.txt"))
            .expect("read inside scoped root"),
        "seam-parity"
    );
    let meta = scoped_fs
        .metadata(Path::new("probe.txt"))
        .expect("metadata inside scoped root");
    assert!(meta.is_file);
    assert_eq!(meta.len, 11);
    let escaped = scoped_fs.read_bytes(Path::new("/etc/hosts"));
    assert!(
        matches!(escaped, Err(SeamError::PathOutsideScope { .. })),
        "scoped FsSeam must fail closed outside root: {escaped:?}"
    );

    // 4. Production SubprocessSeam delegates exclusively to execution-boundary.
    #[cfg(unix)]
    {
        let out = seams
            .subprocess()
            .run(
                SubprocessRequest {
                    program: Path::new("/usr/bin/env").to_path_buf(),
                    args: Vec::new(),
                    env: clean,
                    cwd: Some(work_dir.path().to_path_buf()),
                    timeout: Duration::from_secs(5),
                },
                CancellationToken::new(),
            )
            .await
            .expect("execution-boundary runs /usr/bin/env");
        assert!(out.success);
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.termination, SubprocessTermination::Exited);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("PATH={SAFE_SYSTEM_PATH}")),
            "expected CleanEnv PATH in subprocess output: {stdout}"
        );
        assert!(
            !stdout.contains("ARCANA_MC_TOKEN="),
            "CleanEnv must not leak ambient credentials"
        );
    }
}

#[test]
fn missing_env_key_returns_none_never_panics() {
    let process_env = SystemEnv::process();
    assert_eq!(
        process_env.get("ARCANA_NONEXISTENT_SEAM_KEY_9F8E7D6C"),
        None
    );
    assert_eq!(process_env.get(""), None);
    assert_eq!(process_env.get("INVALID=KEY"), None);
    assert_eq!(process_env.get("INVALID\0KEY"), None);

    let sandbox = TempDir::new().unwrap();
    let clean = CleanEnv::build(sandbox.path(), SAFE_SYSTEM_PATH).unwrap();
    let clean_env = SystemEnv::from_clean_env(clean);
    assert_eq!(clean_env.get("ARCANA_NONEXISTENT_SEAM_KEY_9F8E7D6C"), None);
    assert_eq!(clean_env.get(""), None);

    // Non-UTF8 OS value fails closed with None and never panics.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0xff, 0xfe, b'x']);
        assert_eq!(os_value_to_utf8(bad), None);
    }
    assert_eq!(
        os_value_to_utf8(OsString::from("valid-utf8")),
        Some("valid-utf8".to_owned())
    );
}

#[cfg(feature = "test-seams")]
#[tokio::test]
async fn deterministic_clock_and_env_seams_feature_enabled() {
    use arcana_core::permission::interactive::ENV_AUTO_DIRECTIVE;
    use arcana_core::seams::{ClockSeam, TestSeams};

    let started = std::time::Instant::now();
    let seams = TestSeams::new();
    seams.env.set(ENV_AUTO_DIRECTIVE, "allow");

    let layer = AutoFromEnv::from_env_seam(seams.env.as_ref());
    assert!(matches!(
        layer.evaluate("read", &json!({})).await,
        LayerDecision::Allow
    ));

    let tracker = Arc::new(CostTracker::new());
    let window = CostWindow::new(
        Arc::clone(&tracker),
        seams.clock.clone(),
        Duration::from_secs(60),
    );
    window.record_usd(0.25);
    assert_eq!(window.spent_micros_in_window(), 250_000);
    seams.clock.advance(Duration::from_secs(61));
    assert_eq!(window.spent_micros_in_window(), 0);

    seams.clock.sleep(Duration::from_secs(30)).await;
    assert_eq!(seams.clock.recorded_sleeps(), vec![Duration::from_secs(30)]);
    assert!(
        started.elapsed() < Duration::from_millis(50),
        "test-seams feature suite must complete in <50ms"
    );
}

#[tokio::test]
async fn cost_window_and_env_seam_work_via_trait_objects() {
    let seams = SystemSeams::new();
    let tracker = Arc::new(CostTracker::new());
    let window = CostWindow::new(tracker, seams.clock_arc(), Duration::from_secs(60));
    window.record_usd(0.10);
    assert_eq!(window.spent_micros_in_window(), 100_000);

    let sandbox = TempDir::new().unwrap();
    let clean = CleanEnv::build(sandbox.path(), SAFE_SYSTEM_PATH).unwrap();
    let clean_env = SystemEnv::from_clean_env(clean);
    let layer = AutoFromEnv::from_env_seam(&clean_env);
    assert_eq!(layer.directive(), InteractiveDirective::Ask);
    assert!(matches!(
        layer.evaluate("read", &json!({})).await,
        LayerDecision::Deny(_)
    ));
}
