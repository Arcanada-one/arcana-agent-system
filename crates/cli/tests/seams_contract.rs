//! Flagship offline behavioral contract test suite for `arcana-cli` seams.
//!
//! Covers default release feature exclusion (`test_seams_not_enabled_in_default_release_build`)
//! and offline CLI seam helpers (`format_receipt_timestamp`, `resolve_auto_directive`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use arcana_cli::seams::{
    format_receipt_timestamp, resolve_auto_directive, CliSeams, ClockSeam, EnvSeam,
    TEST_SEAMS_FEATURE_ENABLED,
};
use arcana_core::permission::interactive::{InteractiveDirective, ENV_AUTO_DIRECTIVE};
use async_trait::async_trait;
use time::OffsetDateTime;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

#[test]
fn test_seams_not_enabled_in_default_release_build() {
    // 1. Under default features (normal `cargo test --workspace` and release
    //    `cargo build --release`), the `test-seams` feature must be OFF in
    //    every workspace crate so fakes never reach the shipped binary.
    #[cfg(not(feature = "test-seams"))]
    {
        const {
            assert!(
                !TEST_SEAMS_FEATURE_ENABLED,
                "arcana-cli default build must not enable test-seams"
            );
            assert!(
                !arcana_core::seams::TEST_SEAMS_FEATURE_ENABLED,
                "arcana-core default build must not enable test-seams"
            );
            assert!(
                !arcana_tools::seams::TEST_SEAMS_FEATURE_ENABLED,
                "arcana-tools default build must not enable test-seams"
            );
            assert!(
                !arcana_connectors::seams::TEST_SEAMS_FEATURE_ENABLED,
                "arcana-connectors default build must not enable test-seams"
            );
        }
    }
    #[cfg(feature = "test-seams")]
    {
        const {
            assert!(
                TEST_SEAMS_FEATURE_ENABLED,
                "opt-in test-seams feature flag must report enabled"
            );
        }
    }

    // 2. Inspect every crate Cargo.toml to prove `default` excludes `test-seams`
    //    and no `[dependencies]` entry pulls `test-seams` into the default binary.
    let root = repo_root();
    for rel in [
        "crates/cli/Cargo.toml",
        "crates/core/Cargo.toml",
        "crates/tools/Cargo.toml",
        "crates/connectors/Cargo.toml",
    ] {
        let raw = std::fs::read_to_string(root.join(rel)).expect("read Cargo.toml");
        let mut section = "";
        let mut saw_test_seams_feature = false;
        let mut in_default_array = false;
        for line in raw.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed;
                in_default_array = false;
                continue;
            }
            if section == "[features]" {
                if trimmed.starts_with("test-seams") {
                    saw_test_seams_feature = true;
                }
                if trimmed.starts_with("default") {
                    assert!(
                        !trimmed.contains("test-seams"),
                        "{rel} default features must exclude `test-seams`: {trimmed}"
                    );
                    if trimmed.contains('[') && !trimmed.contains(']') {
                        in_default_array = true;
                    }
                } else if in_default_array {
                    assert!(
                        !trimmed.contains("test-seams"),
                        "{rel} default features array must exclude `test-seams`: {trimmed}"
                    );
                    if trimmed.contains(']') {
                        in_default_array = false;
                    }
                }
            }
            if section == "[dependencies]" {
                assert!(
                    !trimmed.contains("test-seams"),
                    "{rel} [dependencies] must not enable `test-seams`: {trimmed}"
                );
            }
        }
        assert!(
            saw_test_seams_feature,
            "{rel} must declare opt-in `test-seams` feature"
        );
    }

    // 3. Verify `TestSeams` in crates/core/src/seams.rs is gated behind
    //    `#[cfg(any(test, feature = "test-seams"))]`.
    let core_seams =
        std::fs::read_to_string(root.join("crates/core/src/seams.rs")).expect("read core seams");
    assert!(
        core_seams.contains("#[cfg(any(test, feature = \"test-seams\"))]"),
        "TestSeams must be gated behind #[cfg(any(test, feature = \"test-seams\"))]"
    );
}

#[derive(Debug)]
struct FixedClock(OffsetDateTime);

#[async_trait]
impl ClockSeam for FixedClock {
    fn now_instant(&self) -> tokio::time::Instant {
        tokio::time::Instant::now()
    }

    fn now_utc(&self) -> OffsetDateTime {
        self.0
    }

    async fn sleep(&self, _duration: Duration) {}
}

#[derive(Debug, Default)]
struct MapEnv(BTreeMap<String, String>);

impl EnvSeam for MapEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }
}

#[test]
fn cli_seams_format_timestamp_and_resolve_directive_offline() {
    let fixed = OffsetDateTime::from_unix_timestamp(1_798_281_600).unwrap(); // 2026-12-26T10:40:00Z
    let clock = FixedClock(fixed);
    assert_eq!(
        format_receipt_timestamp(&clock).expect("format RFC 3339"),
        "2026-12-26T10:40:00Z"
    );

    let mut env = MapEnv::default();
    assert_eq!(resolve_auto_directive(&env), InteractiveDirective::Ask);

    env.0
        .insert(ENV_AUTO_DIRECTIVE.to_owned(), "allow".to_owned());
    assert_eq!(resolve_auto_directive(&env), InteractiveDirective::Allow);

    env.0
        .insert(ENV_AUTO_DIRECTIVE.to_owned(), "DENY".to_owned());
    assert_eq!(resolve_auto_directive(&env), InteractiveDirective::Deny);

    env.0
        .insert(ENV_AUTO_DIRECTIVE.to_owned(), "unexpected".to_owned());
    assert_eq!(resolve_auto_directive(&env), InteractiveDirective::Ask);

    // Production CliSeams::system() formats a real RFC 3339 UTC timestamp.
    let system = CliSeams::system();
    let live_ts = format_receipt_timestamp(system.clock()).expect("system clock RFC 3339");
    assert!(live_ts.ends_with('Z') || live_ts.contains('+'));
}
