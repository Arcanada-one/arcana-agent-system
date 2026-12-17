#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const COMMIT: &str = "930510704117aaaabbbbccccddddeeeeffff0000";
const TEXT: &str = "final answer\n";
const WORKSPACE: &str = "/srv/secret-host-path/workspace";

thread_local! {
    /// Fail the n-th file write of this thread's next export (1-based).
    static FAIL_WRITE_AT: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Called by `write_new` under test: true when this write is the injected failure.
pub(super) fn fail_write_now() -> bool {
    FAIL_WRITE_AT.with(|at| match at.get() {
        Some(1) => {
            at.set(None);
            true
        }
        Some(n) => {
            at.set(Some(n - 1));
            false
        }
        None => false,
    })
}

fn build() -> Build<'static> {
    Build {
        commit: COMMIT,
        dirty: false,
    }
}

fn index(text: Option<&str>) -> Value {
    let artifact = text.map(|t| {
        json!({"path": "final-output.txt", "sha256": format!("sha256:{}", hex(&Sha256::digest(t.as_bytes()))), "bytes": t.len()})
    });
    json!({
        "format_version": 3,
        "capture_id": "capture-0011223344556677-abcdef-0",
        "identity_scope": "local_capture",
        "capture_complete": true,
        "task_acceptance": "not_assessed",
        "task_id": "task-1",
        "contract_digest": "sha256:00ff",
        "measured_at": "2026-12-17T13:08:03.164768719Z",
        "produced_by": "arcana 0.2.0 (9305107)",
        "workspace": WORKSPACE,
        "native_outcome": {"completed": true, "reason": "Completed", "turns": 5, "compactions": 0, "detail": null},
        "authority": {
            "task_id": "task-1", "project_id": "project-1", "subject_id": "incarnation:aras:executor:test-1",
            "contract_digest": "sha256:00ff", "issuer": "https://issuer.invalid", "audience": "urn:test",
            "verifier_pin": "pin", "issued_generation": 1, "current_generation": 1
        },
        "delivery_refusal": null,
        "final_output": {"state": if text.is_some() { "present" } else { "absent" }, "artifact": artifact},
        "audit": {"path": "audit.jsonl", "sha256": "sha256:00", "bytes": 0, "from_byte": 0, "origin": "capture_owned_directory"}
    })
}

struct Fixture {
    _root: tempfile::TempDir,
    args: ExportArgs,
}

fn fixture(index: &Value, text: Option<&str>) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let capture = root.path().join("capture");
    fs::create_dir(&capture).unwrap();
    fs::write(
        capture.join("capture-index.json"),
        serde_json::to_vec(index).unwrap(),
    )
    .unwrap();
    if let Some(text) = text {
        fs::write(capture.join("final-output.txt"), text).unwrap();
    }
    let args = ExportArgs {
        capture_dir: capture,
        evidence_dir: root.path().join("evidence"),
        view_scope: "scope:test".to_owned(),
        stream_epoch: "epoch-1".to_owned(),
        environment: "test-env".to_owned(),
        retention_policy_ref: "retention:test".to_owned(),
    };
    Fixture { _root: root, args }
}

fn present() -> Fixture {
    fixture(&index(Some(TEXT)), Some(TEXT))
}

fn read(fx: &Fixture, file: &str) -> Value {
    serde_json::from_slice(&fs::read(fx.args.evidence_dir.join(file)).unwrap()).unwrap()
}

#[test]
fn writes_run_attempt_artifact_and_sums() {
    let fx = present();
    let summary = export(&fx.args, build()).unwrap();
    let names: Vec<_> = summary.files.iter().map(|(f, _)| f.as_str()).collect();
    assert_eq!(names, [RUN_FILE, ATTEMPT_FILE, ARTIFACT_FILE]);
    let sums = fs::read_to_string(fx.args.evidence_dir.join(SUMS_FILE)).unwrap();
    for (file, digest) in &summary.files {
        let bytes = fs::read(fx.args.evidence_dir.join(file)).unwrap();
        assert_eq!(&hex(&Sha256::digest(&bytes)), digest);
        assert!(sums.contains(&format!("{digest}  {file}\n")));
    }
    let run = read(&fx, RUN_FILE);
    assert_eq!(run["record_type"], "run");
    assert_eq!(run["data"]["connection"], "disconnected");
    assert_eq!(run["data"]["freshness"]["state"], "stale");
    assert_eq!(run["data"]["current_cursor"], "0");
    assert_eq!(run["data"]["environment"], "test-env");
    assert_eq!(run["data"]["source_pins"][0]["commit"], COMMIT);
    assert_eq!(run["data"]["budgets"]["max_attempts"], "1");
    assert_eq!(run["view_context"]["authorized_view_scope"], "scope:test");
    assert_eq!(run["view_context"]["stream_epoch"], "epoch-1");
    assert_eq!(run["producer"]["build"]["commit"], COMMIT);
    let attempt = read(&fx, ATTEMPT_FILE);
    assert_eq!(attempt["data"]["started_at"], Value::Null);
    assert_eq!(attempt["data"]["ordinal"], "1");
    assert_eq!(attempt["data"]["native_state"]["value"], "completed");
    let artifact = read(&fx, ARTIFACT_FILE);
    let digest = hex(&Sha256::digest(TEXT.as_bytes()));
    assert_eq!(artifact["data"]["digests"][0]["value"], digest.as_str());
    assert_eq!(artifact["data"]["byte_size"], TEXT.len().to_string());
    assert_eq!(attempt["data"]["outputs"][0], artifact["data"]["artifact"]);
    for record in [&run, &attempt, &artifact] {
        assert_eq!(record["data"]["acceptance"]["verdict"], "NOT_MEASURED");
        assert_eq!(record["observed_at"], "2026-12-17T13:08:03.164768719Z");
    }
}

#[test]
fn same_capture_exports_identical_bytes() {
    let first = present();
    let second = present();
    let a = export(&first.args, build()).unwrap();
    let b = export(&second.args, build()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn never_emits_the_workspace_path() {
    let fx = present();
    export(&fx.args, build()).unwrap();
    for file in [RUN_FILE, ATTEMPT_FILE, ARTIFACT_FILE, SUMS_FILE] {
        let text = fs::read_to_string(fx.args.evidence_dir.join(file)).unwrap();
        assert!(!text.contains(WORKSPACE), "{file} leaks the workspace path");
    }
}

#[test]
fn absent_output_writes_no_artifact() {
    let fx = fixture(&index(None), None);
    let summary = export(&fx.args, build()).unwrap();
    assert_eq!(summary.files.len(), 2);
    assert!(!fx.args.evidence_dir.join(ARTIFACT_FILE).exists());
    assert_eq!(read(&fx, ATTEMPT_FILE)["data"]["outputs"], json!([]));
}

#[test]
fn refuses_dirty_or_short_build() {
    let fx = present();
    for bad in [
        Build {
            commit: COMMIT,
            dirty: true,
        },
        Build {
            commit: "9305107",
            dirty: false,
        },
        Build {
            commit: &COMMIT.to_uppercase(),
            dirty: false,
        },
    ] {
        assert_eq!(export(&fx.args, bad), Err(ExportError::BuildUnverifiable));
    }
    assert!(!fx.args.evidence_dir.exists());
}

#[test]
fn refuses_invalid_flags() {
    for (flag, value) in [
        ("view-scope", ""),
        ("stream-epoch", "-1"),
        ("environment", "a b"),
        ("retention-policy-ref", "x?y"),
    ] {
        let mut fx = present();
        match flag {
            "view-scope" => fx.args.view_scope = value.to_owned(),
            "stream-epoch" => fx.args.stream_epoch = value.to_owned(),
            "environment" => fx.args.environment = value.to_owned(),
            _ => fx.args.retention_policy_ref = value.to_owned(),
        }
        assert_eq!(
            export(&fx.args, build()),
            Err(ExportError::FlagInvalid(flag))
        );
    }
}

#[test]
fn refuses_wrong_format_incomplete_or_unbound_capture() {
    let mut v2 = index(Some(TEXT));
    v2["format_version"] = json!(2);
    let mut incomplete = index(Some(TEXT));
    incomplete["capture_complete"] = json!(false);
    let mut no_authority = index(Some(TEXT));
    no_authority["authority"] = Value::Null;
    let mut other_task = index(Some(TEXT));
    other_task["authority"]["task_id"] = json!("task-2");
    let codes: Vec<_> = [v2, incomplete, no_authority, other_task]
        .iter()
        .map(|i| {
            export(&fixture(i, Some(TEXT)).args, build())
                .unwrap_err()
                .code()
        })
        .collect();
    assert_eq!(
        codes,
        [
            "CAPTURE_FORMAT_UNSUPPORTED",
            "CAPTURE_INCOMPLETE",
            "CAPTURE_AUTHORITY_MISSING",
            "CAPTURE_FORMAT_UNSUPPORTED"
        ]
    );
}

#[test]
fn refuses_tampered_final_output() {
    let fx = fixture(&index(Some(TEXT)), Some("final answeR\n"));
    assert_eq!(
        export(&fx.args, build()),
        Err(ExportError::FinalOutputMismatch)
    );
    assert!(!fx.args.evidence_dir.exists());
}

#[test]
fn refuses_an_oversized_frame() {
    let at_limit = json!("x".repeat(MAX_FRAME_BYTES - 2));
    assert_eq!(frame(RUN_FILE, &at_limit).unwrap().len(), MAX_FRAME_BYTES);
    let over = json!("x".repeat(MAX_FRAME_BYTES - 1));
    assert_eq!(
        frame(RUN_FILE, &over),
        Err(ExportError::FrameTooLarge(RUN_FILE, MAX_FRAME_BYTES + 1))
    );
}

#[test]
fn never_overwrites_an_existing_file() {
    let fx = present();
    fs::create_dir_all(&fx.args.evidence_dir).unwrap();
    fs::write(fx.args.evidence_dir.join(ATTEMPT_FILE), "keep").unwrap();
    assert_eq!(
        export(&fx.args, build()),
        Err(ExportError::EvidenceDirOccupied(ATTEMPT_FILE.to_owned()))
    );
    assert_eq!(
        fs::read_to_string(fx.args.evidence_dir.join(ATTEMPT_FILE)).unwrap(),
        "keep"
    );
    assert!(!fx.args.evidence_dir.join(RUN_FILE).exists());
}

#[test]
fn a_delivery_refusal_is_the_native_state() {
    for (text, state, code, files) in [
        (Some(""), "empty", "FINAL_OUTPUT_BLANK", 3),
        (Some(" \n"), "whitespace", "FINAL_OUTPUT_BLANK", 3),
        (None, "absent", "FINAL_OUTPUT_MISSING", 2),
    ] {
        let mut i = index(text);
        i["final_output"]["state"] = json!(state);
        i["delivery_refusal"] = json!(code);
        let fx = fixture(&i, text);
        assert_eq!(export(&fx.args, build()).unwrap().files.len(), files);
        for file in [RUN_FILE, ATTEMPT_FILE] {
            let native = &read(&fx, file)["data"]["native_state"];
            assert_eq!(native["value"], "delivery_refused", "{state} {file}");
            assert_eq!(native["reason"], code);
        }
        if let Some(text) = text {
            assert_eq!(
                read(&fx, ARTIFACT_FILE)["data"]["byte_size"],
                text.len().to_string()
            );
        }
    }
}

#[test]
fn refuses_unknown_delivery_refusal_shape() {
    let mut i = index(Some(TEXT));
    i["delivery_refusal"] = json!(7);
    assert_eq!(
        export(&fixture(&i, Some(TEXT)).args, build())
            .unwrap_err()
            .code(),
        "CAPTURE_FORMAT_UNSUPPORTED"
    );
}

#[test]
fn refuses_an_audit_that_cannot_prove_exact_attempt_coverage() {
    let mut other = index(Some(TEXT));
    other["audit"]["origin"] = json!("shared_log_slice");
    let mut offset = index(Some(TEXT));
    offset["audit"]["from_byte"] = json!(512);
    let mut missing = index(Some(TEXT));
    missing["audit"] = Value::Null;
    for i in [other, offset, missing] {
        let fx = fixture(&i, Some(TEXT));
        assert_eq!(
            export(&fx.args, build()).unwrap_err().code(),
            "CAPTURE_FORMAT_UNSUPPORTED"
        );
        assert!(!fx.args.evidence_dir.exists());
    }
}

fn siblings(fx: &Fixture) -> Vec<String> {
    let parent = fx.args.evidence_dir.parent().unwrap();
    let mut names: Vec<String> = fs::read_dir(parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_failed_write_leaves_no_partial_directory() {
    for at in 1..=4 {
        let fx = present();
        let before = siblings(&fx);
        FAIL_WRITE_AT.with(|f| f.set(Some(at)));
        let error = export(&fx.args, build()).unwrap_err();
        FAIL_WRITE_AT.with(|f| f.set(None));
        assert_eq!(error.code(), "EVIDENCE_WRITE_FAILED", "write {at}");
        assert!(!fx.args.evidence_dir.exists(), "write {at}");
        assert_eq!(siblings(&fx), before, "staging left after write {at}");
        assert!(export(&fx.args, build()).is_ok(), "retry after write {at}");
    }
}

#[test]
fn exports_into_an_existing_empty_directory() {
    let fx = present();
    fs::create_dir_all(&fx.args.evidence_dir).unwrap();
    let before = siblings(&fx);
    assert!(export(&fx.args, build()).is_ok());
    assert!(fx.args.evidence_dir.join(SUMS_FILE).exists());
    assert_eq!(siblings(&fx), before);
}

#[test]
fn refuses_a_directory_holding_a_foreign_file() {
    let fx = present();
    fs::create_dir_all(&fx.args.evidence_dir).unwrap();
    fs::write(fx.args.evidence_dir.join("notes.txt"), "keep").unwrap();
    assert_eq!(
        export(&fx.args, build()),
        Err(ExportError::EvidenceDirOccupied("notes.txt".to_owned()))
    );
    assert_eq!(
        fs::read_to_string(fx.args.evidence_dir.join("notes.txt")).unwrap(),
        "keep"
    );
    assert!(!fx.args.evidence_dir.join(RUN_FILE).exists());
}

#[test]
fn refuses_a_free_text_reason() {
    for reason in [
        "failed reading /home/dev/secret/file",
        "/home/dev/secret",
        "home/dev/secret",
        "",
        "Completed ",
    ] {
        let mut i = index(Some(TEXT));
        i["native_outcome"]["reason"] = json!(reason);
        let fx = fixture(&i, Some(TEXT));
        assert_eq!(
            export(&fx.args, build()).unwrap_err().code(),
            "CAPTURE_FORMAT_UNSUPPORTED",
            "{reason:?}"
        );
        assert!(!fx.args.evidence_dir.exists());
    }
    for reason in ["MaxTurns", "ClaimedButAbsent", "NoAction"] {
        let mut i = index(Some(TEXT));
        i["native_outcome"]["reason"] = json!(reason);
        let fx = fixture(&i, Some(TEXT));
        assert!(export(&fx.args, build()).is_ok(), "{reason}");
    }
}

#[test]
fn refuses_a_measured_at_the_decoder_would_refuse() {
    for at in [
        "yesterday",
        "2026-12-17",
        "2026-12-17 13:08:03Z",
        "2026-12-17T13:08:03",
        "2026-12-17T13:08:03+00:00",
        "2026-12-17t13:08:03z",
        "2026-13-17T13:08:03Z",
    ] {
        let mut i = index(Some(TEXT));
        i["measured_at"] = json!(at);
        let fx = fixture(&i, Some(TEXT));
        assert_eq!(
            export(&fx.args, build()).unwrap_err().code(),
            "CAPTURE_FORMAT_UNSUPPORTED",
            "{at}"
        );
        assert!(!fx.args.evidence_dir.exists());
    }
    let mut i = index(Some(TEXT));
    i["measured_at"] = json!("2026-12-17T13:08:03Z");
    assert!(export(&fixture(&i, Some(TEXT)).args, build()).is_ok());
}
