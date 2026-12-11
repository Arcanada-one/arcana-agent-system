//! The strict member-only route and the hardened legacy route, end to end
//! through `verify_with`. Synthetic contracts only: every allow-list here is a
//! test value, not a policy derived from an admitted native source.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use arcana_core::contract::{
    digest_of, verify, verify_with, AllowlistSource, CanonicalBlock, ContractBinding,
    ContractDocument, ContractRefusal, ContractTools, PolicyBinding, ReaderMode, ReaderRoute,
    STRICT_PROFILE,
};
use base64::Engine as _;
use serde_json::{json, Value};

const STRICT: ReaderMode<'static> = ReaderMode::Strict {
    profile: STRICT_PROFILE,
};

const RW_BODY: &str =
    r#"{"other":0,"tools":{"allow":["read","write"],"profile":"arcanada-kc2-tools/v1"}}"#;
const MANIFEST: &str = r#"{"revisions":[]}"#;

fn b64_document(bytes: &str) -> ContractDocument {
    ContractDocument {
        digest: digest_of(bytes.as_bytes()),
        canonical: Some(CanonicalBlock {
            bytes_b64: Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
            ..CanonicalBlock::default()
        }),
        ..ContractDocument::default()
    }
}

fn strict(doc: &ContractDocument) -> Result<ContractBinding, ContractRefusal> {
    verify_with(&doc.digest.clone(), doc, STRICT)
}

fn code(result: Result<ContractBinding, ContractRefusal>) -> &'static str {
    result.expect_err("expected a refusal").code()
}

fn rw_marker(allow: &[&str]) -> ContractTools {
    ContractTools {
        allow: allow.iter().map(|t| (*t).to_owned()).collect(),
        profile: Some(STRICT_PROFILE.to_owned()),
        ..ContractTools::default()
    }
}

#[test]
fn strict_binds_a_body_and_manifest_preimage_and_takes_allow_from_the_bytes() {
    let doc = b64_document(&format!("{RW_BODY}{MANIFEST}"));
    let binding = strict(&doc).expect("binds");
    assert_eq!(binding.reader_route(), ReaderRoute::Strict);
    assert_eq!(binding.profile(), Some(STRICT_PROFILE));
    assert_eq!(binding.allowlist_source(), AllowlistSource::Contract);
    assert_eq!(
        binding.policy_binding(),
        PolicyBinding::DerivedFromCanonicalBytes
    );
    assert!(binding.admits("read") && binding.admits("write"));
    assert!(!binding.admits("edit") && !binding.admits("grep") && !binding.admits("bash"));
    assert!(binding.projection().contains("closure_manifest"));
    assert!(binding
        .reader_capability()
        .starts_with("strict:arcanada-kc2-tools/v1;max_body_bytes=1048576"));
}

#[test]
fn strict_compares_the_envelope_marker_exactly() {
    let mut doc = b64_document(&format!("{RW_BODY}{MANIFEST}"));
    doc.tools = Some(rw_marker(&["read", "write"]));
    assert!(strict(&doc).is_ok(), "an equal marker binds");

    doc.tools = Some(rw_marker(&["read"]));
    assert_eq!(code(strict(&doc)), "CONTRACT_PROFILE_INVALID");

    // A legacy-shaped envelope `{allow}` is not the marker `{allow, profile}`.
    doc.tools = Some(ContractTools {
        allow: vec!["read".to_owned(), "write".to_owned()],
        ..ContractTools::default()
    });
    assert_eq!(code(strict(&doc)), "CONTRACT_PROFILE_INVALID");

    // An envelope with no `allow` never equals a body with `allow: []`.
    let empty_body = r#"{"tools":{"allow":[],"profile":"arcanada-kc2-tools/v1"}}"#;
    let mut doc = b64_document(&format!("{empty_body}{MANIFEST}"));
    assert!(strict(&doc).expect("deny-all binds").allowlist().is_empty());
    doc.tools = Some(serde_json::from_value(json!({"profile": STRICT_PROFILE})).unwrap());
    assert_eq!(code(strict(&doc)), "CONTRACT_PROFILE_INVALID");
    // An extra envelope member disagrees too.
    doc.tools = Some(
        serde_json::from_value(json!({"allow": [], "profile": STRICT_PROFILE, "x": 1})).unwrap(),
    );
    assert_eq!(code(strict(&doc)), "CONTRACT_PROFILE_INVALID");
}

#[test]
fn strict_compares_the_envelope_projection_with_the_bytes() {
    let mut doc = b64_document(&format!("{RW_BODY}{MANIFEST}"));
    let body: Value = serde_json::from_str(RW_BODY).unwrap();
    doc.projection = json!({"body": body, "closure_manifest": {"revisions": []}});
    assert!(strict(&doc).is_ok());
    doc.projection = json!({"body": {"other": 1}, "closure_manifest": {"revisions": []}});
    assert_eq!(code(strict(&doc)), "CONTRACT_POLICY_UNBOUND");
}

#[test]
fn strict_accepts_only_the_base64_preimage() {
    let bytes = format!("{RW_BODY}{MANIFEST}");
    let plain = ContractDocument {
        digest: digest_of(bytes.as_bytes()),
        canonical_bytes: Some(bytes.clone()),
        ..ContractDocument::default()
    };
    assert_eq!(code(strict(&plain)), "CONTRACT_CANONICAL_INVALID");
    let projection = ContractDocument {
        digest: digest_of(bytes.as_bytes()),
        projection: Value::String(bytes),
        ..ContractDocument::default()
    };
    assert_eq!(code(strict(&projection)), "CONTRACT_CANONICAL_INVALID");
}

#[test]
fn strict_refuses_bytes_that_are_not_canonical_body_then_manifest() {
    for bytes in [
        RW_BODY.to_owned(),                                      // no manifest
        format!("{RW_BODY}[]"),                                  // manifest not an object
        format!("{RW_BODY}{{\"revisions\": []}}"),               // manifest not canonical
        format!("{}{MANIFEST}", RW_BODY.replacen(':', ": ", 1)), // body not canonical
        format!("\"text\"{MANIFEST}"),                           // body not an object
    ] {
        let doc = b64_document(&bytes);
        assert_eq!(code(strict(&doc)), "CONTRACT_CANONICAL_INVALID", "{bytes}");
    }
}

#[test]
fn strict_carries_the_reference_reason() {
    let big = "9".repeat(641);
    let doc = b64_document(&format!("{{\"other\":{big},\"tools\":{{\"allow\":[],\"profile\":\"arcanada-kc2-tools/v1\"}}}}{MANIFEST}"));
    let refusal = strict(&doc).expect_err("over capacity");
    assert_eq!(refusal.code(), "CONTRACT_READER_UNSUPPORTED");
    assert_eq!(refusal.reason(), Some("number_digits_over_capacity"));

    let doc = b64_document(&format!("{RW_BODY}{{\"n\":18446744073709551616}}"));
    let refusal = strict(&doc).expect_err("manifest integer out of range");
    assert_eq!(refusal.code(), "CONTRACT_READER_UNSUPPORTED");
    assert_eq!(refusal.reason(), Some("integer_out_of_range"));
}

#[test]
fn an_unsupported_profile_is_refused_before_any_contract_byte_is_read() {
    // This document would otherwise fail as a malformed digest with nothing to hash.
    let doc = ContractDocument {
        digest: "not-a-digest".to_owned(),
        ..ContractDocument::default()
    };
    let refusal = verify_with(
        "not-a-digest",
        &doc,
        ReaderMode::Strict {
            profile: "arcanada-kc2-tools/v2",
        },
    )
    .expect_err("unsupported profile");
    assert_eq!(refusal.code(), "CONTRACT_READER_UNSUPPORTED");
    assert_eq!(
        verify("not-a-digest", &doc).expect_err("legacy").code(),
        "CONTRACT_DIGEST_MALFORMED"
    );
}

#[test]
fn strict_never_takes_the_default_allowlist() {
    let doc = b64_document(&format!("{{\"other\":0}}{MANIFEST}"));
    assert_eq!(code(strict(&doc)), "CONTRACT_PROFILE_REQUIRED");
    // The same bytes on the legacy route take the recorded no-shell default.
    let binding = verify(&doc.digest.clone(), &doc).expect("legacy binds");
    assert_eq!(binding.allowlist_source(), AllowlistSource::DefaultNoShell);
    assert_eq!(binding.reader_route(), ReaderRoute::Legacy);
    assert_eq!(binding.profile(), None);
}

#[test]
fn fail_open_guard_legacy_never_adopts_envelope_only_tools() {
    // Structured bytes without tools, envelope naming a wider set.
    let mut doc = b64_document(&format!("{{\"role\":\"r\"}}{MANIFEST}"));
    doc.tools = Some(ContractTools {
        allow: vec!["bash".to_owned(), "read".to_owned(), "write".to_owned()],
        ..ContractTools::default()
    });
    let refusal = verify(&doc.digest.clone(), &doc).expect_err("envelope-only tools");
    assert_eq!(refusal.code(), "CONTRACT_POLICY_UNBOUND");

    // Opaque text preimage with envelope tools.
    let text = "Role: reviewer. Deliverable: one review note.";
    let opaque = ContractDocument {
        digest: digest_of(text.as_bytes()),
        projection: json!(text),
        tools: Some(ContractTools {
            allow: vec!["bash".to_owned()],
            ..ContractTools::default()
        }),
        ..ContractDocument::default()
    };
    let refusal = verify(&opaque.digest.clone(), &opaque).expect_err("opaque preimage");
    assert_eq!(refusal.code(), "CONTRACT_POLICY_UNBOUND");
}

#[test]
fn legacy_refuses_profile_marked_bytes() {
    let doc = b64_document(&format!("{RW_BODY}{MANIFEST}"));
    assert_eq!(
        code(verify(&doc.digest.clone(), &doc)),
        "CONTRACT_PROFILE_ROUTE_REQUIRED"
    );
    // A duplicate `tools` key cannot hide the mark behind last-wins parsing.
    let hidden = format!(
        "{{\"tools\":{{\"allow\":[\"read\"],\"profile\":\"arcanada-kc2-tools/v1\"}},\"tools\":{{\"allow\":[\"read\"]}}}}{MANIFEST}"
    );
    let doc = b64_document(&hidden);
    assert_eq!(
        code(verify(&doc.digest.clone(), &doc)),
        "CONTRACT_PROFILE_ROUTE_REQUIRED"
    );
    // Unparseable bytes naming the profile family.
    let doc = b64_document("not json but arcanada-kc2-tools/v1");
    assert_eq!(
        code(verify(&doc.digest.clone(), &doc)),
        "CONTRACT_PROFILE_ROUTE_REQUIRED"
    );
}

#[test]
fn legacy_refuses_an_integer_outside_the_supported_range() {
    let doc = b64_document(&format!(
        "{{\"n\":18446744073709551616,\"tools\":{{\"allow\":[\"read\"]}}}}{MANIFEST}"
    ));
    let refusal = verify(&doc.digest.clone(), &doc).expect_err("out of range");
    assert_eq!(refusal.code(), "CONTRACT_READER_UNSUPPORTED");
    assert_eq!(refusal.reason(), Some("integer_out_of_range"));
}

#[test]
fn legacy_refuses_a_malformed_allow_in_the_bytes() {
    let doc = b64_document(&format!("{{\"tools\":{{\"allow\":\"read\"}}}}{MANIFEST}"));
    assert_eq!(
        code(verify(&doc.digest.clone(), &doc)),
        "CONTRACT_POLICY_UNBOUND"
    );
}
