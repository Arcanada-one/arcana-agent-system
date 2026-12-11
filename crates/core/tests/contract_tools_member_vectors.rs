//! Conformance of the member-only strict reader with the Knowledge Contract
//! reference vectors for `arcanada-kc2-tools/v1`.
//!
//! The vectors and the member schema are vendored byte for byte (see
//! `fixtures/kc2_tools_profile/README.md`); their sha256 values are pinned here
//! so a silent edit of either file fails this test. Every `kind: reader`
//! vector is run; `kind: producer` vectors are skipped and counted, because
//! this client never emits a `tools` member.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use arcana_core::contract::{
    read_tools_member, INTEGER_DOMAIN, MAX_BODY_BYTES, MAX_DEPTH, MAX_INT_DIGITS, STRICT_PROFILE,
    TOOL_VOCABULARY,
};
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTORS: &[u8] = include_bytes!("fixtures/kc2_tools_profile/vectors.json");
const SCHEMA: &[u8] =
    include_bytes!("fixtures/kc2_tools_profile/arcanada-kc2-tools-v1.schema.json");

const VECTORS_SHA256: &str = "93fafe48991f1991b9f67a86b6542f01cfefdfe2bccfed6b358cbe1a47761867";
const SCHEMA_SHA256: &str = "8feed0d22e1bd1f5568748e8b8f1746728f3da96b378b1ac3887fcd4362da0c4";

const READER_VECTORS: usize = 44;
const PRODUCER_VECTORS: usize = 24;

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

fn vectors() -> Value {
    serde_json::from_slice(VECTORS).expect("vectors.json parses")
}

#[test]
fn the_vendored_files_are_the_pinned_bytes() {
    assert_eq!(sha256_hex(VECTORS), VECTORS_SHA256, "vectors.json changed");
    assert_eq!(sha256_hex(SCHEMA), SCHEMA_SHA256, "member schema changed");
}

#[test]
fn every_reader_vector_gives_the_reference_verdict() {
    let doc = vectors();
    let mut readers = 0usize;
    let mut producers = 0usize;
    for vector in doc["vectors"].as_array().expect("vectors list") {
        let name = vector["name"].as_str().unwrap_or("<unnamed>");
        match vector["kind"].as_str() {
            Some("producer") => {
                producers += 1;
                continue;
            }
            Some("reader") => readers += 1,
            other => panic!("{name}: unknown vector kind {other:?}"),
        }
        let input = &vector["input"];
        let body = base64::engine::general_purpose::STANDARD
            .decode(input["body_b64"].as_str().expect("body_b64"))
            .expect("body_b64 decodes");
        let envelope = match &input["envelope"] {
            Value::Null => None,
            other => Some(other),
        };
        let expect = &vector["expect"];
        let got = read_tools_member(&body, envelope);
        if let Some(code) = expect.get("refusal").and_then(Value::as_str) {
            let refusal = got.expect_err(&format!("{name}: expected {code}"));
            assert_eq!(refusal.code, code, "{name}: {}", refusal.detail);
            match expect.get("reason").and_then(Value::as_str) {
                Some(reason) => assert_eq!(refusal.reason, Some(reason), "{name}"),
                None => assert_eq!(refusal.reason, None, "{name}: unexpected reason"),
            }
        } else {
            let member = got.unwrap_or_else(|r| panic!("{name}: refused {}: {}", r.code, r.detail));
            let allow: Vec<String> = serde_json::from_value(expect["allow"].clone()).unwrap();
            assert_eq!(member.allow, allow, "{name}");
            assert_eq!(
                member.body_sha256,
                expect["body_sha256"].as_str().unwrap(),
                "{name}"
            );
        }
    }
    assert_eq!(readers, READER_VECTORS, "reader vectors run");
    assert_eq!(producers, PRODUCER_VECTORS, "producer vectors skipped");
}

#[test]
fn the_declared_capacity_and_vocabulary_equal_the_reference() {
    let doc = vectors();
    assert_eq!(doc["profile"], STRICT_PROFILE);
    let capacity = &doc["reader_capacity"];
    assert_eq!(capacity["max_body_bytes"], MAX_BODY_BYTES);
    assert_eq!(capacity["max_depth"], MAX_DEPTH);
    assert_eq!(capacity["max_int_digits"], MAX_INT_DIGITS);
    // Compare the integer range as text: the bounds do not both fit one type.
    let range = std::str::from_utf8(VECTORS).unwrap();
    let start = range.find("\"reader_int_range\"").expect("range present");
    let tail = &range[start..];
    let body = &tail[tail.find('[').unwrap() + 1..tail.find(']').unwrap()];
    let bounds: Vec<&str> = body.split(',').map(str::trim).collect();
    assert_eq!(bounds, [INTEGER_DOMAIN.0, INTEGER_DOMAIN.1]);

    let schema: Value = serde_json::from_slice(SCHEMA).unwrap();
    assert_eq!(schema["properties"]["profile"]["const"], STRICT_PROFILE);
    let vocabulary: Vec<String> =
        serde_json::from_value(schema["properties"]["allow"]["items"]["enum"].clone()).unwrap();
    assert_eq!(vocabulary, TOOL_VOCABULARY);
    assert_eq!(
        schema["properties"]["allow"]["maxItems"],
        TOOL_VOCABULARY.len()
    );
}
