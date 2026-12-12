//! Tool input schemas must compile from what they contain, never from what
//! a `$ref` points at outside them.
//!
//! `arcana-core` asks for `jsonschema` with `default-features = false`, so the
//! validator has no retriever: no `resolve-file` and no `resolve-http`
//! (`reqwest`). Cargo unifies features across the build, so one crate
//! asking for the defaults turns both retrievers back on in the shipped
//! binary. Until 2026-12-12 `arcana-tools` did exactly that. It named
//! `jsonschema` with the defaults as a normal dependency, although only its
//! tests use it. A tool schema carrying `{"$ref": "file:///…"}` or an
//! `https://` reference would then have made `Tool::validate_input` read that
//! file or fetch that URL. No schema in the repository carries such a
//! reference.
//!
//! The guard only bites in a workspace-wide build, where features are
//! unified as they are in the binary: `cargo test -p arcana-core` alone
//! passes either way. CI runs `cargo test --workspace`.
//!
//! The probe is a reference to a real, valid schema file. With a file
//! retriever compiled in, it resolves and compiles; without one, it fails
//! to compile. The probe makes no network request. The HTTP retriever comes
//! from the same default feature set, but this test does not exercise it.

#![allow(clippy::unwrap_used)]

use std::fs;

use serde_json::json;

#[test]
fn a_schema_referring_to_a_local_file_does_not_compile() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("integer.json");
    fs::write(&target, br#"{"type": "integer"}"#).unwrap();
    let reference = format!("file://{}", target.display());
    let schema = json!({ "$ref": reference });

    let compiled = jsonschema::validator_for(&schema);

    assert!(
        compiled.is_err(),
        "a $ref to {reference} compiled, so a file or HTTP retriever is \
         built in: some crate enables jsonschema's default features"
    );
}
