# Vendored `arcanada-kc2-tools/v1` conformance files

Byte-for-byte copies from the Knowledge Contract reference repository. They are
test inputs only: no code in this repository reads them at run time.

- Repository: `Arcanada-one/knowledge-contract`
- Commit: `b9c23893b5c577ba81936a4adf4b5ac7be217357`

| File here | Path at that commit | git blob id | sha256 |
|-----------|---------------------|-------------|--------|
| `vectors.json` | `schemas/fixtures/kc2-tools-profile/vectors.json` | `7fb12ef834af0ac31120cbbfc8faa76c1e0a0342` | `93fafe48991f1991b9f67a86b6542f01cfefdfe2bccfed6b358cbe1a47761867` |
| `arcanada-kc2-tools-v1.schema.json` | `schemas/arcanada-kc2-tools-v1.schema.json` | `cf18db40680d0ffa501bf9c76857af4a8da5e5fd` | `8feed0d22e1bd1f5568748e8b8f1746728f3da96b378b1ac3887fcd4362da0c4` |

`crates/core/tests/contract_tools_member_vectors.rs` pins both sha256 values and
runs every `kind: reader` vector against `read_tools_member`. The `kind:
producer` vectors are skipped: this client never emits a `tools` member.

To refresh, copy the files with `git show <commit>:<path>` from that repository,
then update the commit, blob ids and sha256 values here and in the test.
