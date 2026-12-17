# How-to: run a work item under its KC2 contract

Drive one Muneral work item to completion, bound by the KC2 contract its
`contractDigest` names. The task text comes from the work item and the
contract, not from `--prompt`. By default the run writes a readiness receipt to
`receipts/ReadinessReceipt-<id>.json`. An explicitly selected external evidence
directory retains a separate capture for each run. Neither path changes the
work item's own status.

## Where authority comes from

At the authority step the run reads the protected composition-root file
`aras-task-run-authority.json`: `$CREDENTIALS_DIRECTORY/aras-task-run-authority.json`
under systemd `LoadCredential=`, otherwise `/etc/arcanada/aras-task-run-authority.json`.
It names the Auth Arcana root, the pinned issuer, audience and verifier pin, the
executor subject, and the file holding the short-lived task-run instrument.
`arcana authority-config` shows whether this host's file loads.

- File loads: the run asks Auth Arcana's task-run verification route to verify
  the instrument against this task, Muneral's project, the pinned subject and
  the contract digest. Only a verified answer that also passes the local
  checks below admits the run; every route refusal is printed with its code.
- File absent or refused: the run refuses with `CONTRACT_AUTHORITY_UNAVAILABLE`
  and the load code (for example `TASK_RUN_AUTHORITY_CONFIG_FILE`), never a
  path or value, before constructing the Model Connector client.

A local contract file, Argana HTTP response, task revision or KB-reader service
token cannot replace the instrument, and no flag or environment path can point
the run at another configuration file. An instrument is minted for one task,
subject and contract digest by the Auth/KC owners; an expired or mismatched one
refuses.

This admission boundary checks task/project/subject, independent issuer and
current generation through a trusted provider. Synthetic positive tests prove
these predicates only; they are not live authority or an effect-time revocation
fence. The empty-tools fallback remains a separate source obligation.

## Prerequisites

- The `arcana` binary installed (see [`install.md`](install.md)).
- `ARCANA_MC_TOKEN` set to a Model Connector API key.
- `ARCANA_MUNERAL_KEY_FILE` set to a file holding the agent's `mun_sk_` key
  (mode 0600, one line, the trailing newline is trimmed automatically). Unix
  requires a regular non-symlink file owned by the effective user, without
  group/other access, containing 1..4096 bytes of non-whitespace UTF-8 content.
  Non-Unix file validation is unsupported. See the
  [file refusal conditions](work-item-status.md) before changing a rejected file.
- The work item ID you want to execute.

Both environment variables are required and checked before the first model call.

## Steps

1. **Choose a working directory.**  Every tool the agent runs is rooted
   inside this directory; paths outside are refused.  For Arcanada project
   implementation use the existing authorized canonical main directory; do not
   create a checkout, worktree or source copy. An approved non-repository
   fixture input directory may be used only for its bounded task under the
   existing scope. The separately controlled external evidence directory is an
   output, not an implementation checkout.

   ```bash
   export CWD=/path/to/canonical/main
   ```

2. **Run the work item.**

   ```bash
   arcana run --cwd "$CWD" --work-item "<work-item-id>"
   ```

   Replace `<work-item-id>` with the actual Muneral work item ID (a UUID, e.g.
   `d931525f-c134-4c6b-85e1-9cdf94e8ab8b`).  The command reads the agent key
   from the file named by `ARCANA_MUNERAL_KEY_FILE`, fetches the work item from
   Muneral (`https://api.muneral.com/api/v1` unless `ARCANA_MUNERAL_URL`
   overrides it), re-hashes the contract document named by the work item's
   `contractDigest`, authenticates its task-run authority, and only then runs
   the task. A matching digest alone is insufficient.

3. **Read the result.**  Every run — success or refusal — prints the
   done-marker as its last line of stdout:

   ```
   ARCANA_RUN_DONE {"completed":true,"reason":"Completed","turns":3,"tool_calls":2,"cost_usd_micros":59,"workspace":"/path/to/canonical/main","error":null}
   ```

   A runner can always find this line and never has to infer whether the run
   finished. Without an explicit evidence directory, the receipt is created at
   `receipts/ReadinessReceipt-<work-item-id>.json` inside the working directory.

## Retain a read-only assessment

For an assessment returned as text, select `--read-only`. Both the work-item
brief and the driver prompt then request the assessment without requiring a
file write. The caller still needs a verified tool policy appropriate to the
task: this option permits an unchanged tree, but does not disable mutating
tools or certify that sources stayed unchanged.

To preserve the exact answer and its evidence, select an **existing** directory
outside the workspace:

```bash
arcana run --cwd "$CWD" --work-item "<work-item-id>" --read-only \
  --evidence-dir /path/to/existing/evidence
```

The authority limitation above still applies. Only an admitted continuation
prepares the capture directory, before constructing the model client. This
option supplies no authority, contract profile or additional tool capability.
The evidence parent is resolved before any directory is created; a parent
inside the workspace, including a symlink alias into it, is refused. Keep that
external parent under the operator's control throughout the run.

Each admitted invocation that selects this option reserves a fresh generated
capture directory and uses fixed filenames within it:

| File | Retained content |
| --- | --- |
| `final-output.txt` | Exact UTF-8 final-answer bytes, with no added newline or trimming; absent when the runtime returned no final text |
| `readiness-receipt.json` | Unchanged `ReadinessReceipt/v1`, describing the original workspace and native outcome |
| `learning-trace.json` | Unchanged `LearningTraceCandidate/v1`, referring to the retained receipt by its actual path and digest |
| `audit.jsonl` | Exact bounded audit bytes from this capture's private execution journal; the trace is derived from this same snapshot |
| `capture-index.json` | Local format version 3, capture identifier, task and contract references, original workspace commit (`worktree_sha`) when available, exact artifact sizes and SHA-256 digests, measured audit origin, native outcome, any delivery refusal, and `authority`: the task, project, subject, contract digest, issuer, audience, verifier pin and issued/current generation of the verified task-run authority that admitted the run. The instrument, its token id and the issuer's lineages are never written; the capture is refused, with no index, if that authority names another task or contract |

The index is published last, through an exclusive link to its fully written
bytes. Artifact files and directory entries are synced before a successful
return. A second capture cannot overwrite the first; the default, unselected
receipt path retains its existing per-task overwrite behavior. The local
`capture_id` distinguishes captures even when two traces share the same
`task_id@recorded_at` value. It is not an authenticated task-attempt identifier.

Before execution, the selected capture initializes `audit.log` in its private
audit directory through the existing mandatory writer and measures its empty
origin.
That run does not append to the ordinary shared audit log. After the executor
closes its writer, capture retains an exclusive `audit.jsonl` snapshot, limited
to 16 MiB. The trace names that retained snapshot with measured offset zero;
it is derived from those exact bytes. Unsupported or incomplete JSON records,
missing/unreadable files and an excessive audit size prevent complete capture.

The index's audit descriptor records `origin: "capture_owned_directory"`,
`from_byte: 0`, byte length and SHA-256. Its local format version is now 2;
readers of the earlier version must explicitly support this profile. Receipt
and trace v1 schemas are unchanged. Local isolation and byte links do not
authenticate an issuer or establish the truth of the recorded events. Capture
completion covers the listed artifacts, not every external record referenced
by them. Sandbox-home and runner scratch retention keep their existing scope.

`capture_complete: true` means the selected evidence was retained. The index
separately records the native outcome and `task_acceptance: "not_assessed"`.
The answer's state distinguishes absence, an empty string, whitespace-only
text and nonblank text. If a native-completed read-only run has no final text,
the command returns non-zero with `FINAL_OUTPUT_MISSING`; an empty or
whitespace-only answer produces `FINAL_OUTPUT_BLANK`. The capture preserves
those observations and the original native outcome. Nonblank text alone does
not establish that an assessment is correct.

Every selected artifact write is required. A persistence or linkage failure
returns `EVIDENCE_CAPTURE_FAILED`, retains partial evidence for inspection and
does not print a successful completion marker. Check the published index and
its referenced bytes together; an incomplete directory is not a completed
capture. A write failure before publication leaves no new index. An error
after publication can leave a fully written index if the final directory sync
and its best-effort cleanup both fail, while the command still returns failure.
Index presence alone therefore does not imply a successful command. These
filesystem operations assume a stable operator-controlled parent. They do not
provide a hostile-directory-swap boundary or a multi-file crash transaction.

The private audit is written during execution, outside the workspace. Final
answer, receipt, trace and sealed audit snapshot are retained after the run's
effect snapshot. The receipt describes that earlier measurement, whose
exclusions remain unchanged.
Assess protected inputs independently after the complete execution and
retention sequence. Runner scratch files and an independently selected
`--save-transcript` destination keep their existing behavior; the transcript
records dispatch requests and is not the exact final-answer artifact above.

## What happens on refusal

### Work item without `contractDigest`

If the work item carries no `contractDigest` field, the run refuses before the
first model call and prints:

```text
arcana run: CONTRACT_MISSING: the work item carries no contractDigest, so nothing says what this run may do; refused before the first model call
ARCANA_RUN_DONE {"completed":false,"reason":"CONTRACT_MISSING","code":"CONTRACT_MISSING","error":"the work item carries no contractDigest, so nothing says what this run may do; refused before the first model call"}
```

The code `CONTRACT_MISSING` is the first token on stderr, repeated in the
done-marker JSON, so a runner can branch on it without parsing a sentence.
No model cost is incurred — the check happens before any connector dispatch.

### Digest mismatch

If the contract document the source returns does not hash to the digest the
work item names, the run refuses before the first model call with:

```text
arcana run: CONTRACT_DIGEST_MISMATCH: the document returned for sha256:abc123... hashes to sha256:def456... over its canonical.bytes_b64 — the contract is not the one the work item names
ARCANA_RUN_DONE {"completed":false,"reason":"CONTRACT_DIGEST_MISMATCH","code":"CONTRACT_DIGEST_MISMATCH","error":"the document returned for sha256:abc123... hashes to sha256:def456... over its canonical.bytes_b64 — the contract is not the one the work item names"}
```

The message states the expected digest, the computed digest, and over which
preimage (`canonical.bytes_b64`, `canonical_bytes`, or `projection`) the
computation ran.  This makes it possible to debug a stale or mis-linked
contract without needing the contract body.  Again, no model call has been made
at this point: the digest check is pure local arithmetic.

### Readiness refusals

After the contract digest is verified and before the authority check, the run
asks Muneral for the item's dependency readiness (`GET /tasks/<id>/readiness`).
The task row is not readiness: the dedicated call is always made. A missing or
corrupt contract is refused first and makes no readiness request.

- `WORK_ITEM_NOT_READY` — Muneral answered `ready: false`; the message gives the
  blocking and total dependency counts.
- `WORK_ITEM_READINESS_UNKNOWN` — readiness could not be established: a non-200
  status (a 201 with plausible JSON included), 401/403/404/5xx, a timeout, an
  incomplete or malformed body, an answer about another task, or a verdict that
  contradicts itself. 403 does not mean an empty dependency graph.

Both happen before the first model call. `ready: true` (with any dependency
count, fulfilled dependencies included) is printed as
`readiness: ready=true dependencies=<n> blocked_by=0` and the run proceeds to the
authority check below. Readiness is not authorization.

### Authority refusals

`CONTRACT_SUBJECT_MISMATCH`, `CONTRACT_ISSUER_UNVERIFIED`,
`CONTRACT_ISSUER_NOT_INDEPENDENT`, `CONTRACT_REVOKED` and
`CONTRACT_AUTHORITY_UNAVAILABLE` use the same typed stderr/done-marker shape.
Missing authenticated caller context, trust configuration, issuer lineage or
current-generation evidence refuses closed. Rebinding the same bytes after
revocation cannot restore an older authority generation. The authority adapter
must resolve the full transitive principal/incarnation lineage, including the
acting subject itself in executor lineage. The consumer refuses an omitted
acting subject and rejects an issuer equal to that subject even if an adapter
omits it from the lineage. Transitive chain authenticity still requires the
purpose-correct authority adapter; these local checks do not supply one.

Learning trace `source_is_argana` reports transport provenance only, never
admission. The legacy v1 `verified_against_live_endpoint` field is retained as
`false`; downloading a document must not be read as authority verification.

## Tool restrictions

An explicit `tools.allow` list restricts the tool catalogue and every attempted
tool effect. An empty list admits no tools, including `read`, `grep`, `write`,
`edit`, and `bash`; it is recorded as a contract allowlist. Omitting `tools`
retains the existing default of `read`, `grep`, `write`, and `edit` without a
shell. A digest check and tool restriction alone do not establish independent
semantic fit, current native KC2 authority, or an effect-time revocation lease.

The allowlist must be inside the digested bytes. On the default (legacy) route
the contract body is read from the re-hashed preimage, and a `tools` member
that appears only in the document envelope is refused with
`CONTRACT_POLICY_UNBOUND` instead of being trusted. An envelope `tools` that
disagrees with the body, a `tools.allow` that is not a list of strings, and a
text preimage paired with envelope `tools` are refused the same way. Bytes that
carry the `arcanada-kc2-tools/v1` profile are refused on this route with
`CONTRACT_PROFILE_ROUTE_REQUIRED`, and an integer outside
`[-9223372036854775808, 18446744073709551615]` with
`CONTRACT_READER_UNSUPPORTED`.

### Strict tools profile (`--contract-profile`)

Pass `--contract-profile arcanada-kc2-tools/v1` (requires `--work-item`) to
read the contract with the member-only strict reader:

```bash
arcana run --cwd . --work-item <ID> --contract-profile arcanada-kc2-tools/v1
```

- A profile this build cannot enforce is refused with
  `CONTRACT_READER_UNSUPPORTED` before any contract byte is read.
- Only a base64 preimage (`canonical.bytes_b64`) is accepted; it must be a
  canonical JSON body followed by a canonical JSON object manifest. Anything
  else is `CONTRACT_CANONICAL_INVALID`.
- The body must contain `tools` exactly `{"allow": [...], "profile":
  "arcanada-kc2-tools/v1"}`, with `allow` a sorted, repeat-free subset of
  `edit`, `grep`, `read`, `write`. A missing `tools` is
  `CONTRACT_PROFILE_REQUIRED`; any other shape is `CONTRACT_PROFILE_INVALID`.
  The default tool set is never used on this route.
- An envelope `tools` must equal the body member exactly, or the run is refused
  with `CONTRACT_PROFILE_INVALID`.
- The reader limits are 1 MiB of body, 640 digits per number, nesting depth 64
  and the integer range above; exceeding one is `CONTRACT_READER_UNSUPPORTED`
  with a named reason.

The run prints `contract reader: route ...; profile ...; capability ...`, and
the receipt `contract` section and learning trace record `reader_route`,
`recognised_profile` and `reader_capability`. Limits: the strict reader checks
the `tools` member only. Other body members and the manifest content are not
validated (not measured), allow-lists in the test fixtures are synthetic (no
live contract measured), and the profile grants no admission authority.

## Notes

- **The agent key must be in a file.**  The value of `ARCANA_MUNERAL_KEY_FILE`
  points at a file containing only the `mun_sk_` secret. Passing the key
  on the command line or through a plain environment variable is never
  accepted. File-policy errors name the rejected condition without printing
  the credential or path. Loading failure refuses before network/model access.

- **Optional: pin a model.**  Pass `--model <id>` or set `ARCANA_MODEL`.
  The run prints which source answered before spending anything, and a
  contract-bound run records it in the receipt as `mc_usage.model_source`.
  The value `tier` selects the tiered dispatch policy.

- **Optional: check a contract from a local file.**  The `--contract-file
  <PATH>` flag reads the contract document from a local file instead of from
  Argana.  The file is re-hashed exactly like the service's answer, so it
  cannot be used to run under a digest it does not hash to — and the receipt
  records `contract.source: "file"`, which is NOT the same verdict as a
  binding checked against the live endpoint.

- **Other refusal codes** (`CONTRACT_DIGEST_MALFORMED`, `CONTRACT_NOT_FOUND`,
  `CONTRACT_UNVERIFIABLE`, `CONTRACT_SOURCE_UNAVAILABLE`, and the reader codes
  above) follow the same
  pattern: the code on stderr, the detail on the same line, and the machine-
  readable marker on stdout.  All happen before the first model call.
