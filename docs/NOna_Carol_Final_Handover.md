# VERDICT — Task #6 handover to Carol

## Checkpoint and evidence

- Branch: `menna` ([GitHub](https://github.com/Salmaosama15/VerdictAgenticSoc/tree/menna)).
- Last confirmed pushed commit before this update: `3f5ee35` (306 tests, clean Ruff).
- Local commit `fc060e2`: shared-address protection; 312 tests and clean Ruff on Menna's laptop. Push is still to be performed.
- Proposed next commit: run-specific scope adapter, diagnostic and 11 tests. Combined reconstructed suite: 323 passed. Laptop regression, Ruff, commit and push pending. Replace the checkpoint here with the final commit hash after verification.

## Implemented collector

Core code lives under `src/verdict/layer1_perception/`. `EvidenceCollector.collect_raw` implements bounded structured retrieval from Sara's SQLite `raw_events` table using `TargetedEvidenceStore`; no LLM-generated SQL or shell commands. The LLM proposes a tool, fields, host and time window; deterministic guards validate every request. Keep the source restriction to raw `wazuh`, read-only access, row/query/planner/pivot budgets, count-first refinement, novelty-aware retrieval, fallback and audit. Preserve Sara's full 64-character event IDs without truncation or replacement.

The collector's `HostInventory` resolves only explicitly trusted aliases and unique addresses. Always supply the per-run non-unique-address exclusions. A local or observing-host field is not proof of a remote peer. Do not use evaluation ground truth or shared address placeholders to authorize expansion. Do not assume any cross-host reference proves malicious lateral movement.

## Latest corrected real-data validation

APT29 selected-seed retrospective test, deterministic fallback, provisional inventory. With `10.0.0.99`, `10.0.2.15` and `10.0.3.15` excluded, the collector found WS-02 as a candidate from DC-01, retrieved 21 records from DC-01, added no host and left the authentication evidence gap open. This is an independently reproduced negative-case result on Menna's laptop. The earlier 29-record/8-peer expansion was based on inadequate identity assumptions and must not be cited as a validated positive real-data pivot. Positive synthetic cases still pass; an actual positive pivot with independently verified identities is outstanding. No claim of confirmed WinRM/PsExec lateral movement is justified.

## Integration API

Use `perception_adapter.PerceptionFetcher` with Carol's existing `fetch_missing_evidence(incident_id, hosts, missing_evidence, iteration)` interface. Use Farah's normalizer for new records and preserve canonical event IDs. Return new events, supported pivoted hosts and remaining gaps. Keep the same collector instance for an incident so resource budgets and duplicate fingerprints are not reset. The local field reviewer can satisfy narrow explicit field requests, but does not prove behavior or authorization. General semantic reassessment is still a joint Salma/Carol integration responsibility.

Actual historical integration results: 36 initial events, 15 RAG references, four actual enrichment gaps, two successful planner queries out of five API responses, 46 additional unique events (82 total), unresolved gaps and Layer 2 routing. These results preceded the shared-address and local-review updates; do not present them as a final rerun of the latest version. In a separate local coverage check one field request was satisfied, two remained partial and one unreviewed. The corrected real-data cross-host test was performed separately.

## Run-specific inventory adapter (new)

`run_scope.open_run_scope(db, manifest_path, policy_path, authorized_hosts=..., start=..., end=...)` returns a `RunScope` with the bounded read-only store, inventory, approved hosts, start/end and run ID. It matches Sara's actual minimal `manifest.perception.json` schema from `run.sh`. The separate policy contains the exact manifest and DB SHA-256 hashes, run ID, shared-address exclusions and all endpoint mappings, even endpoints outside an incident's authorization. Empty address lists are valid; never infer IP ownership from agent metadata alone. Collisions across all endpoints are excluded before restricting authorization. Canonical aliases are used only after operator approval of the policy.

This adapter is for immutable closed SQLite snapshots. It rejects WAL/journal sidecars and non-Perception source rows. It verifies the approved manifest and DB file hashes, not provenance or authenticity; the sanitized-events hash is validated for format, not recomputed from JSONL. Counts are metadata and are not used to authorize access or assert ingestion completeness. The snapshot must remain unchanged during the investigation. A manifest alone grants no permission. Explicit approved hosts and investigation bounds must be supplied, and the selected interval must fit both the manifest and the collector's two-hour scope cap. No automated continuous ingestion support is implied.

Example construction for Carol (after reviewing and approving local manifest and policy, no external calls):

```python
from verdict.layer1_perception.run_scope import open_run_scope
from verdict.layer1_perception.evidence_collector import EvidenceCollector

scope = open_run_scope(db_path, manifest_path, policy_path,
                       authorized_hosts=approved_hosts,
                       start=approved_start, end=approved_end)
collector = EvidenceCollector(scope.store, incident_id, initial_hosts,
                              scope.start, scope.end,
                              inventory=scope.inventory, planner_budget=0)
# Connect collector to PerceptionFetcher with the existing incident inputs.
```

Enable LLM planning only with an approved shared client, explicit external processing authorization and bounded budgets. Do not send full telemetry or credentials to external services.

## Required before final team acceptance

- Obtain Sara's original minimal Perception manifest for the exact database snapshot and an independently approved run inventory. The original Perception manifest was not present in the supplied APT29 database archive. Baseline addresses cannot be transferred into APT29. The example policy in the ZIP is deliberately unapproved and cannot be used until completed.
- Agree that NOna's bounded reader is the shared adaptive retrieval implementation; Sara's original reader lacks a cap. The underlying schema, IDs, ordering and raw-source behavior were compatible in the tested window. Newly ingested records were visible in a temporary test; a same-query late-arrival policy is still outstanding if continuous ingestion is required.
- Wire `open_run_scope` into the final orchestrator/collector construction. Existing retrospective diagnostic scripts are not automatically upgraded to use it. No claim of production manifest integration until that is done and the actual manifest/policy test passes.
- Review general evidence-backed gap reassessment; preserve uncertainty if unsupported.
- Resolve native package layout using the latest branch; the earlier native integration ZIP predates the shared-address and run-scope changes and is not a final replacement. Review teammate code, run full team tests and CI, then PR into `dev` and team-approved merge into `main`. Carol coordinates merging.
- Run a positive real-data cross-host test with unique, independently verified identities, without forcing expansion.

No telemetry, credentials, generated JSON, evaluation data or caches should be committed. No paid API calls were made for the run-scope update.
