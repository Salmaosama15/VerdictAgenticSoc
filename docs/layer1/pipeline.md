# Running the Layer 1 pipeline

`scripts/run_layer1_pipeline.py` runs the integrated Stage A → Stage B → NOna
collection → Stage C flow. The run requires a raw Perception SQLite database,
its `manifest.perception.json`, an inventory policy bound to both files, an
authorized host list, and a UTC start/end window.

## Offline run

```powershell
python .\scripts\run_layer1_pipeline.py .\path\telemetry.db `
  --manifest .\path\manifest.perception.json `
  --inventory-policy .\path\inventory-policy.json `
  --hosts host-a host-b `
  --start 2026-01-01T10:00:00Z `
  --end 2026-01-01T10:30:00Z `
  --chroma .\data\chroma `
  --output .\result.json
```

Without `--allow-external`, Stage B uses deterministic local fallback and the
adaptive query planner has a zero external-call budget. Local field review and
local evidence collection remain available. The output is strict JSON and is
written atomically.

## Explicit external permission

Add `--allow-external` only when external LLM enrichment, query planning, and
semantic gap reassessment are approved for this run. The configured shared LLM
client must have its provider settings available through the normal environment
configuration. No external provider is contacted without this flag.

External Stage B enrichment requires non-empty MITRE ATT&CK and lab-context RAG
collections by default. Populate the collections before the run. `--allow-empty-rag`
explicitly bypasses that preflight when missing context is understood; it does
not enable external calls by itself. Shared-store feedback may be empty.

## Investigation options

- Repeat `--missing-evidence "..."` to add bounded, non-empty gaps; these merge
  with Stage B gaps, with Stage B order preserved and case-insensitive
  duplicates removed.
- Repeat `--ttp-hint T1059.001` to add ATT&CK hints. Hints merge with Stage B
  hints, but do not become matches unless collected event IDs ground them.
- `--max-iterations` accepts `0` through `10` (default `3`).
- `--include-raw-payloads` opts into adding secret-redacted raw payloads to
  retrieved evidence. Payloads are omitted by default.

## Reading the result

The JSON contains the `PerceptionOutput` fields at the top level and under
`perception_output`, including the chronological timeline, event-grounded TTP
matches, host-targeted candidate controls, clarity score and components,
remaining uncertainties, and the `layer_2` / `layer_3` routing decision.
`stage_a` reports raw-load and normalization statistics; `rag_readiness` reports
collection counts and preflight status. `audit_trail` records collection,
Shared Store, reassessment, and routing steps. `nona_collection` contains query
audit entries, minimized retrieved evidence, pivot candidates, accepted host
expansions, remaining gaps, and routing.

For focused tests and lint:

```powershell
ruff check --no-cache src tests scripts
$env:PYTHON_DOTENV_DISABLED = "1"
python -m pytest -q -rs
```
