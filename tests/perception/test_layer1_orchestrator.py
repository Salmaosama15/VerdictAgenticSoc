import json
import sqlite3
import sys

import pytest

from scripts import run_layer1_pipeline
from verdict.layer1_perception.local_gap_review import LocalFieldReviewer
from verdict.layer1_perception.run_scope import file_sha256
from verdict.perception import orchestrator as orchestrator_module
from verdict.perception.enrichment import ExplainedIncident
from verdict.perception.orchestrator import Layer1Orchestrator

START = "2026-01-01T10:00:00.000000Z"
END = "2026-01-01T10:10:00.000000Z"


def write_run_files(tmp_path):
    db = tmp_path / "telemetry.db"
    payload = {
        "agent": {"name": "host-a", "ip": "192.0.2.10"},
        "rule": {
            "level": 12,
            "description": "Suspicious PowerShell process",
            "mitre": {"id": ["T1059.001"]},
        },
        "data": {
            "win": {
                "system": {
                    "providerName": "Microsoft-Windows-Sysmon",
                    "eventID": "1",
                },
                "eventdata": {
                    "image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\powershell.exe",
                    "commandLine": "powershell.exe -enc test",
                },
            }
        },
    }
    with sqlite3.connect(db) as connection:
        connection.execute(
            "CREATE TABLE raw_events "
            "(event_id TEXT PRIMARY KEY, source TEXT, host TEXT, timestamp TEXT, payload TEXT)"
        )
        connection.execute(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            ("canonical-1", "wazuh", "host-a", "2026-01-01T10:02:00.000000Z",
             json.dumps(payload)),
        )

    manifest = tmp_path / "manifest.perception.json"
    manifest.write_text(json.dumps({
        "run_id": "synthetic-run",
        "origin": "real_lab",
        "source": "wazuh_archives+alerts",
        "endpoints": ["host-a"],
        "time_window_utc": [START, END],
        "counts": {"events": 1, "alerts": 1},
        "sha256": {"sanitized_events": "0" * 64},
        "sanitization": [],
    }), encoding="utf-8")

    policy = tmp_path / "inventory-policy.json"
    policy.write_text(json.dumps({
        "run_id": "synthetic-run",
        "manifest_sha256": file_sha256(manifest),
        "database_sha256": file_sha256(db),
        "non_unique_addresses": [],
        "hosts": {
            "host-a": {"addresses": ["192.0.2.10"], "aliases": ["host-a"]},
        },
    }), encoding="utf-8")
    return db, manifest, policy


def test_full_offline_orchestrator(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)
    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        missing_evidence=[],
        chroma_path=str(tmp_path / "chroma"),
        max_iterations=1,
    ).run()

    assert result["run_id"] == "synthetic-run"
    assert result["incident_id"]
    assert result["stage_a"]["normalized_event_count"] == 1
    assert result["stage_a"]["raw_load_stats"]["accepted_event_count"] == 1
    assert result["stage_a"]["ingest_stats"]["normalization_error_count"] == 0
    assert any(entry["step"] == "stage_a_ingestion" for entry in result["audit_trail"])
    assert result["iterations_used"] <= 1
    assert result["evidence_sufficient"] is True
    assert result["route_to"] in {"layer_2", "layer_3"}
    assert isinstance(result["timeline"], list)
    assert isinstance(result["audit_trail"], list)
    assert result["perception_output"]["incident_id"] == result["incident_id"]
    assert result["nona_collection"]["retrieved_evidence"][0]["event_id"] == "canonical-1"
    assert result["nona_collection"]["routing_decision"] == result["route_to"]


def test_sqlite_stage_a_includes_end_boundary_with_timestamp_variants(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)
    with sqlite3.connect(db) as connection:
        payload = connection.execute(
            "SELECT payload FROM raw_events WHERE event_id='canonical-1'"
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO raw_events VALUES (?, ?, ?, ?, ?)",
            ("boundary-end", "wazuh", "host-a", "2026-01-01T10:10:00Z", payload),
        )
    policy_contents = json.loads(policy.read_text(encoding="utf-8"))
    policy_contents["database_sha256"] = file_sha256(db)
    policy.write_text(json.dumps(policy_contents), encoding="utf-8")

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        missing_evidence=[],
        chroma_path=str(tmp_path / "chroma"),
        max_iterations=1,
    ).run()
    assert result["stage_a"]["raw_load_stats"]["accepted_event_count"] == 2
    assert result["stage_a"]["ingest_stats"]["group_count"] > 0


def test_cli_serializes_complete_datetime_output(tmp_path, monkeypatch):
    db, manifest, policy = write_run_files(tmp_path)
    output_path = tmp_path / "result.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_layer1_pipeline.py",
            str(db),
            "--manifest",
            str(manifest),
            "--inventory-policy",
            str(policy),
            "--hosts",
            "host-a",
            "--start",
            START,
            "--end",
            END,
            "--chroma",
            str(tmp_path / "chroma"),
            "--output",
            str(output_path),
        ],
    )

    assert run_layer1_pipeline.main() == 0
    result = json.loads(output_path.read_text(encoding="utf-8"))

    assert result["timeline"]
    assert isinstance(result["timeline"][0]["timestamp"], str)
    assert result["perception_output"]["timeline"][0]["timestamp"] == (
        result["timeline"][0]["timestamp"]
    )
    assert 0.0 <= result["clarity_confidence"] <= 1.0
    assert result["perception_output"]["clarity_confidence"] == result["clarity_confidence"]
    assert result["clarity_components"] == result["perception_output"]["clarity_components"]
    assert set(result["clarity_components"]) == {
        "evidence_coverage",
        "ttp_grounding",
        "gap_completion",
    }
    assert "Grounded ATT&CK" in result["summary"]
    assert result["perception_output"]["summary"] == result["summary"]
    assert result["ttp_matches"]
    assert result["candidate_controls"]
    assert result["route_to"] == "layer_3"
    assert result["audit_trail"]


def test_cli_prints_strict_json_when_output_path_is_omitted(tmp_path, monkeypatch, capsys):
    db, manifest, policy = write_run_files(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_layer1_pipeline.py",
            str(db),
            "--manifest",
            str(manifest),
            "--inventory-policy",
            str(policy),
            "--hosts",
            "host-a",
            "--start",
            START,
            "--end",
            END,
            "--chroma",
            str(tmp_path / "chroma"),
            "--include-raw-payloads",
        ],
    )

    assert run_layer1_pipeline.main() == 0

    def reject_constant(value: str) -> None:
        raise ValueError(value)

    result = json.loads(capsys.readouterr().out, parse_constant=reject_constant)
    assert result["timeline"]
    assert result["raw_payload_included"] is True
    assert result["nona_collection"]["retrieved_evidence"][0]["payload"]


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--ttp-hint", "T1059.bad"),
        ("--missing-evidence", ""),
        ("--missing-evidence", "x" * 1025),
        ("--max-iterations", "-1"),
        ("--max-iterations", "11"),
        ("--max-iterations", "not-an-integer"),
    ],
)
def test_cli_rejects_invalid_investigation_inputs(tmp_path, monkeypatch, option, value):
    db, manifest, policy = write_run_files(tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_layer1_pipeline.py",
            str(db),
            "--manifest",
            str(manifest),
            "--inventory-policy",
            str(policy),
            "--hosts",
            "host-a",
            "--start",
            START,
            "--end",
            END,
            option,
            value,
        ],
    )

    with pytest.raises(SystemExit) as exc_info:
        run_layer1_pipeline.main()

    assert exc_info.value.code == 2


def test_cli_inputs_merge_stably_with_offline_stage_b(tmp_path, monkeypatch):
    db, manifest, policy = write_run_files(tmp_path)
    output_path = tmp_path / "merged.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_layer1_pipeline.py",
            str(db),
            "--manifest",
            str(manifest),
            "--inventory-policy",
            str(policy),
            "--hosts",
            "host-a",
            "--start",
            START,
            "--end",
            END,
            "--missing-evidence",
            "  Need more logs  ",
            "--missing-evidence",
            "need MORE logs",
            "--ttp-hint",
            "t1059.001",
            "--ttp-hint",
            "T1059.001",
            "--max-iterations",
            "0",
            "--chroma",
            str(tmp_path / "chroma"),
            "--output",
            str(output_path),
        ],
    )

    assert run_layer1_pipeline.main() == 0
    result = json.loads(output_path.read_text(encoding="utf-8"))

    assert result["input_merge"] == {
        "stage_b": {"missing_evidence_count": 0, "ttp_hint_count": 1},
        "cli": {"missing_evidence_count": 2, "ttp_hint_count": 2},
        "merged": {"missing_evidence_count": 1, "ttp_hint_count": 1},
    }
    assert [match["technique_id"] for match in result["ttp_matches"]] == ["T1059.001"]
    assert any("Need more logs" in item for item in result["declared_uncertainties"])
    assert any(entry["step"] == "input_merge" for entry in result["audit_trail"])


def test_external_inputs_merge_with_fake_stage_b_and_ungrounded_hint_is_declared(
    tmp_path, monkeypatch
):
    from verdict.perception.enrichment import ExplainedIncident, TTPHint

    db, manifest, policy = write_run_files(tmp_path)
    stage_b_result = ExplainedIncident(
        incident_id="stage-b-incident",
        summary="Stage B summary",
        missing_evidence=["Need audit logs", "Shared gap"],
        ttp_hints=[
            TTPHint(
                technique_id="T1059.001",
                evidence_event_ids=["E1"],
            )
        ],
    )
    monkeypatch.setattr(
        orchestrator_module.Enricher,
        "enrich",
        lambda _self, _incident: stage_b_result,
    )

    class FakeProvider:
        external = True

        def chat_json(self, system, user, retries=0):
            raise AssertionError("Stage B is replaced by the fake; planner should not run")

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        missing_evidence=["need AUDIT logs", "CLI gap"],
        ttp_hints=["t1059.001", "T1003.001"],
        allow_external=True,
        allow_empty_rag=True,
        llm=FakeProvider(),
        max_iterations=0,
        chroma_path=str(tmp_path / "chroma"),
    ).run()

    assert result["input_merge"] == {
        "stage_b": {"missing_evidence_count": 2, "ttp_hint_count": 1},
        "cli": {"missing_evidence_count": 2, "ttp_hint_count": 2},
        "merged": {"missing_evidence_count": 3, "ttp_hint_count": 2},
    }
    assert [match["technique_id"] for match in result["ttp_matches"]] == ["T1059.001"]
    assert any("CLI ATT&CK hint T1003.001" in item
               for item in result["declared_uncertainties"])
    assert any("Need audit logs" in item for item in result["declared_uncertainties"])
    assert result["rag_readiness"]["status"] == "empty_allowed"
    assert result["rag_readiness"]["collections"] == {
        "mitre_attack": 0,
        "lab_context": 0,
        "shared_store": 0,
    }
    assert any(entry["step"] == "rag_preflight" for entry in result["audit_trail"])
    assert any(entry["step"] == "shared_store_read" for entry in result["audit_trail"])


def test_external_enrichment_rejects_empty_required_rag_before_llm_call(
    tmp_path, monkeypatch
):
    db, manifest, policy = write_run_files(tmp_path)
    enrich_called = False

    def fail_if_called(_self, _incident):
        nonlocal enrich_called
        enrich_called = True
        raise AssertionError("RAG preflight must run before external enrichment")

    monkeypatch.setattr(orchestrator_module.Enricher, "enrich", fail_if_called)
    with pytest.raises(ValueError, match="requires populated RAG collections"):
        Layer1Orchestrator(
            db=db,
            manifest=manifest,
            inventory_policy=policy,
            authorized_hosts={"host-a"},
            start=START,
            end=END,
            allow_external=True,
            llm=object(),
            chroma_path=str(tmp_path / "empty-chroma"),
        ).run()

    assert enrich_called is False


def test_cli_passes_allow_empty_rag_to_orchestrator(tmp_path, monkeypatch):
    db, manifest, policy = write_run_files(tmp_path)
    captured = {}

    class FakeOrchestrator:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def run(self):
            return {"result": "ok"}

    monkeypatch.setattr(run_layer1_pipeline, "Layer1Orchestrator", FakeOrchestrator)
    output_path = tmp_path / "result.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_layer1_pipeline.py",
            str(db),
            "--manifest",
            str(manifest),
            "--inventory-policy",
            str(policy),
            "--hosts",
            "host-a",
            "--start",
            START,
            "--end",
            END,
            "--allow-empty-rag",
            "--output",
            str(output_path),
        ],
    )

    assert run_layer1_pipeline.main() == 0
    assert captured["allow_empty_rag"] is True
    assert json.loads(output_path.read_text(encoding="utf-8")) == {"result": "ok"}


def test_raw_payload_rejects_non_standard_json_constants(tmp_path):
    db, _, _ = write_run_files(tmp_path)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE raw_events SET payload=? WHERE event_id=?",
            ('{"value": NaN}', "canonical-1"),
        )

    events, stats = orchestrator_module._load_raw_events(
        db, frozenset({"host-a"}), START, END
    )
    assert events == []
    assert stats["invalid_payload_json_count"] == 1


def test_raw_loader_rejects_invalid_canonical_timestamp(tmp_path):
    db, _, _ = write_run_files(tmp_path)
    with sqlite3.connect(db) as connection:
        connection.execute(
            "UPDATE raw_events SET timestamp=? WHERE event_id=?",
            ("2026-01-01T10:02:invalidZ", "canonical-1"),
        )

    events, stats = orchestrator_module._load_raw_events(
        db, frozenset({"host-a"}), START, END
    )

    assert events == []
    assert stats["candidate_row_count"] == 1
    assert stats["scoped_row_count"] == 0
    assert stats["invalid_canonical_timestamp_count"] == 1


def test_output_redacts_and_minimizes_retrieved_evidence(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)
    with sqlite3.connect(db) as connection:
        payload = json.loads(
            connection.execute(
                "SELECT payload FROM raw_events WHERE event_id='canonical-1'"
            ).fetchone()[0]
        )
        payload["data"]["win"]["eventdata"]["commandLine"] = (
            "powershell.exe -pass command-secret"
        )
        payload["credentials"] = {
            "password": "payload-secret",
            "token": "payload-token",
            "access_token": "access-token-secret",
            "ntlm_hash": "0123456789abcdef0123456789abcdef",
        }
        connection.execute(
            "UPDATE raw_events SET payload=? WHERE event_id='canonical-1'",
            (json.dumps(payload),),
        )
    policy_data = json.loads(policy.read_text(encoding="utf-8"))
    policy_data["database_sha256"] = file_sha256(db)
    policy.write_text(json.dumps(policy_data), encoding="utf-8")

    def run(include_raw_payloads=False):
        return Layer1Orchestrator(
            db=db,
            manifest=manifest,
            inventory_policy=policy,
            authorized_hosts={"host-a"},
            start=START,
            end=END,
            chroma_path=str(tmp_path / f"chroma-{include_raw_payloads}"),
            include_raw_payloads=include_raw_payloads,
        ).run()

    minimized = run()
    evidence = minimized["nona_collection"]["retrieved_evidence"][0]
    assert minimized["raw_payload_included"] is False
    assert "payload" not in evidence
    assert evidence["event_id"] == "canonical-1"
    assert "command-secret" not in json.dumps(minimized)
    assert "command_line" in evidence
    assert "payload-secret" not in json.dumps(minimized)

    included = run(include_raw_payloads=True)
    included_evidence = included["nona_collection"]["retrieved_evidence"][0]
    assert included["raw_payload_included"] is True
    assert included_evidence["payload"]["credentials"] == {
        "password": "[REDACTED]",
        "token": "[REDACTED]",
        "access_token": "[REDACTED]",
        "ntlm_hash": "[REDACTED]",
    }
    assert "command-secret" not in json.dumps(included)
    assert "payload-secret" not in json.dumps(included)
    assert "access-token-secret" not in json.dumps(included)
    assert "0123456789abcdef0123456789abcdef" not in json.dumps(included)


def test_exception_audit_is_redacted_in_orchestrator_output(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)

    class BrokenReader:
        def get_confirmed_techniques(self, incident_id=None):
            raise RuntimeError("password=seeded-audit-secret")

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        chroma_path=str(tmp_path / "chroma"),
        shared_store=BrokenReader(),
    ).run()
    audit_json = json.dumps(result["audit_trail"])
    error_entry = next(
        entry for entry in result["audit_trail"]
        if entry["step"] == "prior_techniques_unavailable"
    )

    assert error_entry["metadata"]["error_type"] == "RuntimeError"
    assert "seeded-audit-secret" not in audit_json
    assert "seeded-audit-secret" not in json.dumps(result)


def test_external_enrichment_provider_failure_falls_back_and_declares_uncertainty(tmp_path):
    from verdict.common.llm_client import LLMProviderError

    db, manifest, policy = write_run_files(tmp_path)

    class BrokenProvider:
        external = True

        def chat_json(self, system, user):
            raise LLMProviderError("Authorization: Bearer seeded-provider-secret")

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        chroma_path=str(tmp_path / "chroma"),
        allow_external=True,
        allow_empty_rag=True,
        llm=BrokenProvider(),
    ).run()
    fallback = next(
        entry for entry in result["audit_trail"]
        if entry["step"] == "stage_b_enrichment_fallback"
    )

    assert fallback["metadata"]["status"] == "fallback"
    assert fallback["metadata"]["error_type"] == "LLMProviderError"
    assert "seeded-provider-secret" not in json.dumps(result)
    assert result["stage_b_validation_notes"] == [
        "External enrichment failed; deterministic local fallback used."
    ]
    assert any("Stage B enrichment was unavailable" in item
               for item in result["declared_uncertainties"])


def test_external_enrichment_schema_failure_falls_back(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)

    class MalformedProvider:
        external = True

        def chat_json(self, system, user):
            return {"summary": 42, "likely_benign": "false", "missing_evidence": []}

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        chroma_path=str(tmp_path / "chroma"),
        allow_external=True,
        allow_empty_rag=True,
        llm=MalformedProvider(),
    ).run()

    assert result["route_to"] in {"layer_2", "layer_3"}
    assert "Stage B enrichment was unavailable" in result["declared_uncertainties"][-1]
    assert result["stage_b_validation_notes"]
    assert any(entry["step"] == "stage_b_enrichment_fallback"
               for entry in result["audit_trail"])


def test_external_enrichment_does_not_swallow_programming_errors(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)

    class ProgrammingBug:
        external = True

        def chat_json(self, system, user):
            raise AttributeError("unexpected programming bug")

    orchestrator = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        chroma_path=str(tmp_path / "chroma"),
        allow_external=True,
        allow_empty_rag=True,
        llm=ProgrammingBug(),
    )

    with pytest.raises(AttributeError, match="unexpected programming bug"):
        orchestrator.run()


def test_adapter_does_not_ground_fetched_noise_without_explicit_opt_in():
    from verdict.layer1_perception.perception_adapter import PerceptionFetcher, run_perception
    from verdict.perception.schemas import PerceptionOutput

    def row(event_id: str, image: str, *, noise: bool = False) -> dict[str, object]:
        payload = {
            "agent": {"name": "host-a"},
            "rule": {
                "level": 12 if noise else 3,
                "description": "GHOSTS process" if noise else "Initial process",
                "mitre": {"id": ["T1059"]} if noise else {"id": []},
            },
            "data": {
                "win": {
                    "system": {
                        "providerName": "Microsoft-Windows-Sysmon",
                        "eventID": "1",
                    },
                    "eventdata": {
                        "image": image,
                        "processId": "100",
                        "commandLine": "process.exe",
                    },
                }
            },
        }
        return {
            "event_id": event_id,
            "source": "wazuh",
            "host": "host-a",
            "timestamp": "2026-01-01T10:02:00.000000Z",
            "payload": json.dumps(payload),
        }

    class FakeCollector:
        incident_id = "noise-incident"

        def __init__(self) -> None:
            self.active_hosts = {"host-a"}
            self.initial_evidence = {"initial": row("initial", r"C:\Windows\notepad.exe")}
            self.retrieved_evidence = {}

        def collect_raw(
            self,
            incident_id: str,
            hosts: list[str],
            missing_evidence: list[str],
            iteration: int,
        ) -> dict[str, object]:
            fetched = row(
                "fetched-noise",
                r"C:\Program Files\selenium-manager.exe",
                noise=True,
            )
            self.retrieved_evidence[fetched["event_id"]] = fetched
            return {
                "raw_events": [fetched],
                "remaining_missing_evidence": [],
                "pivoted_hosts": [],
                "audit": [],
                "pivot_candidates": [],
                "refinement_reports": [],
                "planner_usage": {},
            }

    def execute(allow_noise_grounding: bool) -> PerceptionOutput:
        fetcher = PerceptionFetcher(FakeCollector())
        return run_perception(
            fetcher,
            summary="Noise grounding test",
            missing_evidence=["Need corroborating telemetry"],
            ttp_hints=[
                {
                    "technique_id": "T1059",
                    "supporting_event_ids": ["fetched-noise"],
                }
            ],
            allow_noise_grounding=allow_noise_grounding,
        )

    default_output = execute(False)
    assert default_output.ttp_matches == []
    assert any("T1059" in item and "flagged as noise" in item
               for item in default_output.declared_uncertainties)
    noise_entry = next(
        entry for entry in default_output.timeline
        if entry.event_ids == ["fetched-noise"]
    )
    assert noise_entry.is_benign_noise is True

    opted_in_output = execute(True)
    assert opted_in_output.ttp_matches[0].supporting_event_ids == ["fetched-noise"]


def test_offline_unsupported_gap_remains_declared(tmp_path):
    db, manifest, policy = write_run_files(tmp_path)
    gap = "Whether the observed executable is authorized"
    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        missing_evidence=[gap],
        chroma_path=str(tmp_path / "chroma"),
        max_iterations=0,
    ).run()

    assert result["evidence_sufficient"] is False
    assert len(result["declared_uncertainties"]) == 1
    assert gap in result["declared_uncertainties"][0]
    assert result["nona_collection"]["remaining_gaps"] == result["declared_uncertainties"]


class FakePlannerClient:
    external = True

    def __init__(self):
        self.usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0}
        self.payloads = []

    def chat_json(self, system, user, retries=0):
        self.payloads.append(json.loads(user))
        self.usage["calls"] += 1
        return {
            "resolutions": [
                {"gap": "Need DNS evidence", "evidence_groups": ["group-1"]},
            ],
        }


def _capture_layer1_components(monkeypatch):
    captured = {}
    real_collector = orchestrator_module.EvidenceCollector
    real_fetcher = orchestrator_module.PerceptionFetcher

    def collector(*args, **kwargs):
        instance = real_collector(*args, **kwargs)
        captured["collector"] = instance
        return instance

    def fetcher(*args, **kwargs):
        instance = real_fetcher(*args, **kwargs)
        captured["fetcher"] = instance
        return instance

    monkeypatch.setattr(orchestrator_module, "EvidenceCollector", collector)
    monkeypatch.setattr(orchestrator_module, "PerceptionFetcher", fetcher)
    return captured


def test_offline_orchestrator_disables_planner_and_connects_local_reviewer(
    tmp_path, monkeypatch
):
    db, manifest, policy = write_run_files(tmp_path)
    captured = _capture_layer1_components(monkeypatch)
    external_client = FakePlannerClient()

    Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        planner_client=external_client,
        chroma_path=str(tmp_path / "chroma"),
        max_iterations=0,
    ).run()

    collector = captured["collector"]
    assert collector.plans_left == 0
    assert collector.client is None
    assert collector.allow_external_planner is False
    assert external_client.payloads == []
    assert isinstance(captured["fetcher"].local_reviewer, LocalFieldReviewer)
    assert captured["fetcher"].local_reviewer.evidence_map == {"E1": "canonical-1"}
    assert callable(captured["fetcher"].assessor)


def test_external_orchestrator_wires_planner_and_grounded_reassessment(
    tmp_path, monkeypatch
):
    db, manifest, policy = write_run_files(tmp_path)
    captured = _capture_layer1_components(monkeypatch)
    client = FakePlannerClient()
    monkeypatch.setattr(
        orchestrator_module.Enricher,
        "enrich",
        lambda _self, incident: ExplainedIncident(
            incident_id=incident.incident_id,
            summary="Synthetic incident",
            missing_evidence=[],
        ),
    )

    result = Layer1Orchestrator(
        db=db,
        manifest=manifest,
        inventory_policy=policy,
        authorized_hosts={"host-a"},
        start=START,
        end=END,
        allow_external=True,
        allow_empty_rag=True,
        llm=client,
        planner_client=client,
        chroma_path=str(tmp_path / "chroma"),
        max_iterations=0,
    ).run()

    collector = captured["collector"]
    fetcher = captured["fetcher"]
    assert collector.plans_left == 5
    assert collector.client is client
    assert collector.allow_external_planner is True
    assert isinstance(fetcher.local_reviewer, LocalFieldReviewer)
    assert fetcher.assessor is not None

    assert result["nona_collection"]["semantic_reassessment_audit"] == []
    collector.retrieved_evidence["retrieved-event-2"] = {
        "event_id": "retrieved-event-2",
        "source": "wazuh",
        "host": "host-a",
        "timestamp": START,
        "payload": json.dumps({"data": {"event_type": "dns", "dest_ip": "198.51.100.10"}}),
    }
    decisions = fetcher.assessor(
        ["Need DNS evidence"], [], frozenset({"retrieved-event-2"})
    )

    assert decisions == {"Need DNS evidence": ["retrieved-event-2"]}
    assert "retrieved-event-2" not in json.dumps(client.payloads)
    assert "198.51.100.10" not in json.dumps(client.payloads)
