import json
import sqlite3

from verdict.layer1_perception.run_scope import file_sha256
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
    assert result["iterations_used"] <= 1
    assert result["evidence_sufficient"] is True
    assert result["route_to"] in {"layer_2", "layer_3"}
    assert isinstance(result["timeline"], list)
    assert isinstance(result["audit_trail"], list)
