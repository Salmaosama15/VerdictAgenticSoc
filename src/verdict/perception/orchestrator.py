from __future__ import annotations

import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from verdict.knowledge.vector_store import VectorStore
from verdict.layer1_perception.evidence_collector import EvidenceCollector
from verdict.layer1_perception.perception_adapter import PerceptionFetcher, run_perception
from verdict.layer1_perception.run_scope import open_run_scope
from verdict.perception.enrichment import (
    Enricher,
    ExplainedIncident,
    TTPHint,
    explained_to_pipeline_input,
    group_to_incident,
)


def _load_raw_events(db: Path, hosts: frozenset[str], start: str, end: str) -> list[dict[str, Any]]:
    rows = []
    connection = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only=ON")
        placeholders = ",".join("?" for _ in hosts)
        if not placeholders:
            return []
        records = connection.execute(
            "SELECT event_id,source,host,timestamp,payload "
            "FROM raw_events "
            "WHERE source=? AND host IN (" + placeholders + ") "
            "AND timestamp>=? AND timestamp<=? "
            "ORDER BY timestamp,event_id",
            ("wazuh", *sorted(hosts), start, end),
        )
        for record in records:
            event = dict(record)
            try:
                payload = json.loads(event["payload"]) if isinstance(event["payload"], str) else event["payload"]
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                event["payload"] = payload
                rows.append(event)
    finally:
        connection.close()
    return rows


def fallback_explained(
    incident_id: str,
    normalized_events: list[Any],
    missing_evidence: list[str],
) -> ExplainedIncident:
    """Create a strict offline Stage-B result without inventing unsupported gaps or TTP hints."""
    hints = []
    seen = set()
    for event in normalized_events:
        for technique in getattr(event, "mitre_ids", []) or []:
            technique = str(technique).strip().upper()
            event_id = getattr(event, "event_id", "")
            if technique and technique not in seen and event_id:
                seen.add(technique)
                hints.append(TTPHint(
                    technique_id=technique,
                    justification="Explicitly tagged in normalized telemetry",
                    evidence_event_ids=["E1"] if getattr(event, "event_id", "") else [],
                ))

    for hint in hints:
        hint.evidence_event_ids = [
            f"E{i + 1}" for i, event in enumerate(normalized_events)
            if getattr(event, "mitre_ids", []) and hint.technique_id in {
                str(value).upper() for value in event.mitre_ids
            }
        ]

    return ExplainedIncident(
        incident_id=incident_id,
        summary="Offline Layer 1 incident summary based on normalized telemetry.",
        attack_stage="unknown",
        likely_benign=False,
        confidence=0.0,
        ttp_hints=hints,
        missing_evidence=list(missing_evidence),
        context_refs=[],
        validation_notes=["Offline fallback did not use an external LLM"],
    )


class Layer1Orchestrator:
    def __init__(
        self,
        *,
        db: str | Path,
        manifest: str | Path,
        inventory_policy: str | Path,
        authorized_hosts: list[str] | set[str],
        start: str,
        end: str,
        incident_id: str | None = None,
        group_id: str | None = None,
        missing_evidence: list[str] | None = None,
        ttp_hints: list[Any] | None = None,
        allow_external: bool = False,
        chroma_path: str | None = None,
        llm: Any = None,
        shared_store: Any = None,
        reassessor: Any = None,
        max_iterations: int = 3,
    ) -> None:
        self.db = Path(db)
        self.manifest = Path(manifest)
        self.inventory_policy = Path(inventory_policy)
        self.authorized_hosts = authorized_hosts
        self.start = start
        self.end = end
        self.incident_id = incident_id
        self.group_id = group_id
        self.missing_evidence = list(missing_evidence or [])
        self.ttp_hints = list(ttp_hints or [])
        self.allow_external = allow_external
        self.chroma_path = chroma_path
        self.llm = llm
        self.shared_store = shared_store
        self.reassessor = reassessor
        self.max_iterations = max_iterations

    def run(self) -> dict[str, Any]:
        scope = open_run_scope(
            self.db,
            self.manifest,
            self.inventory_policy,
            authorized_hosts=self.authorized_hosts,
            start=self.start,
            end=self.end,
        )
        raw_events = _load_raw_events(self.db, scope.hosts, scope.start, scope.end)
        if not raw_events:
            raise ValueError("No authorized Perception telemetry in the selected run scope")

        try:
            from verdict.layer1_perception.preprocessor import run_pipeline
        except ImportError:
            repo_root = Path(__file__).resolve().parents[3]
            import verdict

            verdict.__path__.append(str(repo_root / "verdict"))
            sys.modules.pop("verdict.layer1_perception", None)
            sys.modules.pop("verdict.layer1_perception.preprocessor", None)
            from verdict.layer1_perception.preprocessor import run_pipeline

        normalized, groups = run_pipeline(raw_events)
        if not groups:
            raise ValueError("Stage A produced no incident groups")

        selected = None
        if self.group_id:
            selected = next((group for group in groups if group.group_id == self.group_id), None)
            if selected is None:
                raise ValueError("Requested incident group was not produced by Stage A")
        else:
            selected = max(groups, key=lambda group: (len(group.event_ids), group.group_id))

        selected_id = self.incident_id or selected.group_id
        incident = group_to_incident(selected, normalized)
        incident.incident_id = selected_id

        vector_store = (
            VectorStore(path=self.chroma_path)
            if self.chroma_path
            else VectorStore()
        )
        if self.shared_store is None:
            self.shared_store = vector_store

        enricher = Enricher(store=vector_store, llm=self.llm)
        if self.allow_external:
            if self.llm is None:
                raise ValueError("allow_external requires an explicitly supplied LLM client")
            explained = enricher.enrich(incident)
        else:
            explained = fallback_explained(
                selected_id,
                [event for event in normalized if event.event_id in set(selected.event_ids)],
                self.missing_evidence,
            )

        pipeline_input = explained_to_pipeline_input(incident, explained)
        pipeline_input.incident_id = selected_id
        if self.ttp_hints:
            pipeline_input.ttp_hints = list(self.ttp_hints)

        by_id = {event["event_id"]: event for event in raw_events}
        initial_events = [by_id[event_id] for event_id in selected.event_ids if event_id in by_id]
        if not initial_events:
            raise ValueError("Stage A group has no initial raw evidence rows")
        initial_host = str(initial_events[0].get("host", "")).strip().lower()
        if not initial_host:
            raise ValueError("Initial raw evidence has no host")

        collector = EvidenceCollector(
            scope.store,
            selected_id,
            [initial_host],
            scope.start,
            scope.end,
            initial_events=initial_events,
            inventory=scope.inventory,
            planner_budget=0,
        )
        fetcher = PerceptionFetcher(
            collector,
            reassessor=self.reassessor,
        )
        output = run_perception(
            fetcher,
            summary=pipeline_input.summary,
            missing_evidence=pipeline_input.missing_evidence,
            ttp_hints=pipeline_input.ttp_hints,
            context_refs=pipeline_input.context_refs,
            max_iterations=self.max_iterations,
            shared_store=self.shared_store,
            candidate_controls=pipeline_input.candidate_controls,
            generate_candidate_controls=True,
        )

        return {
            "run_id": scope.run_id,
            "stage_a": {
                "normalized_event_count": len(normalized),
                "group_count": len(groups),
                "selected_group_id": selected.group_id,
            },
            "incident_id": output.incident_id,
            "hosts": output.hosts,
            "iterations_used": output.iterations_used,
            "timeline": [asdict(entry) for entry in output.timeline],
            "ttp_matches": [asdict(match) for match in output.ttp_matches],
            "evidence_sufficient": output.evidence_sufficient,
            "declared_uncertainties": output.declared_uncertainties,
            "candidate_controls": [asdict(control) for control in output.candidate_controls],
            "controls_clear": output.controls_clear,
            "route_to": output.route_to,
            "context_refs": output.context_refs,
            "prior_confirmed_techniques": output.prior_confirmed_techniques,
            "audit_trail": output.audit_trail,
        }
