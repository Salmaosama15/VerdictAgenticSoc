"""NOna: bounded per-incident raw evidence collection (stages 1 and 2)."""

import sqlite3
from datetime import datetime, timedelta

from verdict.layer1_perception.cross_host import HostInventory
from verdict.layer1_perception.deterministic_planner import select_queries
from verdict.layer1_perception.evidence_queries import build_library_query
from verdict.layer1_perception.gap_registry import GapRegistry
from verdict.layer1_perception.infrastructure_rank import (
    classify_evidence,
    discover_ranked_candidates,
)
from verdict.layer1_perception.planner_contract import PlannerContext
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.query_planner import propose_plan
from verdict.layer1_perception.strict_query_guard import (
    StrictQueryGuard,
    validate_scoped_query,
)


class EvidenceCollector:
    """One instance per incident. Store and window come from trusted configuration.

    This stage returns raw evidence, not Carol's normalized event contract.
    It never closes gaps or writes to the telemetry database.
    """

    def __init__(
        self,
        store,
        incident_id,
        initial_hosts,
        window_start,
        window_end,
        *,
        initial_event_ids=(),
        client=None,
        query_budget=20,
        attempt_budget=30,
        row_budget=1000,
        planner_budget=5,
        inventory=None,
        pivot_budget=6,
        max_pivot_hosts=3,
    ):
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("Incident identifier required")
        if type(row_budget) is not int or row_budget < 1:
            raise ValueError("Invalid row budget")
        if type(planner_budget) is not int or planner_budget < 0:
            raise ValueError("Invalid planner budget")
        if type(pivot_budget) is not int or pivot_budget < 0:
            raise ValueError("Invalid pivot budget")
        if type(max_pivot_hosts) is not int or max_pivot_hosts < 0:
            raise ValueError("Invalid pivot host limit")
        self.store = store
        self.incident_id = incident_id
        self.client = client
        self.active_hosts = frozenset(h.strip().lower() for h in initial_hosts)
        if not self.active_hosts or not self.active_hosts <= store.authorized_hosts:
            raise QueryGuardError("Invalid initial incident hosts")
        window = validate_scoped_query(
            {
                "tool": "get_events",
                "host": min(self.active_hosts),
                "start": window_start,
                "end": window_end,
            },
            store.authorized_hosts,
            store.scope_start,
            store.scope_end,
        )
        self.guard = StrictQueryGuard(
            self.active_hosts,
            window["start"],
            window["end"],
            query_budget=query_budget,
            attempt_budget=attempt_budget,
        )
        self.registry = GapRegistry()
        self.rows_left = row_budget
        self.plans_left = planner_budget
        self.seen_event_ids = set(initial_event_ids)
        self.audit = []
        self.provenance = {}
        self.retrieved_evidence = {}
        self.pivots_left = pivot_budget
        self.max_pivot_hosts = max_pivot_hosts
        self.pivoted = set()
        self.attempted_pairs = set()
        self.inventory = None
        if inventory is not None:
            if not isinstance(inventory, HostInventory):
                raise TypeError("Expected a trusted HostInventory")
            if not inventory.authorized_hosts <= store.authorized_hosts:
                raise QueryGuardError("Inventory exceeds authorized scope")
            # Snapshot trusted monitoring metadata; do not learn identities from a model.
            self.inventory = HostInventory(inventory.authorized_hosts)
            for address, mapped_hosts in inventory.ip_to_hosts.items():
                for host in mapped_hosts:
                    self.inventory.register(host, address)

    def _exhausted(self):
        return (
            self.guard.budget <= 0
            or self.guard.attempts_left <= 0
            or self.rows_left <= 0
        )

    def _context(self, gap_id):
        return PlannerContext(
            incident_id=self.incident_id,
            authorized_hosts=tuple(sorted(self.active_hosts)),
            scope_start=self.guard.scope_start,
            scope_end=self.guard.scope_end,
            open_gap_ids=(gap_id,),
            remaining_queries=self.guard.budget,
            remaining_attempts=self.guard.attempts_left,
        )

    def _record(self, gap_id, iteration, method, status, **details):
        entry = {
            "gap_id": gap_id,
            "iteration": iteration,
            "method": method,
            "status": status,
            **details,
        }
        entry["audit_index"] = len(self.audit)
        self.audit.append(entry)
        return entry["audit_index"]

    def _retrieve(self, query, gap_id, iteration, method, new_events):
        if self._exhausted():
            return False
        request = dict(query)
        request["limit"] = min(request.get("limit", 200), self.rows_left)
        try:
            approved = self.guard.check(request)
        except QueryGuardError:
            self._record(gap_id, iteration, method, "query_rejected")
            return False
        try:
            result = self.store.retrieve(approved)
        except (QueryGuardError, sqlite3.Error):
            self._record(gap_id, iteration, method, "retrieval_error")
            return False

        events = result["events"]
        self.rows_left -= len(events)
        audit_index = self._record(
            gap_id,
            iteration,
            method,
            result["status"],
            host=approved["host"],
            tool=approved["tool"],
            start=approved["start"],
            end=approved["end"],
            matched_count=result["matched_count"],
            returned_count=result["returned_count"],
            returned_event_ids=[event["event_id"] for event in events],
            query_signature=self.guard.trail[-1]["signature"],
        )
        added = False
        for event in events:
            event_id = event["event_id"]
            self.provenance.setdefault(event_id, []).append(audit_index)
            self.retrieved_evidence[event_id] = event
            if event_id not in self.seen_event_ids:
                self.seen_event_ids.add(event_id)
                new_events.append(event)
                added = True
        return added

    def _fallback(self, gap_id, description, iteration, new_events):
        for host in sorted(self.active_hosts):
            for name in select_queries(description):
                if self._exhausted():
                    return
                query = build_library_query(
                    {
                        "query_name": name,
                        "host": host,
                        "start": self.guard.scope_start,
                        "end": self.guard.scope_end,
                    },
                    self.active_hosts,
                    self.guard.scope_start,
                    self.guard.scope_end,
                )
                if self._retrieve(query, gap_id, iteration, "fallback", new_events):
                    return

    def _peer_addresses(self, host):
        """Use only unique, trusted address mappings (bounded filter size)."""
        return sorted(
            address
            for address in self.inventory.ip_to_hosts
            if self.inventory.resolve(address) == host
        )[:20]

    def _pivot_window(self, candidate):
        """Choose an evidenced timestamp, prioritizing security signals over volume."""

        def key(observation):
            evidence = self.retrieved_evidence[observation["event_id"]]
            signal = classify_evidence(evidence["payload"])["security_signal"]
            return (not signal, observation["timestamp"], observation["event_id"])

        anchor = min(candidate["observations"], key=key)
        center = datetime.fromisoformat(anchor["timestamp"])
        start = max(datetime.fromisoformat(self.guard.scope_start), center - timedelta(seconds=60))
        end = min(datetime.fromisoformat(self.guard.scope_end), center + timedelta(seconds=60))
        return anchor, start.isoformat(), end.isoformat()

    def _try_pivot(self, candidate, iteration, new_events):
        source = candidate["observed_on"]
        target = candidate["candidate_host"]
        addresses = self._peer_addresses(source)
        if not addresses:
            return "no_unique_peer_address"
        anchor, start, end = self._pivot_window(candidate)
        self.attempted_pairs.add((source, target))
        # Temporarily permit this evidence-supported host within the trusted allowlist.
        # Use the same guard instance; never reset duplicate or budget state.
        self.guard.authorized_hosts.add(target)
        try:
            for field in ("net_src", "net_dst"):
                if self._exhausted() or self.pivots_left <= 0:
                    break
                self.pivots_left -= 1
                self._retrieve(
                    {
                        "tool": "get_events",
                        "host": target,
                        "start": start,
                        "end": end,
                        "source": "wazuh",
                        "filters": {field: addresses},
                        "limit": 100,
                    },
                    None,
                    iteration,
                    "pivot",
                    new_events,
                )
                entry = self.audit[-1]
                entry.update(
                    observed_on=source,
                    candidate_host=target,
                    anchor_event_id=anchor["event_id"],
                    anchor_timestamp=anchor["timestamp"],
                    supporting_event_ids=list(candidate["evidence_ids"]),
                    peer_field=field,
                )
                if entry.get("returned_count", 0) > 0:
                    # A reciprocal telemetry reference is not proof of compromise.
                    self.active_hosts = self.active_hosts | {target}
                    self.pivoted.add(target)
                    return "related_telemetry_found"
        finally:
            if target not in self.active_hosts:
                self.guard.authorized_hosts.discard(target)
        return "no_related_telemetry_returned"

    def _pivot(self, iteration, new_events):
        if self.inventory is None:
            return [], []
        candidates = discover_ranked_candidates(self.retrieved_evidence, self.inventory)
        added = []
        # Snapshot the candidates before querying: no recursive expansion in this call.
        for candidate in candidates:
            source = candidate["observed_on"]
            target = candidate["candidate_host"]
            if target in self.active_hosts:
                status = "already_active"
            elif source not in self.active_hosts or target not in self.store.authorized_hosts:
                status = "outside_scope"
            elif candidate["priority_tier"] == 4:
                status = "infrastructure_deferred"
            elif (source, target) in self.attempted_pairs:
                status = "already_attempted"
            elif (
                self._exhausted()
                or self.pivots_left <= 0
                or len(self.pivoted) >= self.max_pivot_hosts
            ):
                status = "budget_exhausted"
            else:
                status = self._try_pivot(candidate, iteration, new_events)
                if status == "related_telemetry_found":
                    added.append(target)
            candidate["pivot_status"] = status
        return candidates, added

    def collect_raw(self, incident_id, hosts, missing_evidence, iteration):
        """Collect raw rows with persistent limits and conservative gap handling."""
        if incident_id != self.incident_id:
            raise QueryGuardError("Collector belongs to a different incident")
        requested_hosts = {h.strip().lower() for h in hosts}
        if requested_hosts != self.active_hosts:
            raise QueryGuardError("Unexpected incident hosts")
        if type(iteration) is not int or iteration < 1:
            raise ValueError("Invalid iteration")
        gaps = self.registry.sync(missing_evidence)
        new_events = []
        audit_start = len(self.audit)

        for gap_id, description in gaps.items():
            if self._exhausted():
                break
            plan = None
            if self.client is not None and self.plans_left > 0:
                self.plans_left -= 1
                plan = propose_plan(self.client, self._context(gap_id), gap_id, description)
                self._record(
                    gap_id,
                    iteration,
                    "planner",
                    "no_valid_plan" if plan is None else plan["action"],
                )
            if plan is not None:
                if plan["action"] == "stop":
                    self._record(gap_id, iteration, "planner", plan["reason"])
                    continue
                if self._retrieve(plan["query"], gap_id, iteration, "llm", new_events):
                    continue
            self._fallback(gap_id, description, iteration, new_events)

        candidates, added_hosts = self._pivot(iteration, new_events) if gaps else ([], [])
        return {
            "raw_events": new_events,
            "remaining_missing_evidence": list(gaps.values()),
            "resolved_gaps": [],
            "pivoted_hosts": added_hosts,
            "active_hosts": sorted(self.active_hosts),
            "pivot_candidates": candidates,
            "remaining_pivots": self.pivots_left,
            "audit": self.audit[audit_start:],
            "remaining_queries": self.guard.budget,
            "remaining_attempts": self.guard.attempts_left,
            "remaining_rows": self.rows_left,
            "remaining_plans": self.plans_left,
        }
