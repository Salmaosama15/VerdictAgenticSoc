"""NOna: bounded per-incident raw evidence collection (including automatic refinement)."""

import sqlite3
from copy import deepcopy
from datetime import datetime, timedelta

from verdict.common.scrub import exception_audit
from verdict.layer1_perception.cross_host import (
    HostInventory,
    authentication_context,
    peer_references,
)
from verdict.layer1_perception.deterministic_planner import select_queries
from verdict.layer1_perception.evidence_queries import build_library_query
from verdict.layer1_perception.gap_registry import GapRegistry
from verdict.layer1_perception.infrastructure_rank import (
    classify_evidence,
    discover_ranked_candidates,
)
from verdict.layer1_perception.investigation_context import (
    library_query_name,
    summarize_context,
)
from verdict.layer1_perception.planner_contract import PlannerContext
from verdict.layer1_perception.query_guard import QueryGuardError
from verdict.layer1_perception.query_planner import propose_plan
from verdict.layer1_perception.query_tools import unpack_payload
from verdict.layer1_perception.semantic_context import aggregate_evidence
from verdict.layer1_perception.shared_planner_client import (
    PlannerConfigurationError,
    usage_delta,
    usage_snapshot,
)
from verdict.layer1_perception.strict_query_guard import (
    MAX_ROWS,
    StrictQueryGuard,
    normalize_time,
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
        initial_events=(),
        client=None,
        allow_external_planner=False,
        query_budget=20,
        attempt_budget=30,
        row_budget=1000,
        planner_budget=5,
        max_plan_steps=3,
        inventory=None,
        pivot_budget=6,
        max_pivot_hosts=3,
        refinement_budget=8,
        max_refinement_depth=4,
        infrastructure_probe_hosts=(),
    ):
        if not isinstance(incident_id, str) or not incident_id.strip():
            raise ValueError("Incident identifier required")
        if type(row_budget) is not int or row_budget < 1:
            raise ValueError("Invalid row budget")
        if type(planner_budget) is not int or planner_budget < 0:
            raise ValueError("Invalid planner budget")
        if type(max_plan_steps) is not int or not 1 <= max_plan_steps <= 5:
            raise ValueError("Invalid per-gap planning step limit")
        self.max_plan_steps = max_plan_steps
        if type(pivot_budget) is not int or pivot_budget < 0:
            raise ValueError("Invalid pivot budget")
        if type(max_pivot_hosts) is not int or max_pivot_hosts < 0:
            raise ValueError("Invalid pivot host limit")
        if type(refinement_budget) is not int or refinement_budget < 0:
            raise ValueError("Invalid refinement budget")
        if type(max_refinement_depth) is not int or not 0 <= max_refinement_depth <= 8:
            raise ValueError("Invalid refinement depth")
        self.refinements_left = refinement_budget
        self.max_refinement_depth = max_refinement_depth
        self.refinement_reports = []
        self.store = store
        self.incident_id = incident_id
        self.client = client
        if type(allow_external_planner) is not bool:
            raise ValueError("External planner permission must be boolean")
        self.allow_external_planner = allow_external_planner
        self.context_references = {}
        self.planner_usage = {"calls": 0, "prompt_tokens": 0, "completion_tokens": 0}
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
        self.withheld_event_ids = set()
        self.initial_evidence = self._prepare_initial_events(initial_events)
        self.seen_event_ids.update(self.initial_evidence)
        self.pivots_left = pivot_budget
        self.max_pivot_hosts = max_pivot_hosts
        self.pivoted = set()
        self.attempted_pairs = set()
        self.attempted_pair_evidence = {}
        self.attempted_pivot_windows = {}
        # Trusted operator configuration only. One low-priority probe per incident.
        self.infrastructure_probe_hosts = frozenset(infrastructure_probe_hosts)
        if not self.infrastructure_probe_hosts <= store.authorized_hosts:
            raise QueryGuardError("Infrastructure probe exceeds authorized scope")
        self.infrastructure_probes_left = 1
        self.inventory = None
        if inventory is not None:
            if not isinstance(inventory, HostInventory):
                raise TypeError("Expected a trusted HostInventory")
            if not inventory.authorized_hosts <= store.authorized_hosts:
                raise QueryGuardError("Inventory exceeds authorized scope")
            # Snapshot trusted monitoring metadata; do not learn identities from a model.
            self.inventory = HostInventory(
                inventory.authorized_hosts,
                non_unique_addresses=inventory.non_unique_addresses,
            )
            for address, mapped_hosts in inventory.ip_to_hosts.items():
                for host in mapped_hosts:
                    self.inventory.register(host, address)
            for alias, mapped_hosts in inventory.alias_to_hosts.items():
                for host in mapped_hosts:
                    self.inventory.register_alias(host, alias)

    MAX_INITIAL_EVIDENCE = 500

    def _prepare_initial_events(self, events):
        """Accept already-ingested raw evidence only from a trusted incident caller."""
        seeds = {}
        for count, event in enumerate(events, start=1):
            if count > self.MAX_INITIAL_EVIDENCE:
                raise QueryGuardError("Initial evidence exceeds seed limit")
            if not isinstance(event, dict):
                raise QueryGuardError("Invalid initial evidence row")
            event_id = event.get("event_id")
            host = event.get("host")
            if not isinstance(event_id, str) or not event_id.strip():
                raise QueryGuardError("Initial evidence ID required")
            if not isinstance(host, str) or host.strip().lower() not in self.active_hosts:
                raise QueryGuardError("Initial evidence outside active hosts")
            if event.get("source") != "wazuh":
                raise QueryGuardError("Unsupported initial evidence source")
            timestamp = normalize_time(event.get("timestamp"))
            if not self.guard.scope_start <= timestamp <= self.guard.scope_end:
                raise QueryGuardError("Initial evidence outside investigation window")
            try:
                unpack_payload(event.get("payload"))
            except (TypeError, ValueError) as exc:
                raise QueryGuardError("Invalid initial evidence payload") from exc
            clean = {
                "event_id": event_id,
                "host": host.strip().lower(),
                "source": "wazuh",
                "timestamp": timestamp,
                "payload": deepcopy(event["payload"]),
            }
            if event_id in seeds and seeds[event_id] != clean:
                raise QueryGuardError("Conflicting initial evidence ID")
            seeds[event_id] = clean
        return seeds

    def _exhausted(self):
        return (
            self.guard.budget <= 0
            or self.guard.attempts_left <= 0
            or self.rows_left <= 0
        )

    def _context(self, gap_id, step=1):
        incident_evidence = {
            key: row for key, row in self.retrieved_evidence.items()
            if key not in self.withheld_event_ids and row["host"] in self.active_hosts
        }
        summary = summarize_context(
            self.initial_evidence, incident_evidence, self.audit, self.active_hosts
        )
        semantic, references = aggregate_evidence(
            {**self.initial_evidence, **incident_evidence}, self.active_hosts
        )
        summary["semantic_groups"] = semantic
        self.context_references[len(self.audit)] = references
        return PlannerContext(
            incident_id=self.incident_id,
            authorized_hosts=tuple(sorted(self.active_hosts)),
            scope_start=self.guard.scope_start,
            scope_end=self.guard.scope_end,
            open_gap_ids=(gap_id,),
            remaining_queries=self.guard.budget,
            remaining_attempts=self.guard.attempts_left,
            remaining_rows=self.rows_left,
            planning_step=step,
            remaining_planner_steps=min(self.plans_left, self.max_plan_steps - step),
            evidence_context=summary,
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

    def _can_retrieve(self, method):
        return not self._exhausted() and (method != "pivot" or self.pivots_left > 0)

    def _retrieve_once(self, query, gap_id, iteration, method, new_events, parent=None):
        if not self._can_retrieve(method):
            return False, None, None
        if method == "pivot":
            self.pivots_left -= 1
        details = {} if parent is None else {"refines_audit_index": parent}
        request = dict(query)
        request["limit"] = min(request.get("limit", 200), self.rows_left)
        try:
            approved = self.guard.check(request)
        except QueryGuardError as exc:
            # StrictQueryGuard emits fixed validation messages, not query payloads.
            error_details = exception_audit(exc)
            index = self._record(gap_id, iteration, method, "query_rejected",
                                 rejection_reason=error_details["error_message"],
                                 **error_details, **details)
            return False, None, index
        try:
            # IDs alone are not sufficient: their payload may still be needed for context.
            known = self.initial_evidence.keys() | self.retrieved_evidence.keys()
            result = self.store.retrieve(approved, known_event_ids=known)
        except (QueryGuardError, sqlite3.Error) as exc:
            index = self._record(
                gap_id,
                iteration,
                method,
                "retrieval_error",
                **exception_audit(exc),
                **details,
            )
            return False, approved, index

        events = result["events"]
        self.rows_left -= len(events)
        audit_index = self._record(
            gap_id,
            iteration,
            method,
            result["status"],
            host=approved["host"],
            tool=approved["tool"],
            query_name=library_query_name(approved),
            filter_fields=sorted(approved["filters"]),
            start=approved["start"],
            end=approved["end"],
            matched_count=result["matched_count"],
            total_matched_count=result.get("total_matched_count", result["matched_count"]),
            known_matched_count=result.get("known_matched_count", 0),
            returned_count=result["returned_count"],
            returned_event_ids=[event["event_id"] for event in events],
            query_signature=self.guard.trail[-1]["signature"],
            approved_limit=approved["limit"],
            **details,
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
        return added, approved, audit_index

    @staticmethod
    def _split_query(query):
        """Partition inclusive UTC microsecond timestamps without overlaps or omissions."""
        start = datetime.fromisoformat(query["start"])
        end = datetime.fromisoformat(query["end"])
        middle = start + (end - start) // 2
        right_start = middle + timedelta(microseconds=1)
        # Avoid tiny windows that cannot meaningfully reduce dense timestamp clusters.
        if min(middle - start, end - right_start) < timedelta(seconds=1):
            return None
        return (
            {**query, "end": middle.isoformat()},
            {**query, "start": right_start.isoformat()},
        )

    def _retrieve(self, query, gap_id, iteration, method, new_events):
        added, approved, index = self._retrieve_once(
            query, gap_id, iteration, method, new_events
        )
        if index is None or self.audit[index]["status"] != "refinement_required":
            return added
        report = {
            "root_audit_index": index,
            "original_start": approved["start"],
            "original_end": approved["end"],
            "original_matched_count": self.audit[index]["matched_count"],
            "original_total_matched_count": self.audit[index]["total_matched_count"],
            "original_known_matched_count": self.audit[index]["known_matched_count"],
            "child_audit_indices": [],
            "uncovered_windows": [],
        }
        # Each child keeps the approved source, host, filters and tool. Never enlarge scope.
        pending = [(approved, index, 0, True)]
        while pending:
            request, parent, depth, needs_split = pending.pop()
            reason = None
            if needs_split:
                count = self.audit[parent]["matched_count"]
                parts = self._split_query(request)
                if count > self.rows_left:
                    reason = "insufficient_row_budget"
                elif depth >= self.max_refinement_depth or parts is None:
                    reason = "refinement_resolution_limit"
                elif self.refinements_left <= 0 or not self._can_retrieve(method):
                    reason = "refinement_budget_exhausted"
                else:
                    # Chronological depth-first traversal; the right half is not discarded.
                    pending.extend((part, parent, depth + 1, False) for part in reversed(parts))
                    continue
            elif self.refinements_left <= 0 or not self._can_retrieve(method):
                reason = "refinement_budget_exhausted"
            else:
                self.refinements_left -= 1
                found, clean, child = self._retrieve_once(
                    request, gap_id, iteration, method, new_events, parent=parent
                )
                added = added or found
                report["child_audit_indices"].append(child)
                status = self.audit[child]["status"]
                if status in ("success", "no_evidence", "no_new_evidence"):
                    continue
                if status == "refinement_required":
                    pending.append((clean, child, depth, True))
                    continue
                reason = status
            report["uncovered_windows"].append({
                "start": request["start"], "end": request["end"], "reason": reason,
            })
        report["complete"] = not report["uncovered_windows"]
        report["retrieved_count"] = sum(
            self.audit[i].get("returned_count", 0) for i in report["child_audit_indices"]
        )
        self.refinement_reports.append(report)
        return added

    @staticmethod
    def _query_identity(query):
        return {key: value for key, value in query.items() if key != "limit"}

    def _fallback(self, gap_id, description, iteration, new_events, attempted=()):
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
                        "limit": MAX_ROWS,
                    },
                    self.active_hosts,
                    self.guard.scope_start,
                    self.guard.scope_end,
                )
                if self._query_identity(query) in attempted:
                    self._record(
                        gap_id, iteration, "planner", "fallback_already_attempted",
                        host=host, query_name=name,
                    )
                    continue
                if self._retrieve(query, gap_id, iteration, "fallback", new_events):
                    return

    def _peer_addresses(self, host):
        """Use only unique, trusted address mappings (bounded filter size)."""
        return sorted(
            address
            for address in self.inventory.ip_to_hosts
            if self.inventory.resolve(address) == host
        )[:20]

    def _pivot_windows(self, candidate, key_id):
        """Prefer security-relevant anchors and consider distinct bounded windows."""
        def key(observation):
            event_id = observation["event_id"]
            evidence = self.retrieved_evidence.get(event_id, self.initial_evidence.get(event_id))
            classification = classify_evidence(evidence["payload"])
            return (
                not classification["security_signal"],
                classification["context"] == "infrastructure",
                observation["timestamp"], event_id,
            )

        windows = []
        previous_ids = self.attempted_pair_evidence.get(key_id, set())
        previous_windows = self.attempted_pivot_windows.get(key_id, [])
        tick = timedelta(microseconds=1)
        for anchor in sorted(candidate["observations"], key=key):
            if anchor["event_id"] in previous_ids:
                continue
            center = datetime.fromisoformat(anchor["timestamp"])
            start = max(datetime.fromisoformat(self.guard.scope_start), center - timedelta(seconds=60))
            end = min(datetime.fromisoformat(self.guard.scope_end), center + timedelta(seconds=60))
            # New evidence can justify a fresh time region, not a repeat of an old query.
            if any(a <= center <= b for a, b in previous_windows):
                continue
            for a, b in previous_windows:
                if b < center:
                    start = max(start, b + tick)
                elif a > center:
                    end = min(end, a - tick)
            if end <= start:
                continue
            if any(start <= prior_end and end >= prior_start for _, prior_start, prior_end in windows):
                continue
            windows.append((anchor, start, end))
            if len(windows) == 3:
                break
        return windows

    def _try_pivot(self, candidate, iteration, new_events, *, auth_probe=False):
        source = candidate["observed_on"]
        target = candidate["candidate_host"]
        addresses = self._peer_addresses(source)
        aliases = sorted(
            alias for alias in self.inventory.alias_to_hosts
            if self.inventory.resolve_alias(alias) == source
        )[:20]
        mode = "authentication_probe" if auth_probe else "normal"
        key_id = (source, target, mode)
        requests = []
        if auth_probe and addresses:
            requests.append(("net_src", {
                "net_src": addresses,
                "provider": "Microsoft-Windows-Security-Auditing",
                "windows_event_id": ["4624", "4625", "4768", "4769"],
            }))
        elif addresses:
            requests.extend((field, {field: addresses}) for field in ("net_src", "net_dst"))
        if aliases:
            requests.append(("auth_workstation", {
                "auth_workstation": aliases,
                "provider": "Microsoft-Windows-Security-Auditing",
                "windows_event_id": ["4624", "4625"],
                "logon_type": ["3", "10"],
            }))
        if not requests:
            return "no_unique_peer_address"
        windows = self._pivot_windows(candidate, key_id)
        self.attempted_pair_evidence.setdefault(key_id, set()).update(candidate["evidence_ids"])
        if not windows:
            return "no_new_anchor_window"
        if auth_probe:
            self.infrastructure_probes_left -= 1
            windows = windows[:1]
        self.attempted_pairs.add((source, target))
        # Same guard and budgets; temporary permission only for trusted candidate.
        self.guard.authorized_hosts.add(target)
        try:
            for anchor, start, end in windows:
                self.attempted_pivot_windows.setdefault(key_id, []).append((start, end))
                for field, filters in requests:
                    if self._exhausted() or self.pivots_left <= 0:
                        return "no_related_telemetry_returned"
                    audit_start = len(self.audit)
                    pivot_events = []
                    self._retrieve(
                        {
                            "tool": "get_events", "host": target,
                            "start": start.isoformat(), "end": end.isoformat(),
                            "source": "wazuh", "filters": filters, "limit": MAX_ROWS,
                        },
                        None, iteration, "pivot", pivot_events,
                    )
                    entries = self.audit[audit_start:]
                    for entry in entries:
                        entry.update(
                            observed_on=source, candidate_host=target,
                            anchor_event_id=anchor["event_id"],
                            anchor_timestamp=anchor["timestamp"],
                            supporting_event_ids=list(candidate["evidence_ids"]),
                            peer_field=field, pivot_mode=mode,
                        )
                    returned_ids = {
                        event_id for entry in entries
                        for event_id in entry.get("returned_event_ids", [])
                    }
                    supported = {
                        event_id for event_id in returned_ids
                        if any(peer == source for _, _, peer in peer_references(
                            self.retrieved_evidence[event_id]["payload"], self.inventory
                        )) and (not auth_probe or authentication_context(
                            self.retrieved_evidence[event_id]["payload"]
                        ) in {"remote_logon", "kerberos"})
                    }
                    withheld = returned_ids - supported
                    self.withheld_event_ids.update(withheld)
                    for entry in entries:
                        entry["withheld_event_ids"] = sorted(
                            withheld.intersection(entry.get("returned_event_ids", []))
                        )
                    if supported:
                        new_events.extend(e for e in pivot_events if e["event_id"] in supported)
                        # Related telemetry is not proof of compromise.
                        self.active_hosts = self.active_hosts | {target}
                        self.pivoted.add(target)
                        return "related_telemetry_found"
        finally:
            if target not in self.active_hosts:
                self.guard.authorized_hosts.discard(target)
        return "no_related_telemetry_returned"

    def _pivot(self, iteration, new_events, gaps):
        if self.inventory is None:
            return [], []
        evidence = {key: row for key, row in {**self.initial_evidence, **self.retrieved_evidence}.items()
                    if key not in self.withheld_event_ids and row["host"] in self.active_hosts}
        candidates = discover_ranked_candidates(evidence, self.inventory)
        added = []
        auth_gap = any("authentication_events" in select_queries(gap) for gap in gaps)
        # Snapshot the candidates before querying: no recursive expansion in this call.
        for candidate in candidates:
            source = candidate["observed_on"]
            target = candidate["candidate_host"]
            auth_probe = candidate["priority_tier"] == 4
            mode = "authentication_probe" if auth_probe else "normal"
            key_id = (source, target, mode)
            if target in self.active_hosts:
                status = "already_active"
            elif source not in self.active_hosts or target not in self.store.authorized_hosts:
                status = "outside_scope"
            elif auth_probe and (
                not auth_gap or target not in self.infrastructure_probe_hosts
                or self.infrastructure_probes_left <= 0
            ):
                status = "infrastructure_deferred"
            elif set(candidate["evidence_ids"]) <= self.attempted_pair_evidence.get(key_id, set()):
                status = "already_attempted"
            elif (
                self._exhausted()
                or self.pivots_left <= 0
                or len(self.pivoted) >= self.max_pivot_hosts
            ):
                status = "budget_exhausted"
            else:
                status = self._try_pivot(candidate, iteration, new_events, auth_probe=auth_probe)
                if status == "related_telemetry_found":
                    added.append(target)
            candidate["pivot_status"] = status
            candidate["relationship_assessment"] = (
                "related_telemetry" if status == "related_telemetry_found" else "unverified"
            )
            candidate["malicious_lateral_movement_confirmed"] = False
        return candidates, added

    def _investigate_gap(self, gap_id, description, iteration, new_events):
        """Replan after no progress, hand new evidence back for reassessment.

        The per-gap step cap is subordinate to persistent incident budgets.
        No retrieval outcome or model stop closes an evidence gap.
        """
        attempted = []
        for step in range(1, self.max_plan_steps + 1):
            if self._exhausted():
                return
            if (
                self.client is None
                or (getattr(self.client, "external", True) and not self.allow_external_planner)
                or self.plans_left <= 0
            ):
                break
            self.plans_left -= 1
            before = usage_snapshot(self.client)
            try:
                plan = propose_plan(
                    self.client, self._context(gap_id, step), gap_id, description,
                    allow_external=self.allow_external_planner,
                )
            except PlannerConfigurationError:
                self._record(gap_id, iteration, "planner", "configuration_error", planning_step=step)
                raise
            finally:
                delta = usage_delta(before, usage_snapshot(self.client))
                for key, amount in delta.items():
                    self.planner_usage[key] += amount
            self._record(
                gap_id, iteration, "planner",
                "no_valid_plan" if plan is None else plan["action"], planning_step=step,
                provider_usage=delta,
            )
            if plan is None:
                break
            if plan["action"] == "stop":
                self._record(gap_id, iteration, "planner", plan["reason"], planning_step=step)
                return
            query = plan["query"]
            identity = self._query_identity(query)
            attempted.append(identity)
            if self._retrieve(query, gap_id, iteration, "llm", new_events):
                return
            # The next proposal observes the current retrieval audit and evidence summary.
        else:
            self._record(gap_id, iteration, "planner", "planning_step_limit_reached")
        if not self._exhausted():
            self._fallback(gap_id, description, iteration, new_events, attempted=attempted)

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
        refinement_start = len(self.refinement_reports)

        for gap_id, description in gaps.items():
            if self._exhausted():
                break
            self._investigate_gap(gap_id, description, iteration, new_events)

        candidates, added_hosts = self._pivot(iteration, new_events, gaps.values()) if gaps else ([], [])
        return {
            "raw_events": new_events,
            "initial_evidence_ids": sorted(self.initial_evidence),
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
            "planner_usage": dict(self.planner_usage),
            "context_references": {
                index: refs for index, refs in self.context_references.items() if index >= audit_start
            },
            "remaining_refinements": self.refinements_left,
            "refinement_reports": self.refinement_reports[refinement_start:],
        }
