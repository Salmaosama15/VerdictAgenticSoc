
"""
VERDICT Task #6 - NOna Cross-Host Correlation.

Produces evidence-supported candidate hosts.

Does not execute queries, confirm compromises,
access ground truth or depend on attack names.
"""

import ipaddress
from collections import defaultdict

from verdict.layer1_perception.query_tools import extract_field, unpack_payload


def normalize_ip(value):
    """Normalize valid IP addresses."""

    try:
        ip = ipaddress.ip_address(str(value).strip())

        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped

        if (
            ip.is_loopback
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_link_local
        ):
            return None

        return str(ip)

    except ValueError:
        return None


class HostInventory:
    """
    Host identities supplied by trusted configuration
    or verified monitoring metadata.

    Ambiguous IP mappings are not accepted as
    unique host identities.
    """

    def __init__(self, authorized_hosts):

        self.authorized_hosts = {
            h.strip().lower()
            for h in authorized_hosts
        }

        self.ip_to_hosts = defaultdict(set)

    def register(self, host, address):

        host = host.strip().lower()

        if host not in self.authorized_hosts:
            return False

        address = normalize_ip(address)

        if address is None:
            return False

        self.ip_to_hosts[address].add(host)

        return True

    def resolve(self, address):

        address = normalize_ip(address)

        if address is None:
            return None

        hosts = self.ip_to_hosts.get(address, set())

        if len(hosts) != 1:
            return None

        return next(iter(hosts))


def discover_candidates(events, inventory):
    """
    Extract candidate host relationships from
    already-retrieved Wazuh evidence.

    Results are hypotheses requiring verification,
    not confirmed malicious relationships.
    """

    candidates = {}

    for event in events:

        if event.get("source") != "wazuh":
            continue

        event_id = event.get("event_id")
        host = event.get("host")
        timestamp = event.get("timestamp")

        if not event_id or not host or not timestamp:
            continue

        host = host.strip().lower()

        if host not in inventory.authorized_hosts:
            continue

        payload = unpack_payload(event["payload"])

        for field in ("net_src", "net_dst"):

            for address in extract_field(payload, field):

                related_host = inventory.resolve(address)

                if related_host is None:
                    continue

                if related_host == host:
                    continue

                key = (host, related_host)

                if key not in candidates:

                    candidates[key] = {
                        "observed_on": host,
                        "candidate_host": related_host,
                        "status": "unverified",
                        "evidence_ids": set(),
                        "observations": [],
                    }

                candidate = candidates[key]

                observation = {
                    "event_id": event_id,
                    "timestamp": timestamp,
                    "field": field,
                    "address": normalize_ip(address),
                }

                candidate["evidence_ids"].add(event_id)

                if observation not in candidate["observations"]:
                    candidate["observations"].append(
                        observation
                    )

    results = []

    for candidate in candidates.values():

        candidate["evidence_ids"] = sorted(
            candidate["evidence_ids"]
        )

        candidate["support_count"] = len(
            candidate["evidence_ids"]
        )

        results.append(candidate)

    return sorted(
        results,
        key=lambda c: (
            -c["support_count"],
            c["observed_on"],
            c["candidate_host"],
        ),
    )


# ==================================================
# NOna - Temporal host relationship corroboration
# ==================================================

from datetime import datetime


def parse_timestamp(value):

    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        raise ValueError("Timezone required")

    return dt.timestamp()


def corroborate_candidates(
    candidates,
    max_delta_seconds=60,
):
    """
    Identify reciprocal host references within
    a bounded time interval.

    Reciprocal references do not prove that the
    same network session or attack is involved.
    """

    if max_delta_seconds <= 0:
        raise ValueError("Invalid time tolerance")

    lookup = {
        (c["observed_on"], c["candidate_host"]): c
        for c in candidates
    }

    results = []

    for candidate in candidates:

        result = dict(candidate)

        result["corroboration"] = []
        result["relationship_status"] = (
            "single_sided_reference"
        )

        reverse = lookup.get((
            candidate["candidate_host"],
            candidate["observed_on"],
        ))

        if reverse is None:
            results.append(result)
            continue

        seen_pairs = set()

        for first in candidate["observations"]:

            for second in reverse["observations"]:

                if (
                    first["event_id"]
                    == second["event_id"]
                ):
                    continue

                delta = abs(
                    parse_timestamp(first["timestamp"])
                    - parse_timestamp(second["timestamp"])
                )

                if delta > max_delta_seconds:
                    continue

                key = (
                    first["event_id"],
                    second["event_id"],
                )

                if key in seen_pairs:
                    continue

                seen_pairs.add(key)

                result["corroboration"].append({
                    "first_event_id": first["event_id"],
                    "second_event_id": second["event_id"],
                    "time_delta_seconds": delta,
                })

        if result["corroboration"]:

            result["relationship_status"] = (
                "reciprocal_temporal_reference"
            )

        # Never infer compromise from correlation.
        result["status"] = "unverified"

        results.append(result)

    return results
