"""
verdict/layer1_perception/preprocessor.py

Layer 1 (Perception): translate heterogeneous Wazuh (Sysmon, Security,
PowerShell) and Suricata events into one NormalizedEvent schema, flag
benign noise without deleting anything, and group related events into
IncidentGroup objects.

CALDERA ground truth is NEVER read by this pipeline. It is read only by
tests, to check that real attack events are never marked as noise.

Design choices made here (also write these into docs/layer1/normalized_event.md):
  - MITRE_WINDOW_SECONDS = 60   (safety override: protect events near a MITRE-tagged alert)
  - GROUP_TIME_GAP_SECONDS = 300  (5 minutes, used by group_events(mode="time"))
  - group_events(mode="entity") groups by process tree / shared entities instead
    of pure time proximity (see the constants below), because on a dense
    single-host run a time-gap rule chains every event into ONE group.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


import yaml

logger = logging.getLogger("verdict.layer1")

MITRE_WINDOW_SECONDS = 60
GROUP_TIME_GAP_SECONDS = 300

# Design choice (added after validating against a real 9,050-event APT29 run,
# 2026-12-01): a MITRE-tagged event only anchors the protection window if its
# own rule_level is at least this high. Without this filter, EVERY event in a
# dense real run ended up "protected" (verified: 9,050/9,050, 100%), because
# Wazuh maps many routine, low-severity rules to generic MITRE techniques too
# -- not just genuine detections. That made the whole safety override useless
# (nothing could ever reach noise rules) and caused all events to merge into
# one incident group. Restricting the anchor to high-severity alerts keeps the
# override's actual intent: protect the real neighborhood of a genuine
# detection, not the entire file. Tune this based on the real rule_level
# distribution in your data (see the histogram the report script now prints).
MITRE_PROTECTION_MIN_LEVEL = 12

# Entity-based grouping (group_events(mode="entity")) constants.
ENTITY_LINK_GAP_SECONDS = 60     # shared user + external IP link must be this close in time
ORPHAN_ATTACH_SECONDS = 10       # events with no process id attach to the nearest process event within this
ORPHAN_RUN_GAP_SECONDS = 30      # leftover process-less events on a host group together if this close
# Time-window limits applied INSIDE each entity group (entity mode only). Without them, one
# long-running parent (e.g. an attack agent running steps for an hour) becomes one huge group.
GROUP_SPLIT_GAP_SECONDS = 120    # a pause longer than this inside a group starts a new group
GROUP_MAX_SPAN_SECONDS = 600     # a group never spans more than 10 minutes
GROUP_MAX_EVENTS = 500           # a group never holds more than 500 events
GENERIC_USERS = {"system", "network service", "local service", "anonymous logon"}
# Parents that spawn unrelated things (siblings). Linking a child to one of these would
# merge unrelated process trees (e.g. benign automation + the attack) into one group, so we do not.
GENERIC_PARENTS = {
    "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
    "userinit.exe", "smss.exe", "csrss.exe", "lsass.exe", "system", "taskhostw.exe",
    "sihost.exe", "runtimebroker.exe", "taskeng.exe", "wmiprvse.exe",
}

THIS_DIR = Path(__file__).resolve().parent
DEFAULT_FIELD_MAP = THIS_DIR / "field_map.yaml"
DEFAULT_NOISE_RULES = THIS_DIR / "noise_rules.yaml"
DEFAULT_BASELINE = THIS_DIR / "benign_baseline_fingerprints.json"


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

@dataclass
class NormalizedEvent:
    event_id: str
    ts: Optional[str]              # ISO 8601 UTC, or None if unparseable
    host: Optional[str]
    source_type: str               # wazuh_sysmon | wazuh_security | wazuh_powershell | wazuh_inventory | suricata | unknown
    event_kind: str                # process_create | network_connection | process_access | image_load | file_create | registry_event | dns_query | logon | script_block | flow | dns | alert | stats | unknown (see *_EVENT_KINDS)
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    parent_process_name: Optional[str] = None
    parent_process_id: Optional[int] = None
    command_line: Optional[str] = None
    user: Optional[str] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    rule_id: Optional[str] = None
    rule_description: Optional[str] = None
    rule_level: Optional[int] = None
    mitre_ids: List[str] = field(default_factory=list)
    is_noise: bool = False
    noise_reason: Optional[str] = None
    normalization_error: Optional[str] = None
    raw_ref: Optional[str] = None  # pointer back to the raw event (its own event_id/id)
    target_process_name: Optional[str] = None  # Sysmon 8/10: the process being accessed / injected into
    # --- context fields (added later, all optional) ---
    provider: Optional[str] = None            # Windows event provider, e.g. Microsoft-Windows-Sysmon
    event_code: Optional[str] = None          # Windows event id as text, e.g. "4688"
    signature: Optional[str] = None           # Suricata alert signature text
    signature_id: Optional[str] = None        # Suricata alert signature id
    signature_category: Optional[str] = None  # Suricata alert category
    dns_query: Optional[str] = None           # DNS name asked (Suricata dns)
    tls_sni: Optional[str] = None             # TLS server name (Suricata tls)
    http_host: Optional[str] = None           # HTTP host header (Suricata http)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IncidentGroup:
    group_id: str
    hosts: List[str]
    start_ts: Optional[str]
    end_ts: Optional[str]
    event_ids: List[str]
    shared_entities: Dict[str, List[str]]   # e.g. {"users": [...], "ips": [...]}
    group_reason: str
    counts: Dict[str, int]
    nearby_noise_event_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class IngestStats:
    raw_event_count: int
    normalized_event_count: int
    normalization_error_count: int
    missing_timestamp_count: int
    invalid_timestamp_count: int
    duplicate_event_id_count: int
    noise_event_count: int
    group_count: int

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _get_path(d: Dict[str, Any], dotted: str) -> Any:
    """Safe dotted-path getter. Returns None on any missing key or wrong type."""
    cur: Any = d
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _to_int(value: Any) -> Optional[int]:
    """Handle decimal PIDs (Sysmon) and hex-string PIDs (Security, e.g. '0x1df4')."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip()
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        logger.debug("Could not parse PID-like value: %r", value)
        return None


def _to_utc_iso(value: Any) -> Optional[str]:
    """Best-effort conversion of assorted timestamp formats to UTC ISO 8601."""
    if value is None:
        return None
    s = str(value).strip()
    fmts = [
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ]
    # Normalize a trailing 'Z' or '+0000' style suffix for strptime.
    normalized = s.replace("Z", "+0000")
    for fmt in fmts:
        try:
            dt = datetime.strptime(normalized, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            continue
    logger.debug("Unrecognized timestamp format: %r", value)
    return None


def _normalize_user(user: Optional[str]) -> Optional[str]:
    if not user:
        return user
    u = user.strip().lower()
    if "\\" in u:
        u = u.split("\\")[-1]
    return u


def _event_hash(raw: Dict[str, Any]) -> str:
    """Stable id for raw_ref / event_id fallback, matching collector.py's approach."""
    blob = json.dumps(raw, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:16]


_VALID_ESCAPE_OR_BACKSLASH = re.compile(r'\\(["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')


def _repair_json_escapes(line: str) -> str:
    """Double any backslash that is not part of a valid JSON escape (e.g. C:\\users\\x -> C:\\\\users)."""
    return _VALID_ESCAPE_OR_BACKSLASH.sub(lambda m: m.group(0) if m.group(1) else "\\\\", line)


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    """
    Read a .jsonl file. Normal lines are parsed as-is. A line with an invalid backslash
    escape (some sanitised exports have them) is repaired once and re-parsed; a line that
    still cannot be parsed is skipped. Counts of repaired/skipped lines are logged.
    """
    events: List[Dict[str, Any]] = []
    repaired = skipped = 0
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                try:
                    events.append(json.loads(_repair_json_escapes(line)))
                    repaired += 1
                except json.JSONDecodeError:
                    skipped += 1
    if repaired or skipped:
        logger.warning("load_jsonl(%s): %d line(s) repaired (invalid escapes), %d skipped (unparseable)",
                       path, repaired, skipped)
    return events


def load_field_map(path: Path = DEFAULT_FIELD_MAP) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_noise_rules(path: Path = DEFAULT_NOISE_RULES) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return data.get("rules", [])


# ---------------------------------------------------------------------------
# Step 1: classify + normalize
# ---------------------------------------------------------------------------

def classify_source(raw: Dict[str, Any]) -> str:
    """Decide source_type from provider / eventID / location / decoder."""
    provider = _get_path(raw, "data.win.system.providerName") or ""
    event_id = _get_path(raw, "data.win.system.eventID")
    location = (raw.get("location") or "").lower()
    decoder = _get_path(raw, "decoder.name") or ""
    event_type = _get_path(raw, "data.event_type")

    if event_type is not None or "suricata" in location or "suricata" in str(decoder).lower():
        return "suricata"
    if str(decoder).lower() in ("sca", "syscollector") or location in ("sca", "syscollector"):
        return "wazuh_inventory"      # scheduled compliance / inventory snapshots (not activity)
    if "sysmon" in provider.lower():
        return "wazuh_sysmon"
    if event_id in ("4688", "4689") or "security" in provider.lower():
        return "wazuh_security"
    if _get_path(raw, "data.win.eventdata.scriptBlockText") is not None or \
       "powershell" in provider.lower():
        return "wazuh_powershell"
    return "unknown"


SYSMON_EVENT_KINDS = {
    "1": "process_create", "3": "network_connection", "5": "process_terminate",
    "7": "image_load", "8": "create_remote_thread", "10": "process_access",
    "11": "file_create", "12": "registry_event", "13": "registry_event",
    "14": "registry_event", "22": "dns_query", "23": "file_delete",
}
SECURITY_EVENT_KINDS = {
    "4688": "process_create", "4689": "process_terminate",
    "4624": "logon", "4625": "logon_failure", "4634": "logoff", "4672": "special_privileges",
    "4698": "scheduled_task", "4702": "scheduled_task",
    "5379": "credential_read",       # Credential Manager credentials were read
    "4799": "group_enumeration",     # a security-enabled local group membership was enumerated
    "4798": "user_enumeration",      # a user's local group membership was enumerated
    "4648": "explicit_credential_logon",   # logon with explicit credentials (lateral movement signal)
    "4768": "kerberos_tgt", "4769": "kerberos_service_ticket", "4776": "ntlm_auth",
}


def classify_event_kind(raw: Dict[str, Any], source_type: str) -> str:
    event_id = str(_get_path(raw, "data.win.system.eventID") or "")
    event_type = _get_path(raw, "data.event_type")
    rule_id = _get_path(raw, "rule.id")

    if source_type == "suricata":
        return event_type or "unknown"
    if source_type == "wazuh_powershell":
        return "script_block"
    if source_type == "wazuh_inventory":
        d = str(_get_path(raw, "decoder.name") or raw.get("location") or "").lower()
        return "compliance_scan" if d == "sca" else "inventory_scan"
    if source_type == "wazuh_sysmon" and event_id in SYSMON_EVENT_KINDS:
        return SYSMON_EVENT_KINDS[event_id]
    if source_type == "wazuh_security" and event_id in SECURITY_EVENT_KINDS:
        return SECURITY_EVENT_KINDS[event_id]
    if event_id in ("1", "4688"):
        return "process_create"
    if event_id in ("3",):
        return "network_connection"
    if rule_id:
        return "alert"
    return "unknown"


def _clean_win_text(s: Optional[str]) -> Optional[str]:
    """Wazuh JSON doubles backslashes (C:\\\\Windows) and backslash-escapes quotes
    inside Windows event strings. Undo that so paths/command lines are readable
    and rule patterns can use normal Windows paths."""
    if not s or not isinstance(s, str):
        return s
    return s.replace('\\"', '"').replace("\\\\", "\\")


def _fill_context_fields(raw: Dict[str, Any], ev: NormalizedEvent) -> None:
    """Read provider / event code (Windows) and signature / DNS / TLS / HTTP names (Suricata)
    straight from the raw event. Only fills fields that exist; never overwrites."""
    provider = _get_path(raw, "data.win.system.providerName")
    code = _get_path(raw, "data.win.system.eventID")
    if provider is not None:
        ev.provider = str(provider)
    if code is not None:
        ev.event_code = str(code)
    if ev.source_type == "suricata":
        def text(path: str) -> Optional[str]:
            v = _get_path(raw, path)
            return None if v is None else str(v)
        ev.signature = text("data.alert.signature")
        ev.signature_id = text("data.alert.signature_id")
        ev.signature_category = text("data.alert.category")
        ev.dns_query = text("data.dns.rrname")
        ev.tls_sni = text("data.tls.sni")
        ev.http_host = text("data.http.hostname")


def _fill_sysmon_extras(raw: Dict[str, Any], ev: NormalizedEvent) -> None:
    """
    Fallbacks read straight from Sysmon eventdata so these events do not
    depend on field_map.yaml having an entry for every Sysmon event id.
    Only fills fields that are still empty; never overwrites field_map values.
    """
    if ev.source_type != "wazuh_sysmon":
        return
    ed = "data.win.eventdata."
    if ev.event_kind in ("process_access", "create_remote_thread"):
        ev.process_name = ev.process_name or _get_path(raw, ed + "sourceImage")
        ev.process_id = ev.process_id if ev.process_id is not None else _to_int(_get_path(raw, ed + "sourceProcessId"))
        ev.target_process_name = ev.target_process_name or _get_path(raw, ed + "targetImage")
    elif ev.process_name is None:
        ev.process_name = _get_path(raw, ed + "image")


def normalize(raw: Dict[str, Any], field_map: Optional[Dict[str, Any]] = None) -> NormalizedEvent:
    """
    Convert one raw event dict into a NormalizedEvent.
    Never raises: unknown shapes return a minimal event with event_kind='unknown'.
    """
    field_map = field_map or load_field_map()
    common = field_map.get("common", {})

    source_type = classify_source(raw)
    event_kind = classify_event_kind(raw, source_type)
    src_map = field_map.get(source_type, {})
    timestamp_value = _get_path(raw, common.get("timestamp", "timestamp"))
    normalized_timestamp = _to_utc_iso(timestamp_value)
    if timestamp_value is None:
        normalization_error = "missing_timestamp"
    elif normalized_timestamp is None:
        normalization_error = "invalid_timestamp"
    else:
        normalization_error = None

    raw_id = raw.get("id") or raw.get("event_id") or _event_hash(raw)

    try:
        event = NormalizedEvent(
            event_id=str(raw_id),
            ts=normalized_timestamp,
            host=_get_path(raw, common.get("host", "agent.name")),
            source_type=source_type,
            event_kind=event_kind,
            normalization_error=normalization_error,
            process_name=_get_path(raw, src_map.get("process_name", "")) if src_map.get("process_name") else None,
            process_id=_to_int(_get_path(raw, src_map.get("process_id", ""))) if src_map.get("process_id") else None,
            parent_process_name=_get_path(raw, src_map.get("parent_process_name", "")) if src_map.get("parent_process_name") else None,
            parent_process_id=_to_int(_get_path(raw, src_map.get("parent_process_id", ""))) if src_map.get("parent_process_id") else None,
            command_line=_get_path(raw, src_map.get("command_line", "")) if src_map.get("command_line") else None,
            user=_normalize_user(_get_path(raw, src_map.get("user", ""))) if src_map.get("user") else None,
            src_ip=_get_path(raw, src_map.get("src_ip", "")) if src_map.get("src_ip") else None,
            src_port=_to_int(_get_path(raw, src_map.get("src_port", ""))) if src_map.get("src_port") else None,
            dest_ip=_get_path(raw, src_map.get("dest_ip", "")) if src_map.get("dest_ip") else None,
            dest_port=_to_int(_get_path(raw, src_map.get("dest_port", ""))) if src_map.get("dest_port") else None,
            protocol=_get_path(raw, src_map.get("protocol", "")) if src_map.get("protocol") else None,
            rule_id=_get_path(raw, common.get("rule_id", "rule.id")),
            rule_description=_get_path(raw, common.get("rule_description", "rule.description")),
            rule_level=_to_int(_get_path(raw, common.get("rule_level", "rule.level"))),
            mitre_ids=_get_path(raw, common.get("mitre_ids", "rule.mitre.id")) or [],
            raw_ref=str(raw_id),
        )
        _fill_sysmon_extras(raw, event)
        _fill_context_fields(raw, event)
        event.process_name = _clean_win_text(event.process_name)
        event.parent_process_name = _clean_win_text(event.parent_process_name)
        event.target_process_name = _clean_win_text(event.target_process_name)
        event.command_line = _clean_win_text(event.command_line)
    except Exception as exc:
        logger.exception("normalize() failed on raw event, returning minimal event")
        event = NormalizedEvent(
            event_id=str(raw_id),
            ts=None,
            host=None,
            source_type=source_type,
            event_kind="unknown",
            normalization_error=f"normalization_failed:{type(exc).__name__}",
            raw_ref=str(raw_id),
        )
    return event


def ensure_unique_event_ids(events: List[NormalizedEvent]) -> int:
    """
    Wazuh's `id` is NOT unique (real run: 4,792 unique of 9,050). Make event_id
    unique by suffixing repeats with #<n> (in file order, so it is deterministic).
    raw_ref keeps the original Wazuh id. Returns how many events were renamed.
    """
    seen: Dict[str, int] = {}
    renamed = 0
    for ev in events:
        base = ev.event_id
        n = seen.get(base, 0)
        seen[base] = n + 1
        if n:
            ev.event_id = f"{base}#{n}"
            renamed += 1
    return renamed


# ---------------------------------------------------------------------------
# Step 2: safety override (runs BEFORE noise rules, always wins)
# ---------------------------------------------------------------------------

def _is_encoded_powershell(ev: NormalizedEvent) -> bool:
    if not ev.command_line:
        return False
    cl = ev.command_line.lower()
    return "-enc" in cl or "-encodedcommand" in cl


_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "100.64.0.0/10",      # Tailscale / CGNAT
    "fc00::/7",           # IPv6 private (ULA)
)]


def _is_external_ip(ip: Optional[str]) -> bool:
    """True only for genuinely external addresses.

    Loopback, link-local (fe80::, 169.254.), multicast (ff02::, 224.), unspecified,
    RFC1918, Tailscale CGNAT and IPv6 ULA all count as internal. Unparseable -> False.
    """
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    return not any(addr in net for net in _INTERNAL_NETS if net.version == addr.version)


def _touches_lsass(ev: NormalizedEvent) -> bool:
    for val in (ev.process_name, ev.parent_process_name, ev.command_line, ev.target_process_name):
        if val and "lsass" in val.lower():
            return True
    return False


def apply_safety_override(
    events: List[NormalizedEvent],
) -> None:
    """
    Mutates events in place: sets a protective flag that noise rules must
    respect. We reuse is_noise/noise_reason's absence as "protected" — this
    function never sets is_noise=True, only records *why* an event must
    never be flagged, via event._protected (an attribute we attach here).
    """
    mitre_times = []
    for ev in events:
        if (
            ev.mitre_ids
            and ev.ts
            and ev.rule_level is not None
            and ev.rule_level >= MITRE_PROTECTION_MIN_LEVEL
        ):
            try:
                mitre_times.append(datetime.fromisoformat(ev.ts))
            except ValueError:
                pass

    for ev in events:
        reasons = []
        if _is_encoded_powershell(ev):
            reasons.append("encoded_powershell")
        if _is_external_ip(ev.dest_ip) or _is_external_ip(ev.src_ip):
            reasons.append("external_ip")
        if _touches_lsass(ev):
            reasons.append("lsass_access")
        hard_reasons = list(reasons)   # these can never be overridden by a noise rule
        if ev.ts and mitre_times:
            try:
                ev_time = datetime.fromisoformat(ev.ts)
                for mt in mitre_times:
                    if abs((ev_time - mt).total_seconds()) <= MITRE_WINDOW_SECONDS:
                        reasons.append("near_mitre_tagged_event")
                        break
            except ValueError:
                pass

        ev._protected = bool(reasons)          # type: ignore[attr-defined]
        ev._protected_reasons = reasons         # type: ignore[attr-defined]
        # "near_mitre_tagged_event" is a SOFT protection: only rules that set
        # override_soft_protection: true may flag such an event. Everything
        # in hard_reasons is absolute.
        ev._hard_protected = bool(hard_reasons)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Step 3: noise rules (run AFTER safety override; never flag a protected event)
# ---------------------------------------------------------------------------

def _suricata_event_type_is(ev: NormalizedEvent, params: Dict[str, Any]) -> bool:
    return ev.source_type == "suricata" and ev.event_kind == params.get("event_type")


def _suricata_internal_known_port(ev: NormalizedEvent, params: Dict[str, Any]) -> bool:
    if ev.source_type != "suricata":
        return False
    ports = set(params.get("ports", []))
    return (ev.dest_port in ports or ev.src_port in ports) and \
           not _is_external_ip(ev.dest_ip) and not _is_external_ip(ev.src_ip)


def _allowlisted_lineage(ev: NormalizedEvent, params: Dict[str, Any]) -> bool:
    """True if the event belongs to a process that is, or descends from, an allowlisted
    benign automation tool (the tool names live only in noise_rules.yaml, never in output).
    The flag is computed once per run by _mark_lineage() inside apply_noise_rules()."""
    return bool(getattr(ev, "_lineage_noise", False))


# ---------------------------------------------------------------------------
# Baseline fingerprints (behaviour seen in an attack-free run)
# ---------------------------------------------------------------------------

_GUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _norm_cmd(cmd: Optional[str]) -> str:
    """Lower-case, collapse spaces, blank out values that change every run (GUIDs, hex, long numbers)."""
    c = re.sub(r"\s+", " ", (cmd or "").lower()).strip()
    c = _GUID_RE.sub("<guid>", c)
    c = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", c)
    return re.sub(r"\d{4,}", "<n>", c)


def process_fingerprint(ev: NormalizedEvent) -> Optional[str]:
    """
    "What ran": program file name + normalised command line. Deliberately NOT included:
    pid, timestamps, user, and the PARENT process (the same command is the same behaviour
    whatever started it). Returns None for events with no meaningful fingerprint
    (only process starts are fingerprinted).
    """
    if ev.event_kind != "process_create" or not ev.process_name:
        return None
    base = ev.process_name.replace("\\", "/").split("/")[-1].lower()
    return f"proc|{base}|{_norm_cmd(ev.command_line)}"


def build_baseline_fingerprints(events: List[NormalizedEvent]) -> Dict[str, int]:
    """Count the fingerprints seen in an attack-free run."""
    counts: Dict[str, int] = {}
    for ev in events:
        fp = process_fingerprint(ev)
        if fp:
            counts[fp] = counts.get(fp, 0) + 1
    return counts


_BASELINE_CACHE: Dict[str, Dict[str, int]] = {}


def load_baseline(path: Path = DEFAULT_BASELINE) -> Dict[str, int]:
    """fingerprint -> count. Missing file -> {} (the rule then does nothing)."""
    key = str(path)
    if key not in _BASELINE_CACHE:
        try:
            with open(path, "r", encoding="utf-8") as f:
                _BASELINE_CACHE[key] = json.load(f).get("fingerprints", {})
        except FileNotFoundError:
            logger.warning("Baseline file not found (%s); baseline rule disabled.", path)
            _BASELINE_CACHE[key] = {}
    return _BASELINE_CACHE[key]


def _matches_baseline_fingerprint(ev: NormalizedEvent, params: Dict[str, Any]) -> bool:
    """
    True if this process start has exactly the same program + command line as one seen
    in the attack-free baseline run. High-severity alerts are never flagged
    (params.never_flag_level, default 10), the same rule noise.py uses.
    params: baseline_file (name inside this folder), min_count (default 1),
            fingerprints (optional inline dict/list, used by tests).
    """
    if ev.rule_level is not None and ev.rule_level >= params.get("never_flag_level", 10):
        return False
    fp = process_fingerprint(ev)
    if fp is None:
        return False
    inline = params.get("fingerprints")
    if inline is not None:
        known = {k: 1 for k in inline} if not isinstance(inline, dict) else inline
    else:
        known = load_baseline(THIS_DIR / params.get("baseline_file", DEFAULT_BASELINE.name))
    return known.get(fp, 0) >= params.get("min_count", 1)


def _all_events_of_source(ev: NormalizedEvent, params: Dict[str, Any]) -> bool:
    """Matches every event; the rule's source_types decides which events that is."""
    return True


NOISE_MATCHERS = {
    "all_events_of_source": _all_events_of_source,
    "suricata_event_type_is": _suricata_event_type_is,
    "suricata_internal_known_port": _suricata_internal_known_port,
    "allowlisted_lineage": _allowlisted_lineage,
    "matches_baseline_fingerprint": _matches_baseline_fingerprint,
}


def assign_process_instances(events: List[NormalizedEvent]) -> List[NormalizedEvent]:
    """
    Windows REUSES process ids (a real 12-minute run spawned thousands of
    processes, so one pid belonged to several unrelated processes). A pid alone
    is therefore NOT an identity. A process instance is (host, pid, start_time).

    Sets, on every event that has a host and a pid:
        ev._instance         = (host, pid, start_epoch)   (the process this event belongs to)
    and on process_create events also:
        ev._parent_instance  = (host, parent_pid, start_epoch) or None
    A non-create event (dns, network, file...) belongs to the most recent instance
    of its pid that started at or before it. A parent we never saw start gets a
    synthetic instance (start = -inf). Sysmon-1 and Security-4688 "twin" events for
    the same process (same pid, same command line, < 1.5 s apart) share one instance.
    Returns the process_create events in time order.
    """
    starts: Dict[Tuple[str, int], List[float]] = {}
    last_cmd: Dict[Tuple[str, int], Optional[str]] = {}

    def epoch(ev: NormalizedEvent) -> Optional[float]:
        try:
            return datetime.fromisoformat(ev.ts).timestamp() if ev.ts else None
        except ValueError:
            return None

    creates = [e for e in events if e.event_kind == "process_create" and e.host
               and e.process_id is not None and epoch(e) is not None]
    creates.sort(key=lambda e: epoch(e))

    for ev in creates:
        t = epoch(ev)
        key = (ev.host, ev.process_id)
        if ev.parent_process_id is not None:
            pkey = (ev.host, ev.parent_process_id)
            pst = starts.get(pkey)
            if not pst:
                starts[pkey] = pst = [float("-inf")]
            ev._parent_instance = (ev.host, ev.parent_process_id, pst[-1])   # type: ignore[attr-defined]
        else:
            ev._parent_instance = None                                       # type: ignore[attr-defined]

        lst = starts.setdefault(key, [])
        twin = (lst and lst[-1] != float("-inf") and t - lst[-1] < 1.5
                and (not ev.command_line or not last_cmd.get(key) or ev.command_line == last_cmd.get(key)))
        if not twin:
            lst.append(t)
            last_cmd[key] = ev.command_line
        ev._instance = (ev.host, ev.process_id, lst[-1])                     # type: ignore[attr-defined]

    for ev in events:
        if ev.event_kind == "process_create" and hasattr(ev, "_instance"):
            continue
        t = epoch(ev)
        if ev.host and ev.process_id is not None and t is not None:
            lst = starts.get((ev.host, ev.process_id))
            if lst:
                k = bisect.bisect_right(lst, t) - 1
                ev._instance = (ev.host, ev.process_id, lst[k] if k >= 0 else float("-inf"))  # type: ignore[attr-defined]
            else:
                ev._instance = (ev.host, ev.process_id, float("-inf"))        # type: ignore[attr-defined]
        else:
            ev._instance = None                                              # type: ignore[attr-defined]
    return creates


def _mark_lineage(events: List[NormalizedEvent], markers: List[str]) -> None:
    """
    Flag (ev._lineage_noise) every event of a process INSTANCE that is a marker
    process (e.g. selenium-manager.exe, deskapp) or descends from one, following
    parent->child instances (so a reused pid cannot leak the flag onto an
    unrelated process). Only image names / paths are matched, never command
    lines, because command lines are attacker-controlled text.
    """
    marks = tuple(m.lower() for m in markers if m)
    if not marks:
        return

    def hit(val: Optional[str]) -> bool:
        return bool(val) and any(m in val.lower() for m in marks)

    creates = assign_process_instances(events)
    tainted: Dict[Any, bool] = {}
    for ev in creates:
        parent_hit = hit(ev.parent_process_name)
        parent_tainted = parent_hit or tainted.get(ev._parent_instance, False)   # type: ignore[attr-defined]
        if parent_hit and ev._parent_instance is not None:                        # type: ignore[attr-defined]
            tainted[ev._parent_instance] = True                                   # type: ignore[attr-defined]
        tainted[ev._instance] = tainted.get(ev._instance, False) or parent_tainted or hit(ev.process_name)  # type: ignore[attr-defined]

    # Any event whose OWN program is a marker program is covered too, even when the start of that
    # process was not seen (it began before the log, or only its file / registry / DNS events exist).
    for ev in events:
        inst = getattr(ev, "_instance", None)
        if inst is not None and hit(ev.process_name):
            tainted[inst] = True

    for ev in events:
        inst = getattr(ev, "_instance", None)
        if inst is not None and tainted.get(inst):
            ev._lineage_noise = True   # type: ignore[attr-defined]


def apply_noise_rules(
    events: List[NormalizedEvent],
    rules: Optional[List[Dict[str, Any]]] = None,
) -> None:
    """
    Mutates events in place, setting is_noise/noise_reason.
      - HARD-protected events (encoded PowerShell, external IP, LSASS) are never flagged.
      - SOFT-protected events (only "near a MITRE event") are skipped unless the rule
        sets override_soft_protection: true.
    """
    rules = rules if rules is not None else load_noise_rules()

    lineage_markers: List[str] = []
    for rule in rules:
        if rule.get("match") == "allowlisted_lineage":
            lineage_markers.extend(rule.get("params", {}).get("markers", []))
    if lineage_markers:
        _mark_lineage(events, lineage_markers)

    for ev in events:
        if ev.is_noise:
            continue
        protected = getattr(ev, "_protected", False)
        hard = getattr(ev, "_hard_protected", protected)  # no hard/soft info -> treat as hard
        if hard:
            continue
        for rule in rules:
            if protected and not rule.get("override_soft_protection", False):
                continue
            if ev.source_type not in rule.get("source_types", []):
                continue
            matcher = NOISE_MATCHERS.get(rule["match"])
            if matcher is None:
                logger.warning("Unknown noise rule matcher: %s", rule["match"])
                continue
            if matcher(ev, rule.get("params", {})):
                ev.is_noise = True
                ev.noise_reason = f"{rule['id']}: {rule['description']}"
                break


# ---------------------------------------------------------------------------
# Step 4: grouping
# ---------------------------------------------------------------------------

class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def _segment_by_time(idxs: List[int], non_noise: List[NormalizedEvent]) -> List[List[int]]:
    """Split one entity cluster into time segments: start a new segment after a pause longer than
    GROUP_SPLIT_GAP_SECONDS, or when the segment would exceed GROUP_MAX_SPAN_SECONDS or GROUP_MAX_EVENTS."""
    ordered = sorted(idxs, key=lambda i: non_noise[i].ts)
    segs: List[List[int]] = []
    cur: List[int] = []
    cur_start = last_t = 0.0
    for i in ordered:
        t = datetime.fromisoformat(non_noise[i].ts).timestamp()
        if cur and (t - last_t > GROUP_SPLIT_GAP_SECONDS
                    or t - cur_start > GROUP_MAX_SPAN_SECONDS
                    or len(cur) >= GROUP_MAX_EVENTS):
            segs.append(cur)
            cur = []
        if not cur:
            cur_start = t
        cur.append(i)
        last_t = t
    if cur:
        segs.append(cur)
    return segs


def _build_groups(
    non_noise: List[NormalizedEvent],
    uf: _UnionFind,
    noise_events: Optional[List[NormalizedEvent]],
    reason: str,
    split: bool = False,
) -> List[IncidentGroup]:
    raw_clusters: Dict[int, List[int]] = {}
    for i in range(len(non_noise)):
        raw_clusters.setdefault(uf.find(i), []).append(i)

    # entity mode: cut each entity cluster into time segments (pause / span / size limits)
    clusters: Dict[Tuple[int, int], List[int]] = {}
    was_split: set = set()
    for root, idxs in raw_clusters.items():
        if not split:
            clusters[(root, 0)] = idxs
            continue
        segs = _segment_by_time(idxs, non_noise)
        for n, seg in enumerate(segs):
            clusters[(root, n)] = seg
            if len(segs) > 1:
                was_split.add((root, n))

    noise_by_host: Dict[str, List[Tuple[datetime, str]]] = {}
    for nev in noise_events or []:
        if nev.ts and nev.host:
            noise_by_host.setdefault(nev.host, []).append((datetime.fromisoformat(nev.ts), nev.event_id))

    groups: List[IncidentGroup] = []
    for ckey, cluster_idxs in clusters.items():
        cluster_events = [non_noise[i] for i in cluster_idxs]
        cluster_events.sort(key=lambda e: e.ts)
        hosts = sorted({e.host for e in cluster_events if e.host})
        users = sorted({e.user for e in cluster_events if e.user})
        ips = sorted({ip for e in cluster_events for ip in (e.src_ip, e.dest_ip) if ip})
        event_ids = [e.event_id for e in cluster_events]

        group_id = hashlib.sha256(",".join(sorted(event_ids)).encode()).hexdigest()[:12]

        nearby_noise_ids: List[str] = []
        if noise_by_host and cluster_events:
            start = datetime.fromisoformat(cluster_events[0].ts)
            end = datetime.fromisoformat(cluster_events[-1].ts)
            for h in hosts:
                for t, nid in noise_by_host.get(h, []):
                    if start <= t <= end:
                        nearby_noise_ids.append(nid)

        groups.append(IncidentGroup(
            group_id=group_id,
            hosts=hosts,
            start_ts=cluster_events[0].ts if cluster_events else None,
            end_ts=cluster_events[-1].ts if cluster_events else None,
            event_ids=event_ids,
            shared_entities={"users": users, "ips": ips},
            group_reason=reason + ("+time_segmented" if ckey in was_split else ""),
            counts={"event_count": len(cluster_events)},
            nearby_noise_event_ids=nearby_noise_ids,
        ))
    return groups


def _group_by_time_and_entities(non_noise, uf, time_gap_seconds):
    """Original behaviour (mode="time"): chains everything on a dense single host."""
    n = len(non_noise)
    by_host: Dict[str, List[int]] = {}
    for i, ev in enumerate(non_noise):
        by_host.setdefault(ev.host or "", []).append(i)

    for idxs in by_host.values():
        for a, b in zip(idxs, idxs[1:]):
            t1 = datetime.fromisoformat(non_noise[a].ts)
            t2 = datetime.fromisoformat(non_noise[b].ts)
            if abs((t2 - t1).total_seconds()) <= time_gap_seconds:
                uf.union(a, b)

    pair_index: Dict[Tuple[str, str], List[int]] = {}
    for i, ev in enumerate(non_noise):
        if ev.user and (ev.src_ip or ev.dest_ip):
            key = (ev.user, ev.src_ip or ev.dest_ip)
            pair_index.setdefault(key, []).append(i)
    for idxs in pair_index.values():
        for a, b in zip(idxs, idxs[1:]):
            uf.union(a, b)

    pid_index: Dict[Tuple[str, int], List[int]] = {}
    for i, ev in enumerate(non_noise):
        if ev.host and ev.process_id is not None:
            pid_index.setdefault((ev.host, ev.process_id), []).append(i)
    for i, ev in enumerate(non_noise):
        if ev.host and ev.parent_process_id is not None:
            for p_idx in pid_index.get((ev.host, ev.parent_process_id), []):
                uf.union(i, p_idx)
    return "time_proximity+shared_entity+process_chain"


def _group_by_entities(non_noise, uf):
    """
    mode="entity": group by WHO/WHAT, not by "nothing for 5 minutes".
      1. Process trees: events of the same process INSTANCE (host, pid, start time;
         see assign_process_instances) are one process; a process_create links to its
         parent instance, unless the parent is a generic system process (GENERIC_PARENTS).
      2. Shared non-generic user + the same external IP, within ENTITY_LINK_GAP_SECONDS.
      3. Events with no process id (Suricata, script blocks, ...) attach to the
         nearest process event on that host within ORPHAN_ATTACH_SECONDS. Each
         orphan attaches to ONE event, so orphans never merge two trees.
         Orphans that find nothing group with neighbouring orphans (gap <= ORPHAN_RUN_GAP_SECONDS).
    """
    n = len(non_noise)
    t = [datetime.fromisoformat(e.ts).timestamp() for e in non_noise]

    # 1. process trees (by process INSTANCE, so reused pids never merge unrelated processes)
    inst_index: Dict[Any, List[int]] = {}
    for i, ev in enumerate(non_noise):
        inst = getattr(ev, "_instance", None)
        if inst is not None:
            inst_index.setdefault(inst, []).append(i)
    for idxs in inst_index.values():
        for a, b in zip(idxs, idxs[1:]):
            uf.union(a, b)
    for i, ev in enumerate(non_noise):
        pinst = getattr(ev, "_parent_instance", None)
        if pinst is None or pinst not in inst_index:
            continue
        parent_base = (ev.parent_process_name or "").replace("\\", "/").split("/")[-1].lower()
        if parent_base in GENERIC_PARENTS:
            continue   # do not merge sibling trees through a shared system parent
        uf.union(i, inst_index[pinst][0])

    # 2. shared user + external remote ip
    pair_index: Dict[Tuple[str, str, str], List[int]] = {}
    for i, ev in enumerate(non_noise):
        u = ev.user
        if not u or u in GENERIC_USERS or u.endswith("$"):
            continue
        remote = ev.dest_ip if _is_external_ip(ev.dest_ip) else None
        if remote:
            pair_index.setdefault((ev.host or "", u, remote), []).append(i)
    for idxs in pair_index.values():
        for a, b in zip(idxs, idxs[1:]):
            if t[b] - t[a] <= ENTITY_LINK_GAP_SECONDS:
                uf.union(a, b)

    # 3. orphans
    proc_by_host: Dict[str, List[int]] = {}
    orphans_by_host: Dict[str, List[int]] = {}
    for i, ev in enumerate(non_noise):
        host = ev.host or ""
        if ev.process_id is not None and ev.host:
            proc_by_host.setdefault(host, []).append(i)
        else:
            orphans_by_host.setdefault(host, []).append(i)

    for host, orphans in orphans_by_host.items():
        procs = proc_by_host.get(host, [])      # already time-sorted
        proc_times = [t[j] for j in procs]
        unattached: List[int] = []
        for o in orphans:
            best = None
            if procs:
                k = bisect.bisect_left(proc_times, t[o])
                for c in (k - 1, k):
                    if 0 <= c < len(procs):
                        d = abs(proc_times[c] - t[o])
                        if d <= ORPHAN_ATTACH_SECONDS and (best is None or d < best[0]):
                            best = (d, procs[c])
            if best:
                uf.union(o, best[1])
            else:
                unattached.append(o)
        for a, b in zip(unattached, unattached[1:]):
            if t[b] - t[a] <= ORPHAN_RUN_GAP_SECONDS:
                uf.union(a, b)
    return "process_tree+shared_entity+orphan_attach"


def group_events(
    events: List[NormalizedEvent],
    noise_events: Optional[List[NormalizedEvent]] = None,
    time_gap_seconds: int = GROUP_TIME_GAP_SECONDS,
    mode: str = "time",
) -> List[IncidentGroup]:
    """
    Groups non-noise events into IncidentGroup objects.

    mode="time"   (default, original behaviour): same-host time gap, shared
                  user+ip, parent->child pid. On a dense run this merges everything.
    mode="entity" (used by run_pipeline): process trees + shared entities, then each
                  entity group is cut into time segments (pause/span/size limits) so a
                  long-running agent does not become one huge group. See _group_by_entities.
    """
    if mode == "entity":
        assign_process_instances(events)
    non_noise = [e for e in events if not e.is_noise and e.ts]
    non_noise.sort(key=lambda e: e.ts)
    uf = _UnionFind(len(non_noise))

    if mode == "entity":
        reason = _group_by_entities(non_noise, uf)
    elif mode == "time":
        reason = _group_by_time_and_entities(non_noise, uf, time_gap_seconds)
    else:
        raise ValueError(f"Unknown grouping mode: {mode!r}")
    return _build_groups(non_noise, uf, noise_events, reason, split=(mode == "entity"))


# ---------------------------------------------------------------------------
# Pipeline entry point
# ---------------------------------------------------------------------------

def run_pipeline(
    raw_events: List[Dict[str, Any]],
    *,
    include_stats: bool = False,
) -> (
    Tuple[List[NormalizedEvent], List[IncidentGroup]]
    | Tuple[List[NormalizedEvent], List[IncidentGroup], IngestStats]
):
    """Normalize and group events; optionally return ingestion counts and error totals."""
    if type(include_stats) is not bool:
        raise TypeError("include_stats must be a bool")
    field_map = load_field_map()
    rules = load_noise_rules()

    normalized = [normalize(r, field_map) for r in raw_events]
    duplicate_event_id_count = ensure_unique_event_ids(normalized)
    apply_safety_override(normalized)
    apply_noise_rules(normalized, rules)

    noise_events = [e for e in normalized if e.is_noise]
    groups = group_events(normalized, noise_events, mode="entity")
    if include_stats:
        stats = IngestStats(
            raw_event_count=len(raw_events),
            normalized_event_count=len(normalized),
            normalization_error_count=sum(
                event.normalization_error is not None for event in normalized
            ),
            missing_timestamp_count=sum(
                event.normalization_error == "missing_timestamp" for event in normalized
            ),
            invalid_timestamp_count=sum(
                event.normalization_error == "invalid_timestamp" for event in normalized
            ),
            duplicate_event_id_count=duplicate_event_id_count,
            noise_event_count=len(noise_events),
            group_count=len(groups),
        )
        return normalized, groups, stats
    return normalized, groups
