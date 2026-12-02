"""
VERDICT Task #6 - query_guard  (verdict/layer1_perception/query_guard.py)

Validates every LLM-requested query BEFORE it runs. It inspects the request only -
it never touches a store, Wazuh, or the LLM - so it is fully standalone and testable
on its own. Approved queries are later executed by the evidence_collector (that step,
and only that step, needs Sara's store).

Two layers:
  validate_query(q)  - PURE function: is this request well-formed and safe? (no state)
  QueryGuard.check(q)- adds per-investigation state: query budget + no-repeat + audit
                       trail. Still no store, no execution - it only APPROVES.

Menna defines the query-request shape here; the LLM (#7) must produce it.
"""
from dataclasses import dataclass
import re, json, hashlib
from datetime import datetime

# ---- what a valid query may reference (config - adjust fields to Sara's final schema) ----
ALLOWED_TOOLS = {
    "get_events", "get_process_tree", "get_file_writes",
    "get_network", "get_high_severity", "get_by_technique", "pivot_candidates",
}
ALLOWED_SOURCES = {"sysmon", "suricata", "windows_security", "powershell", "wazuh"}
ALLOWED_FIELDS = {        # standard Wazuh/Sysmon fields - safe defaults, not Sara-specific
    "host", "source", "event_type", "image", "command_line", "parent_image",
    "process_guid", "parent_guid", "file_target", "net_dst", "user",
    "rule_id", "rule_level", "mitre", "target_host",
}
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")   # no wildcards/spaces/injection
# wildcard + injection patterns that must never appear in a value
UNSAFE = re.compile(r"[*%?;`|$]|--|/\*|\*/|\bOR\b|\bUNION\b|\bDROP\b|\bSELECT\b|\bINSERT\b|\bDELETE\b|\.\.|\\x", re.IGNORECASE)

@dataclass
class Rules:
    max_rows: int = 200
    max_window_sec: int = 2 * 3600
    query_budget: int = 20

class QueryGuardError(Exception):
    """Raised when a query request is rejected. Deterministic - same input, same verdict."""

def _epoch(ts):
    if not isinstance(ts, str):
        raise QueryGuardError(f"timestamp must be a string, got {type(ts).__name__}")
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        raise QueryGuardError(f"bad timestamp: {ts!r}")

def _check_value(field_name, value):
    """A filter value must not carry wildcards or injection."""
    for v in (value if isinstance(value, list) else [value]):
        if isinstance(v, str) and UNSAFE.search(v):
            raise QueryGuardError(f"unsafe value in '{field_name}': {v!r} (wildcard/injection)")

def validate_query(q, rules: Rules = None):
    """PURE: returns a cleaned query (limit clamped) or raises QueryGuardError. No store, no state."""
    rules = rules or Rules()
    if not isinstance(q, dict):
        raise QueryGuardError("query must be an object")
    allowed_keys = {"tool", "host", "start", "end", "source", "filters", "limit", "mitre_id", "process_guid"}
    extra = set(q) - allowed_keys
    if extra:
        raise QueryGuardError(f"unknown keys: {sorted(extra)}")          # block smuggled params
    # 1. tool
    tool = q.get("tool")
    if tool not in ALLOWED_TOOLS:
        raise QueryGuardError(f"tool '{tool}' not allowed")
    # 2. host
    host = q.get("host")
    if host is not None and not HOSTNAME_RE.match(str(host)):
        raise QueryGuardError(f"invalid host: {host!r}")
    # 3. source
    src = q.get("source")
    if src is not None and src not in ALLOWED_SOURCES:
        raise QueryGuardError(f"source '{src}' not allowed")
    # 4. time window
    start, end = q.get("start"), q.get("end")
    if (start is None) != (end is None):
        raise QueryGuardError("start and end must be given together")
    if start is not None:
        s, e = _epoch(start), _epoch(end)
        if e <= s:
            raise QueryGuardError("end must be after start")
        if e - s > rules.max_window_sec:
            raise QueryGuardError(f"window {e-s:.0f}s exceeds cap {rules.max_window_sec}s")
    # 5. filters: known fields, safe values
    filters = q.get("filters") or {}
    if not isinstance(filters, dict):
        raise QueryGuardError("filters must be an object")
    for fname, fval in filters.items():
        if fname not in ALLOWED_FIELDS:
            raise QueryGuardError(f"field '{fname}' not allowed")
        _check_value(fname, fval)
    for k in ("mitre_id", "process_guid"):
        if k in q:
            _check_value(k, q[k])
    # 6. limit -> clamp, never exceed
    limit = q.get("limit", rules.max_rows)
    if not isinstance(limit, int) or limit < 1:
        raise QueryGuardError(f"limit must be a positive int, got {limit!r}")
    clean = dict(q)
    clean["limit"] = min(limit, rules.max_rows)
    return clean

@dataclass
class QueryGuard:
    """Per-investigation guard: validation + query budget + no-repeat + audit trail.
       Still store-free: it only APPROVES queries. Execution is the collector's job."""
    rules: Rules = None
    def __post_init__(self):
        self.rules = self.rules or Rules()
        self.budget = self.rules.query_budget
        self.trail = []
        self._seen = set()
    def check(self, q):
        entry = {"query": q}
        try:
            if self.budget <= 0:
                raise QueryGuardError("query budget exhausted - stop and return 'uncertain'")
            clean = validate_query(q, self.rules)
            sig = hashlib.md5(json.dumps(clean, sort_keys=True).encode()).hexdigest()
            if sig in self._seen:
                raise QueryGuardError("identical query already run (no-repeat guard)")
            self.budget -= 1
            self._seen.add(sig)
            entry["verdict"] = f"APPROVED (budget left {self.budget})"
            self.trail.append(entry)
            return clean
        except QueryGuardError as ex:
            entry["verdict"] = f"REJECTED: {ex}"
            self.trail.append(entry)
            raise

# ---- demo: approve good requests, reject bad ones. No store anywhere. ----
if __name__ == "__main__":
    g = QueryGuard()
    good = {"tool": "get_events", "host": "win-victim-01",
            "start": "2026-11-28T20:40:00Z", "end": "2026-11-28T20:50:00Z",
            "filters": {"image": "powershell.exe"}, "limit": 500}
    ok = g.check(good)
    print("APPROVED:", ok["tool"], "limit clamped to", ok["limit"])

    print("\nREJECTED requests:")
    bad = [
        ("unknown tool",      {"tool": "drop_table"}),
        ("wildcard in filter",{"tool": "get_events", "filters": {"image": "power*"}}),
        ("sql injection",     {"tool": "get_events", "filters": {"host": "x; DROP TABLE"}}),
        ("bad field",         {"tool": "get_events", "filters": {"password": "x"}}),
        ("window too wide",   {"tool": "get_events", "start": "2026-11-01T00:00:00Z", "end": "2026-11-28T00:00:00Z"}),
        ("bad host",          {"tool": "get_events", "host": "win-*"}),
        ("smuggled key",      {"tool": "get_events", "exec": "rm -rf"}),
    ]
    for name, q in bad:
        try: g.check(q); print(f"  {name}: NOT rejected (!)")
        except QueryGuardError as e: print(f"  {name}: rejected -> {e}")