"""
VERDICT Task #6 - Step 2: the guardrail wrapper.

Every query the agent makes goes through GuardrailWrapper.call(...). The LLM never
touches the store directly - it only names a tool + params, and the wrapper decides
whether to run it. This is what makes the guardrails REAL instead of a polite request
in a prompt.

No LLM and no real data here: a tiny FakeStore with a handful of invented events lets
us prove the wrapper enforces its limits. When Sara's real store (#4) is ready, we swap
FakeStore for it - the wrapper and tool names stay identical.

Run:  python guardrails.py
"""
from dataclasses import dataclass
import time, json, hashlib

# ---------- guardrail configuration (the limits from the design spec) ----------
@dataclass
class Guardrails:
    max_rows: int = 200            # most rows any one query may return
    max_window_sec: int = 2*3600   # widest time window a query may span (2h)
    query_budget: int = 20         # total queries allowed per investigation
    max_pivot_depth: int = 3       # how many hosts deep cross-host may go
    allowlist: tuple = (
        "get_events", "get_process_tree", "get_file_writes",
        "get_network", "get_high_severity", "get_by_technique", "pivot_candidates",
    )

class GuardrailError(Exception):
    """Raised when a query violates a guardrail. The agent sees this, not a crash."""

# ---------- the wrapper: the only path from agent to store ----------
class GuardrailWrapper:
    def __init__(self, store, rules: Guardrails = None):
        self.store = store
        self.rules = rules or Guardrails()   # fresh default per wrapper (no shared mutable default)
        self.budget = self.rules.query_budget
        self.trail = []        # audit log of every query attempted
        self._seen = set()     # for loop detection

    def _epoch(self, ts):
        # accepts 'YYYY-MM-DDTHH:MM:SSZ'
        from datetime import datetime
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()

    def call(self, tool, **params):
        entry = {"tool": tool, "params": params, "ts": time.time()}
        # 1. allowlist - no tool outside the fixed set
        if tool not in self.rules.allowlist:
            entry["result"] = "BLOCKED: tool not in allowlist"
            self.trail.append(entry)
            raise GuardrailError(f"'{tool}' is not an allowed tool")
        # 2. ground-truth is never reachable (answer-key protection)
        if any("ground" in str(v).lower() and "truth" in str(v).lower() for v in params.values()):
            entry["result"] = "BLOCKED: ground-truth access"
            self.trail.append(entry)
            raise GuardrailError("ground-truth is off limits")
        # 3. query budget
        if self.budget <= 0:
            entry["result"] = "BLOCKED: budget exhausted"
            self.trail.append(entry)
            raise GuardrailError("query budget exhausted - stop and return 'uncertain'")
        # 4. loop detection - identical query already run
        sig = hashlib.md5(json.dumps([tool, params], sort_keys=True).encode()).hexdigest()
        if sig in self._seen:
            entry["result"] = "BLOCKED: repeat query"
            self.trail.append(entry)
            raise GuardrailError("identical query already run (loop guard)")
        # 5. window span cap
        if "start" in params and "end" in params:
            span = self._epoch(params["end"]) - self._epoch(params["start"])
            if span > self.rules.max_window_sec:
                entry["result"] = "BLOCKED: window too wide"
                self.trail.append(entry)
                raise GuardrailError(f"window {span:.0f}s exceeds cap {self.rules.max_window_sec}s")
        # 6. clamp limit to max_rows (don't reject - just cap)
        params = dict(params)
        params["limit"] = min(params.get("limit", self.rules.max_rows), self.rules.max_rows)

        # passed all guardrails: spend budget, remember, run it
        self.budget -= 1
        self._seen.add(sig)
        rows = getattr(self.store, tool)(**params)
        rows = rows[: params["limit"]]
        entry["result"] = f"ok: {len(rows)} rows (budget left {self.budget})"
        self.trail.append(entry)
        return rows

# ---------- a tiny fake store (invented events) to test the wrapper ----------
def _ev(**k):
    base = dict(id=None, ts=None, host="win-victim-01", source="sysmon", event_type=None,
                image=None, command_line=None, parent_image=None, parent_guid=None,
                process_guid=None, file_target=None, net_dst=None, user="lab-user",
                rule_id=None, rule_level=None, rule_desc=None, mitre=[])
    base.update(k); return base

class FakeStore:
    def __init__(self):
        self.events = [
            _ev(id=1, ts="2026-11-28T20:42:52Z", event_type="process_create", image="cod.3aka3.scr",
                parent_image="powershell.exe", process_guid="G1", rule_level=15,
                rule_desc="Executable dropped in folder commonly used by malware", mitre=["T1105"]),
            _ev(id=2, ts="2026-11-28T20:44:05Z", event_type="process_create", image="powershell.exe",
                command_line="Get-ChildItem *.doc,*.xls", parent_image="cod.3aka3.scr",
                process_guid="G2", parent_guid="G1", rule_level=3, mitre=["T1083"]),
            _ev(id=3, ts="2026-11-28T20:47:01Z", event_type="process_create", image="powershell.exe",
                command_line="Invoke-MultipartFormDataUpload", parent_image="cod.3aka3.scr",
                process_guid="G3", parent_guid="G1", net_dst="10.0.0.1", rule_level=3, mitre=["T1041"]),
            _ev(id=4, ts="2026-11-28T20:48:00Z", event_type="file_create", image="powershell.exe",
                process_guid="G2", file_target="C:\\Users\\lab-user\\staged.zip", rule_level=3, mitre=["T1074.001"]),
            _ev(id=5, ts="2026-11-28T20:49:00Z", event_type="network", image="cod.3aka3.scr",
                process_guid="G1", net_dst="10.0.0.1", rule_level=3),
            _ev(id=6, ts="2026-11-28T20:50:00Z", event_type="logon", source="windows_security",
                rule_desc="remote logon to win-victim-02", rule_level=4),
        ]
    def _win(self, rows, start, end):
        from datetime import datetime
        s = datetime.fromisoformat(start.replace("Z","+00:00")).timestamp()
        e = datetime.fromisoformat(end.replace("Z","+00:00")).timestamp()
        def t(r): return datetime.fromisoformat(r["ts"].replace("Z","+00:00")).timestamp()
        return [r for r in rows if s <= t(r) <= e]
    def get_events(self, host=None, start=None, end=None, source=None, min_level=None, limit=200):
        rows = [r for r in self.events if (host is None or r["host"]==host)]
        if start and end: rows = self._win(rows, start, end)
        if source: rows = [r for r in rows if r["source"]==source]
        if min_level is not None: rows = [r for r in rows if (r["rule_level"] or 0) >= min_level]
        return rows
    def get_high_severity(self, host=None, start=None, end=None, min_level=12, limit=200):
        return [r for r in self.events if (r["rule_level"] or 0) >= min_level]
    def get_process_tree(self, host=None, process_guid=None, limit=200):
        proc = next((r for r in self.events if r["process_guid"]==process_guid), None)
        parent = next((r for r in self.events if proc and r["process_guid"]==proc["parent_guid"]), None)
        children = [r for r in self.events if r["parent_guid"]==process_guid]
        return [x for x in [proc, parent, *children] if x]
    def get_file_writes(self, host=None, process_ref=None, start=None, end=None, limit=200):
        return [r for r in self.events if r["event_type"]=="file_create"]
    def get_network(self, host=None, start=None, end=None, dst=None, limit=200):
        return [r for r in self.events if r["event_type"]=="network"]
    def get_by_technique(self, host=None, start=None, end=None, mitre_id=None, limit=200):
        return [r for r in self.events if mitre_id in (r["mitre"] or [])]
    def pivot_candidates(self, host=None, start=None, end=None, limit=200):
        return [{"ts": r["ts"], "trigger_type": "remote_logon", "target_host": "win-victim-02",
                 "evidence_id": r["id"]} for r in self.events if r["event_type"]=="logon"]

# ---------- demo: prove the wrapper allows good queries and blocks bad ones ----------
if __name__ == "__main__":
    gw = GuardrailWrapper(FakeStore())
    print("=== VALID queries ===")
    r = gw.call("get_high_severity", host="win-victim-01"); print(f"high-sev -> {len(r)} rows: {[x['rule_desc'] for x in r]}")
    r = gw.call("get_process_tree", host="win-victim-01", process_guid="G1"); print(f"process tree of G1 -> {len(r)} rows: {[x['image'] for x in r]}")
    r = gw.call("get_by_technique", host="win-victim-01", mitre_id="T1041"); print(f"T1041 exfil -> {[x['command_line'] for x in r]}")
    r = gw.call("pivot_candidates", host="win-victim-01"); print(f"pivot candidates -> {r}")

    print("\n=== BLOCKED queries (guardrails firing) ===")
    for desc, fn in [
        ("tool not in allowlist", lambda: gw.call("drop_table")),
        ("ground-truth access",   lambda: gw.call("get_events", source="ground-truth")),
        ("window too wide",       lambda: gw.call("get_events", start="2026-11-01T00:00:00Z", end="2026-11-28T00:00:00Z")),
        ("repeat query (loop)",   lambda: gw.call("get_high_severity", host="win-victim-01")),
    ]:
        try: fn(); print(f"  {desc}: NOT blocked (!)")
        except GuardrailError as e: print(f"  {desc}: blocked -> {e}")

    print("\n=== budget exhaustion ===")
    gw2 = GuardrailWrapper(FakeStore(), Guardrails(query_budget=2))
    for i in range(4):
        try:
            gw2.call("get_events", host="win-victim-01", start=f"2026-11-28T20:4{i}:00Z", end=f"2026-11-28T20:4{i}:59Z")
            print(f"  query {i+1}: ran (budget left {gw2.budget})")
        except GuardrailError as e:
            print(f"  query {i+1}: blocked -> {e}")

    print(f"\n=== audit trail: {len(gw.trail)} entries logged ===")
