"""Unit tests for query_guard - the standalone validator. No store, no LLM needed.
Run:  python test_query_guard.py"""
from query_guard import validate_query, QueryGuard, Rules, QueryGuardError

def check(name, fn):
    try: fn(); print(f"  PASS  {name}"); return True
    except AssertionError as e: print(f"  FAIL  {name} -> {e}"); return False
    except Exception as e: print(f"  ERROR {name} -> {type(e).__name__}: {e}"); return False

def ok(q, rules=None): return validate_query(q, rules)
def rejects(q):
    try: validate_query(q); assert False, "should have been rejected"
    except QueryGuardError: pass

# --- approvals ---
def t_good():            assert ok({"tool": "get_events", "host": "win-victim-01"})["tool"] == "get_events"
def t_clamp():           assert ok({"tool": "get_events", "limit": 9999})["limit"] == 200
def t_window_ok():       ok({"tool": "get_events", "start": "2026-11-28T20:40:00Z", "end": "2026-11-28T20:50:00Z"})
def t_filter_ok():       ok({"tool": "get_events", "filters": {"image": "powershell.exe"}})

# --- rejections (deterministic) ---
def t_bad_tool():        rejects({"tool": "drop_table"})
def t_wildcard():        rejects({"tool": "get_events", "filters": {"image": "power*"}})
def t_injection():       rejects({"tool": "get_events", "filters": {"host": "a; DROP TABLE"}})
def t_bad_field():       rejects({"tool": "get_events", "filters": {"password": "x"}})
def t_wide_window():     rejects({"tool": "get_events", "start": "2026-11-01T00:00:00Z", "end": "2026-11-28T00:00:00Z"})
def t_bad_host():        rejects({"tool": "get_events", "host": "win-*"})
def t_smuggled_key():    rejects({"tool": "get_events", "exec": "rm -rf"})
def t_half_window():     rejects({"tool": "get_events", "start": "2026-11-28T20:40:00Z"})  # end missing
def t_bad_limit():       rejects({"tool": "get_events", "limit": -5})
def t_not_dict():        rejects(["get_events"])

# --- stateful guard: budget + no-repeat ---
def t_budget():
    g = QueryGuard(Rules(query_budget=2))
    g.check({"tool": "get_events", "host": "h1"}); g.check({"tool": "get_events", "host": "h2"})
    try: g.check({"tool": "get_events", "host": "h3"}); assert False, "3rd should exhaust budget"
    except QueryGuardError: pass
def t_norepeat():
    g = QueryGuard()
    g.check({"tool": "get_high_severity", "host": "h1"})
    try: g.check({"tool": "get_high_severity", "host": "h1"}); assert False, "repeat should reject"
    except QueryGuardError: pass
def t_trail():
    g = QueryGuard()
    g.check({"tool": "get_events", "host": "h1"})
    try: g.check({"tool": "drop_table"})
    except QueryGuardError: pass
    assert len(g.trail) == 2 and "REJECTED" in g.trail[1]["verdict"]

tests = [t_good, t_clamp, t_window_ok, t_filter_ok, t_bad_tool, t_wildcard, t_injection,
         t_bad_field, t_wide_window, t_bad_host, t_smuggled_key, t_half_window, t_bad_limit,
         t_not_dict, t_budget, t_norepeat, t_trail]
if __name__ == "__main__":
    print("query_guard tests:\n")
    passed = sum(check(t.__name__, t) for t in tests)
    print(f"\n{passed}/{len(tests)} passed")
    raise SystemExit(0 if passed == len(tests) else 1)
