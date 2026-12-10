"""
scripts/noise_candidates.py     (DRY RUN: reads files, changes nothing)

Shows where the KEPT events of a run are, and how many of them each possible extra noise rule could
cover, so a rule is chosen from numbers and not from guesses. It does not flag anything.

USAGE (repo root, venv active), after layer1_pipeline_report.py has been run for the folders below:
    python scripts\\noise_candidates.py fixtures\\apt29-000-run [fixtures\\baseline-3vm-run]

Reads <folder>\\derived\\layer1\\events.normalized.json. The second folder is an attack-free run used
for the "also seen in the clean run" columns; run layer1_pipeline_report.py on it first:
    python scripts\\layer1_pipeline_report.py fixtures\\baseline-3vm-run\\sanitized\\events.jsonl fixtures\\baseline-3vm-run\\derived\\layer1

Important: the attack test only follows attack PROCESSES. A rule that flags network or Windows
events is not covered by it, so a number here is "could be flagged", not "safe to flag".
"""
import json
import os
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
if USE_COLOR and os.name == "nt":
    os.system("")

# Windows events that attackers cause or that show attacker steps: never suggest flagging these.
SENSITIVE_CODES = {"4624", "4625", "4648", "4672", "4698", "4702", "4720", "4722", "4724", "4728", "4732",
                   "4768", "4769", "4776", "4798", "4799", "5379", "7045", "1102", "4697", "4688", "4689"}


def blue(text) -> str:
    return f"\033[1m\033[94m{text}\033[0m" if USE_COLOR else str(text)


def load(folder: Path):
    f = folder / "derived" / "layer1" / "events.normalized.json"
    if not f.is_file():
        sys.exit(f"missing file: {f}\n(run layer1_pipeline_report.py for that folder first)")
    return json.loads(f.read_text(encoding="utf-8-sig"))


def is_external(ip) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
                or a in ipaddress.ip_network("100.64.0.0/10"))


def ts(e):
    return datetime.fromisoformat(e["ts"]).timestamp() if e.get("ts") else None


def main():
    if len(sys.argv) not in (2, 3):
        print(__doc__)
        sys.exit(1)
    events = load(Path(sys.argv[1]))
    base = load(Path(sys.argv[2])) if len(sys.argv) == 3 else []
    kept = [e for e in events if not e["is_noise"]]
    print(blue(f"{Path(sys.argv[1]).name}: {len(events)} events, {len(kept)} kept ({len(kept)/len(events)*100:.1f}%)"))
    if kept and not any(e.get("provider") or e.get("signature") for e in events):
        print("NOTE: the new context fields (provider, signature, ...) are empty. Run layer1_pipeline_report.py again "
              "with the latest preprocessor.py first.")

    print(blue("\n1. Where the kept events are"))
    by = Counter((e["source_type"], e["event_kind"]) for e in kept)
    for (s, k), n in by.most_common(12):
        print(f"  {n:>7}  {n/len(kept)*100:5.1f}%  {s} / {k}")

    print(blue("\n2. Suricata alerts that are kept, by signature (top 10)"))
    alerts = [e for e in kept if e["source_type"] == "suricata" and e["event_kind"] == "alert"]
    base_sigs = {e.get("signature_id") for e in base if e["source_type"] == "suricata" and e["event_kind"] == "alert"}
    sigs = Counter((e.get("signature_id"), e.get("signature"), e.get("signature_category")) for e in alerts)
    for (sid, sig, cat), n in sigs.most_common(10):
        mark = " [also in clean run]" if base and sid in base_sigs else ""
        print(f"  {n:>6}  id={sid}  {str(sig)[:60]}  ({cat}){mark}")
    if base:
        print(f"  alerts whose signature id also appears in the clean run: "
              f"{sum(1 for e in alerts if e.get('signature_id') in base_sigs)} of {len(alerts)}")

    print(blue("\n3. Repeats of an identical INTERNAL Suricata event within 5 minutes (first one stays)"))
    last, repeats = {}, 0
    for e in sorted((x for x in kept if x["source_type"] == "suricata" and ts(x) is not None), key=ts):
        if is_external(e.get("src_ip")) or is_external(e.get("dest_ip")):
            continue                      # external traffic is never suppressed: repeats can be a beacon
        key = (e["host"], e["event_kind"], e.get("src_ip"), e.get("dest_ip"), e.get("dest_port"),
               e.get("protocol"), e.get("dns_query"), e.get("signature_id"))
        t = ts(e)
        if key in last and t - last[key] <= 300:
            repeats += 1
        last[key] = t
    print(f"  {repeats} events would be repeats (not flagged by any rule today)")

    print(blue("\n4. Kept Suricata flow / dns / tls / http events whose destination was seen in the clean run"))
    if base:
        seen = {(e.get("dest_ip"), e.get("dest_port")) for e in base if e["source_type"] == "suricata"}
        seen_names = {n for e in base for n in (e.get("dns_query"), e.get("tls_sni"), e.get("http_host")) if n}
        net = [e for e in kept if e["source_type"] == "suricata" and e["event_kind"] in ("flow", "dns", "tls", "http")]
        ext = [e for e in net if is_external(e.get("dest_ip")) or is_external(e.get("src_ip"))]
        match_int = sum(1 for e in net if e not in ext and (e.get("dest_ip"), e.get("dest_port")) in seen)
        match_ext = sum(1 for e in ext if (e.get("dest_ip"), e.get("dest_port")) in seen
                        or (e.get("dns_query") or e.get("tls_sni") or e.get("http_host")) in seen_names)
        print(f"  internal events with a destination seen in the clean run: {match_int}")
        print(f"  external events with a destination or name seen in the clean run: {match_ext} "
              f"(blocked today by the external-IP protection)")
    else:
        print("  (give a clean-run folder as the second argument to see this)")

    print(blue("\n5. Kept Windows events that are not process starts, by provider / event code (top 12)"))
    win = [e for e in kept if e["source_type"] in ("wazuh_security", "wazuh_sysmon", "unknown") and e.get("provider")
           and e["event_kind"] not in ("process_create",)]
    base_codes = Counter((e.get("provider"), e.get("event_code")) for e in base if e.get("provider"))
    for (prov, code), n in Counter((e["provider"], e.get("event_code")) for e in win).most_common(12):
        tag = "SENSITIVE: keep" if code in SENSITIVE_CODES else ("also in clean run" if (prov, code) in base_codes else "")
        print(f"  {n:>6}  {str(prov)[:42]:<42} {code}   {tag}")

    print(blue("\nReading this:"))
    print("  - Section 3 and 5 rules need no baseline but are unverified against attack network/logon activity.")
    print("  - Never flag the SENSITIVE codes. Do not relax the external-IP protection without a clean run")
    print("    that provably contains no attack agent.")


if __name__ == "__main__":
    main()
