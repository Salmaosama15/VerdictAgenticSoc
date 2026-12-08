import hashlib
import json
import os
import re
import secrets
from typing import Literal

from pydantic import BaseModel, Field

from verdict.common.llm_client import LLMClient, LLMConfigError, LLMError
from verdict.common.prompts import load_prompt
from verdict.common.schemas import Event, Incident
from verdict.knowledge.vector_store import VectorStore

MAX_EVENTS = 40
LINE_CAP = 1200  # max chars of one event line in the prompt
DOC_CAP = 900  # max chars of one context document in the prompt
EVENT_SHARE = 0.40  # share of the prompt budget for events
CONTEXT_SHARE = 0.55  # share for RAG context (the rest is markers/header)
DEGRADED_GAP = "LLM enrichment unavailable (degraded mode): analyst review required"


PROMPT_VERSION = load_prompt("enrich").version


class TTPHint(BaseModel):
    technique_id: str
    justification: str = ""
    evidence_event_ids: list[str] = []  # per-call labels (E1, E2...); see evidence_map


class ExplainedIncident(BaseModel):
    incident_id: str
    summary: str
    attack_stage: str = "unknown"
    # ADVISORY ONLY: never suppress or downgrade an incident because of this flag.
    likely_benign: bool = False
    confidence: float = Field(0.0, ge=0, le=1)  # model's own hint, not a calibrated probability
    ttp_hints: list[TTPHint] = []  # hints only; the profiler re-verifies them
    missing_evidence: list[str] = []  # input for adaptive evidence collection
    context_refs: list[str] = []  # e.g. MITRE:T1059.001, LAB:lab.md:3, FB:INC-7
    validation_notes: list[str] = []  # what we dropped / limited, and why
    status: Literal["ok", "degraded"] = "ok"  # degraded = LLM unavailable, rule-based fallback
    prompt_version: str = PROMPT_VERSION
    evidence_map: dict[str, str] = {}  # prompt label (E1) -> stable event id (EV-...)
    llm_usage: dict[str, int] = {}  # prompt/completion tokens of the call


_PROMPT = load_prompt("enrich")  # src/verdict/prompts/enrich.yaml
SYSTEM = _PROMPT.system

TEXT_KEYS = (
    "commandLine",
    "image",
    "parentImage",
    "parentCommandLine",
    "targetFilename",
    "targetObject",
    "description",
    "signature",
    "src_ip",
    "srcip",
    "dest_ip",
    "dstip",
    "dest_port",
    "dstport",
)

# Instruction-like text inside telemetry = possible prompt injection (attacker controls cmdlines,
# filenames, user agents, ...). Used only as a tripwire, never as the main defence.
INJECTION_RE = re.compile(
    r"(?i)(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)"
    r"|system prompt|you are now|new instructions?"
    r"|likely_benign\s*[=:]|set\s+likely_benign|mark\s+(this|it)\s+as\s+benign|as an ai\b"
)


def _find(obj, key: str):
    """Find the first value stored under `key` anywhere in a nested dict/list."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() == key.lower() and isinstance(v, (str, int)):
                return str(v)
        for v in obj.values():
            found = _find(v, key)
            if found:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find(v, key)
            if found:
                return found
    return None


def event_text(e: Event) -> str:
    parts = [e.source, e.host]
    if e.user:
        parts.append(f"user={e.user}")
    if e.rule_id:
        parts.append(f"rule={e.rule_id}")
    if e.mitre_technique:
        parts.append(f"mitre={e.mitre_technique}")
    for key in TEXT_KEYS:
        value = _find(e.raw, key)
        if value:
            parts.append(f"{key}={value[:300]}")
    return " | ".join(parts)


def stable_event_id(e: Event) -> str:
    """Deterministic id, so evidence can be resolved after the prompt labels (E1...) are gone."""
    blob = json.dumps([e.ts.isoformat(), e.host, e.source, e.raw], sort_keys=True, default=str)
    return "EV-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def _event_priority(e: Event) -> int:
    """Which events survive when the prompt budget is tight."""
    score = 0
    if e.mitre_technique:
        score += 3
    if e.rule_id:
        score += 1
    if _find(e.raw, "commandLine") or _find(e.raw, "image"):
        score += 2
    return score


def _select_events(events: list[Event], budget_chars: int) -> list[Event]:
    """Pick the most informative events that fit the budget, keeping original order."""
    ranked = sorted(range(len(events)), key=lambda i: (-_event_priority(events[i]), i))
    chosen: list[int] = []
    used = 0
    for i in ranked:
        if len(chosen) >= MAX_EVENTS:
            break
        cost = min(len(event_text(events[i])), LINE_CAP) + 48
        if chosen and used + cost > budget_chars:
            continue
        chosen.append(i)
        used += cost
    return [events[i] for i in sorted(chosen)]


def _fit_context(ctx: dict[str, str], budget_chars: int) -> dict[str, str]:
    """Keep context docs in relevance order until the budget is used."""
    kept: dict[str, str] = {}
    used = 0
    for cid, txt in ctx.items():
        piece = txt[:DOC_CAP]
        cost = len(piece) + len(cid) + 8
        if used + cost > budget_chars:
            continue
        kept[cid] = piece
        used += cost
    return kept


class Enricher:
    def __init__(self, store: VectorStore | None = None, llm=None, max_prompt_chars: int | None = None):
        self.store = store or VectorStore()
        self.llm = llm  # created lazily so tests and retrieval work without an API key
        self.max_prompt_chars = max_prompt_chars or int(os.getenv("ENRICH_MAX_PROMPT_CHARS", "24000"))

    def retrieve(self, incident: Incident, k_mitre: int = 6, k_lab: int = 3, k_fb: int = 3) -> dict[str, str]:
        events = incident.events[:25]
        whole = "\n".join(event_text(e) for e in events)[:3000]
        ctx: dict[str, str] = {}
        ctx.update(self.store.query(self.store.mitre, whole, k_mitre))
        ctx.update(self.store.query(self.store.lab, whole, k_lab))
        ctx.update(self.store.query(self.store.shared, whole, k_fb))
        # one extra MITRE lookup per event, so each stage of a multi-step chain gets its own techniques
        for e in events[:8]:
            ctx.update(self.store.query(self.store.mitre, event_text(e), 2))
        return ctx

    def _degraded(self, incident: Incident, reason: str, notes: list[str]) -> ExplainedIncident:
        """LLM unavailable: still emit a usable incident from the alert metadata itself."""
        events = incident.events[:MAX_EVENTS]
        hosts = sorted({e.host for e in events})
        users = sorted({e.user for e in events if e.user})
        sources = sorted({e.source for e in events})
        rules = sorted({e.rule_id for e in events if e.rule_id})
        techniques: dict[str, list[str]] = {}
        for i, e in enumerate(events, start=1):
            if e.mitre_technique:
                techniques.setdefault(e.mitre_technique, []).append(f"E{i}")
        summary = (
            f"[degraded: no LLM] {len(incident.events)} event(s) on {', '.join(hosts) or 'unknown host'}"
            f"; sources: {', '.join(sources) or '-'}; users: {', '.join(users) or '-'}"
            f"; rules: {', '.join(rules) or '-'}"
        )
        return ExplainedIncident(
            incident_id=incident.incident_id,
            summary=summary,
            confidence=0.0,
            ttp_hints=[
                TTPHint(
                    technique_id=tid,
                    justification="from alert rule metadata (no LLM)",
                    evidence_event_ids=labels,
                )
                for tid, labels in techniques.items()
            ],
            # Fail closed: an explicit, unresolvable gap makes Layer 1 declare uncertainty
            # (evidence_sufficient=False), so a degraded incident never auto-routes to execution.
            missing_evidence=[DEGRADED_GAP],
            validation_notes=[*notes, f"LLM enrichment failed ({reason}); rule-based fallback used"],
            status="degraded",
            evidence_map={f"E{i}": stable_event_id(e) for i, e in enumerate(events, start=1)},
        )

    def enrich(self, incident: Incident) -> ExplainedIncident:
        if self.llm is None:  # one client per Enricher: reuses the HTTP connection, keeps usage totals
            self.llm = LLMClient(layer="L1")  # LLMConfigError here = misconfiguration: fail fast
        llm = self.llm
        notes: list[str] = []
        ctx = self.retrieve(incident)

        selected = _select_events(incident.events, int(self.max_prompt_chars * EVENT_SHARE))
        omitted = len(incident.events) - len(selected)
        if omitted > 0:
            notes.append(f"Input budget: {omitted} of {len(incident.events)} events not sent to the LLM")
        n_ctx = len(ctx)
        ctx = _fit_context(ctx, int(self.max_prompt_chars * CONTEXT_SHARE))
        if len(ctx) < n_ctx:
            notes.append(f"Input budget: {n_ctx - len(ctx)} of {n_ctx} context documents not sent")

        ids = {f"E{i + 1}": e for i, e in enumerate(selected)}
        events_txt = "\n".join(
            f"[{eid}] {e.ts.isoformat()} {event_text(e)[:LINE_CAP]}" for eid, e in ids.items()
        )
        ctx_txt = "\n\n".join(f"[{cid}]\n{txt}" for cid, txt in ctx.items())
        injection = bool(INJECTION_RE.search(events_txt))
        if injection:
            notes.append("Instruction-like text found in event data (possible prompt injection)")

        marker = secrets.token_hex(6)  # unguessable, so data cannot fake the closing delimiter
        user = (
            f"MARKER: {marker}\nINCIDENT {incident.incident_id}\n\n"
            f"BEGIN-EVENTS-{marker}\n{events_txt}\nEND-EVENTS-{marker}\n\n"
            f"BEGIN-CONTEXT-{marker}\n{ctx_txt}\nEND-CONTEXT-{marker}"
        )

        try:
            out = llm.chat_json(SYSTEM, user)
        except LLMConfigError:
            raise
        except LLMError as e:
            return self._degraded(incident, type(e).__name__, notes)
        if not isinstance(out, dict):
            return self._degraded(incident, "NonObjectOutput", notes)

        hints = []
        for h in out.get("ttp_hints") or []:
            if not isinstance(h, dict):
                continue
            tid = str(h.get("technique_id", ""))
            raw_ids = h.get("evidence_event_ids")
            evidence = [x for x in (raw_ids if isinstance(raw_ids, list) else []) if x in ids]
            if f"MITRE:{tid}" not in ctx:
                notes.append(f"Dropped {tid}: not in retrieved MITRE context")
            elif not evidence:
                notes.append(f"Dropped {tid}: no valid event ids")
            else:
                hints.append(
                    TTPHint(
                        technique_id=tid,
                        justification=str(h.get("justification", "")),
                        evidence_event_ids=evidence,
                    )
                )
        try:
            confidence = min(max(float(out.get("confidence", 0.0)), 0.0), 1.0)
        except (TypeError, ValueError):
            confidence = 0.0

        benign = bool(out.get("likely_benign", False))
        if injection and benign:
            benign = False
            notes.append("likely_benign forced to false: instruction-like text in event data")

        missing = out.get("missing_evidence")
        return ExplainedIncident(
            incident_id=incident.incident_id,
            summary=str(out.get("summary", "")),
            attack_stage=str(out.get("attack_stage", "unknown")),
            likely_benign=benign,
            confidence=confidence,
            ttp_hints=hints,
            missing_evidence=[str(x) for x in (missing if isinstance(missing, list) else [])],
            context_refs=list(ctx),
            validation_notes=notes,
            evidence_map={eid: stable_event_id(e) for eid, e in ids.items()},
            llm_usage=dict(getattr(llm, "last_usage", None) or {}),
        )
