# Verdict - Agentic SOC

Evidence-grounded, agentic SOC framework: connects evidence, reasoning and verified response in one workflow.
FCIS ASU Graduation Project 2026-2027 (Cybersecurity).

## Architecture
- Layer 1 - Perception: normalization and noise reduction, LLM enrichment + RAG, adaptive evidence collection, APT behavioral profiling, bounded evidence sufficiency check
- Layer 2 - Agentic Reasoning: NCE, SSE, RSEM (used only when controls are unclear)
- Layer 3 - Action and Playbook: control mapping, guardrails, dry-run execution
- Shared knowledge and evidence store (ChromaDB + SQLite)

## Repo layout
- `src/verdict/` - source code, one folder per layer
- `lab/` - Wazuh, CALDERA, GHOSTS configs and attack scenarios
- `tests/` - unit tests and small sample alerts
- `docs/` - project references and Layer 1
  [pipeline](docs/layer1/pipeline.md) and [schema](docs/layer1/normalized_event.md) documentation

## Quick start
```bash
git clone https://github.com/Salmaosama15/VerdictAgenticSoc.git
cd VerdictAgenticSoc
cp .env.example .env
pip install -r requirements.txt -r requirements-dev.txt
pytest -q
```

## Workflow
- `main`: stable, demo-ready. `dev`: integration.
- Work on `yourname/topic` branches and open a PR into `dev`.
- Never commit `.env`, certificates, datasets, model weights or malware payloads.

## Team
Salma Osama, Sarah Abdullah, Menatalla Ahmed, Carol Hany, Farah Mohamed
Supervisors: Dr. Mahmoud Mounieer / TA. Mostafa Shawki
