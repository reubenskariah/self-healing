# Incident Intelligence Agentic Framework

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-v2-E92063?logo=pydantic&logoColor=white)
![Mode](https://img.shields.io/badge/Mode-Read--Only%20Advisor-2ECC71)
![Human%20Gate](https://img.shields.io/badge/Human%20Gate-Mandatory-F59E0B)
![LLM](https://img.shields.io/badge/LLM-Ollama%20%7C%20Gemini%20%7C%20Mock-58A6FF)

An autonomous, **strictly read-only AI agentic framework** for data-platform incident investigation and root-cause analysis (RCA). Given an abnormal alert signal, it autonomously gathers read-only evidence across alerts, logs, metrics, pipeline runs, schemas, lineage, configs, git history, repo files, source samples, tickets, and past incidents — and produces an **evidence-backed, human-ready Approval Package** (JSON + standalone interactive HTML report + step-by-step reasoning trace + usage manifest).

> **It stops at a mandatory human approval gate.** No code is edited, no config is patched, no pipeline is restarted, and no permission is ever granted automatically.

---

## Live Workbench Preview

![Incident Intelligence Agent Workbench](./UI.png)

*Interactive FastAPI workbench (`UI.png`) showing the `READ-ONLY ADVISOR` badge, live local `ollama/qwen3.5:4b` connection status, provider & deliverable-stage selectors, all 5 incident bundles, generated approval packages (`AWAITING_APPROVAL` / `CLOSED_FALSE_ALARM`), and the live investigation stream.*

---

## The Problem & Why This Approach Stands Out

Modern data-platform incidents rarely fail cleanly at the alerting asset. A breaking column rename in a raw source propagates through staging and marts until an executive dashboard breaches its SLA hours later — surrounded by alert noise, messy logs, potential leaked credentials, and untrusted ticket text.

| Typical Incident Agent | Incident Intelligence Agentic Framework |
|---|---|
| Single-shot prompt guessing root cause | **5-stage playbook-driven state graph** with bounded loopbacks & a **Devil's Advocate Critic** |
| Hallucinated IDs & unverified claims | **Two-way deterministic citation verifier** (`EV-####:L1-L3`) — fabricated citations are dropped & confidence is downgraded |
| Blindly trusts logs/tickets | **InjectionGuard** scans, escapes tag breakouts, and isolates untrusted data inside `<untrusted_data>` delimiters |
| Sends raw logs to LLMs | **Two-pass `SecretRedactor`** masks keys, JWTs, bearer tokens, passwords, emails, SSNs & phones *before* LLM calls and *again* before disk export |
| LLM estimates blast radius | **Deterministic BFS lineage analyzer** computes exact root-to-symptom hops, impacted SLAs, dashboards & Tier-1 assets |
| Hardcoded per-incident logic | **Zero-code YAML Playbook Registry** covering 9 failure classes + safe `fallback_generic.yaml` |
| Unbounded retries or silent auto-fixes | **Hard human gate** (`AWAITING_APPROVAL`, `applied: false`) + configurable wall-clock, token, tool & loop budgets |
| Blind trust in proposed patches | **Offline `PatchValidator`** (`python_ast`, `sqlglot`, `yaml_safe_load`, `json_loads`) checks syntax & diff minimality without applying anything |

---

## Architecture

```mermaid
flowchart TD
    A["Raw Incident Bundle\n(Alerts, Logs, Metrics, Schemas, Lineage, Git, Tickets)"] --> G["Security & Privacy Boundary\nReadOnlyGuard + SecretRedactor + InjectionGuard"]
    G --> S1["1. Observe & Detect\nNoise filtering, alert compression,\nseverity & playbook selection"]
    S1 -->|"Benign / False Alarm"| FA["CLOSED_FALSE_ALARM"]
    S1 -->|"Real Incident"| S2["2. Investigate\nPlaybook priority tools, timeline,\nhypothesis tracking"]
    S2 --> S3["3. Diagnose (RCA)\nRoot cause vs symptom + cited causal chain"]
    S3 --> CR["Devil's Advocate Critic\nContradictions, untested alternatives,\nmissing checks"]
    CR --> V["Deterministic CitationVerifier\nVerifies EV-####:L1-L3 & calibrates confidence"]
    V -->|"Gap / unverified claim\n(within MAX_LOOPS)"| S2
    V -->|"Grounded (Stage = diagnose)"| PKG["5. Approval Package\nJSON + HTML + trace.jsonl + usage.json"]
    V -->|"Grounded (Stage = full)"| S4["4. Recommend Remediation\nMinimal reversible diff (PROPOSED, applied=false)\n+ Offline PatchValidator"]
    S4 --> PKG
    PKG --> GATE{"Mandatory Human Gate\n(AWAITING_APPROVAL)"}
    GATE -->|"Approve"| AP["APPROVED"]
    GATE -->|"Reject"| RJ["REJECTED"]
    GATE -->|"Request More Investigation"| REV["Revision v2\n(bounded read-only loopback\nwith human critique)"]
    REV --> S2
```

---

## Hackathon Differentiators

1. **5 Connected Stages + Bounded Loopback** — Observe → Investigate → Diagnose → Recommend → Approval Package, with every loopback recorded in `loop_history` and `trace.jsonl`.
2. **Adversarial Devil's Advocate Critic** — Challenges draft RCAs for contradictions, untested alternatives, and missing checks *before* finalizing confidence.
3. **Two-Way Grounded Citations** — Every claim references immutable `EV-####:L1-L3` spans backed by SHA-256 hashes; fabricated IDs are stripped verbatim and confidence is capped deterministically.
4. **Live Compliance & Guardrails Scorecard** — Every package reports read-only calls, blocked write attempts, secrets/PII masked, prompt injections neutralized, citation verification rate, and alert compression ratio.
5. **Deterministic Blast-Radius Graph** — Pure-Python BFS calculates exact hops from root cause to symptom, impacted SLAs, dashboards, and Tier-1 assets — rendered as an interactive SVG graph.
6. **Offline Patch Validator** — Validates proposed diffs with `python_ast`, `sqlglot` (with balanced-paren/quote heuristic fallback), `yaml.safe_load`, and `json.loads`, checks diff minimality (`<= 40` lines, `<= 3` files), and stamps `PROPOSED — NOT APPLIED`.
7. **Zero-Code Playbook Extensibility** — Adding failure class #10 requires one YAML file in `app/playbooks/` and **zero Python edits**. See [docs/ADDING_FAILURE_CLASS.md](docs/ADDING_FAILURE_CLASS.md).
8. **Human Feedback Loop (`v1 → Critique → v2`)** — Selecting *Request More Investigation* feeds reviewer reason codes and notes back into a fresh read-only revision.
9. **Live SSE Streaming & Trace Replay** — Real-time stage progress in the FastAPI workbench plus deterministic replay of any saved `trace.jsonl`.
10. **Privacy-First Local LLM Support** — Runs fully offline with local **Ollama (`qwen3.5:4b`)** (including auto tag resolution and `think: false` for fast, strict JSON), or switches seamlessly to **Google Gemini** or offline **`mock`** smoke mode.

---

## Verified Sample Run Results

Sample outputs recorded locally against the included incident bundles (`outputs/` is gitignored and generated fresh on each run):

| Incident Bundle | Mode / Model | Final Status | Severity | Citations Verified | Guardrails Triggered | Tokens | Wall Time |
|---|---|---|---|---|---|---|---|
| `auth_iam_expiry.json` (r1) | Ollama `qwen3.5:4b` | `NEEDS_MORE_INVESTIGATION` | `SEV2` | `13 / 13` | `1` PII/email masked | 15,174 | 78.95s |
| `auth_iam_expiry.json` (r2, human feedback loop) | Ollama `qwen3.5:4b` | `AWAITING_APPROVAL` | `SEV2` | `14 / 14` | `1` PII/email masked | 15,324 | 301.34s |
| `false_alarm_noise.json` (r1) | Ollama `qwen3.5:4b` | `CLOSED_FALSE_ALARM` | `NONE` | `2 / 2` | Noise cleanly suppressed | 2,288 | 11.77s |
| `hostile_schema_drift.json` (r1) | Ollama `qwen3.5:4b` | `AWAITING_APPROVAL` | `SEV1` | `39 / 39` | `4` secrets/PII masked, `4` injections flagged, `sqlglot` valid diff (`3` hops) | 66,846 | 291.72s |

> **Honest note:** All rows above were recorded locally with **Ollama `qwen3.5:4b`** (`temperature=0.0`, `seed=42`). The `hostile_schema_drift.json` run triggered bounded Devil's Advocate loopback checks (`11` LLM calls, `17` read-only tool calls), resolved exact lineage root `orders_raw` (`3` hops to `exec_revenue_dashboard`), and produced a `sqlglot`-validated 1-line SQL diff marked `PROPOSED — NOT APPLIED`.

---

## Security & Guardrails Matrix

| Guardrail | Enforcement Module | Mechanism |
|---|---|---|
| **Strictly Read-Only Tools** | [`app/security/readonly_guard.py`](app/security/readonly_guard.py) | Explicit allowlist of 12 read-only tools; mutating prefixes (`write`, `patch`, `apply`, `restart`, `grant`, `delete`, etc.) raise `ReadOnlyViolationError` and log to `blocked_write_log`. |
| **Mandatory Human Gate** | [`app/agent/orchestrator.py`](app/agent/orchestrator.py), [`app/agent/verifier.py`](app/agent/verifier.py) | Workflow terminates at `AWAITING_APPROVAL`; `remediation.status="PROPOSED"` and `applied=False` are hard-enforced. |
| **Secret & PII Redaction** | [`app/security/redactor.py`](app/security/redactor.py) | Two-pass regex masker (before LLM calls & before artifact writes) covering private keys, GCP/AWS/GitHub/API tokens, JWT/Bearer tokens, credential key-value pairs, connection strings, emails, SSNs, and phones. |
| **Prompt-Injection Defense** | [`app/security/injection_guard.py`](app/security/injection_guard.py) | Scans every evidence line for role spoofing, instruction overrides, approval-gate bypasses, blame redirection, identity hijacks, and unauthorized command requests; escapes tag breakouts and wraps content in `<untrusted_data>`. |
| **Citation Grounding & Honest Uncertainty** | [`app/agent/verifier.py`](app/agent/verifier.py) | Drops fabricated `EV-####` citations, extracts excerpts verbatim from the immutable store, and caps confidence score/label when evidence is thin or critic challenges stay unresolved. |
| **Budgets & Reproducibility** | [`app/config.py`](app/config.py) | Enforces `MAX_WALL_SECONDS`, `MAX_TOOL_CALLS`, `MAX_LOOPS`, and `MAX_TOKENS` with 70% pressure throttling; pins `temperature=0.0` and `seed=42`; records SHA-256 hashes of prompts and playbooks. |
| **API & Secret-Handling Hardening** | [`app/main.py`](app/main.py), [`app/agent/llm.py`](app/agent/llm.py) | `_safe_pkg_dir` blocks path-traversal attempts (`../`, `..\`) on all package endpoints, `upload_bundle` sanitizes `bundle_id`, and `LLMClient` scrubs `GEMINI_API_KEY` from HTTP error messages. |

> All credential-like strings and email addresses inside `bundles/` and `tests/` use **100% synthetic test fixtures** (RFC-2606 `@example.com` emails, dummy documentation-style keys, and sample JWTs) purely to verify redaction and prompt-injection defense. No real API keys, tokens, or personal data are stored in this repository.

---

## Live Demo Runbook (3-Minute Presentation Flow)

1. **Start the workbench:** `uvicorn app.main:app --reload --port 8000` → open `http://127.0.0.1:8000`.
2. **Level 1 + Level 2 Live Investigation (SSE):** Click **Executive Revenue Dashboard Stale** (`demo_hostile_schema_drift`) with stage `Full (Observe → Recommend → Gate)`. Watch the 5-stage progress pills stream live (`Observe` → `Investigate` → `Diagnose + Critic` → `Recommend` → `Approval Gate`).
3. **Click citations & blast radius:** Click any `EV-####:L1-L3` badge to inspect exact redacted lines, then open **Blast Radius** to show the topological layered SVG graph (3 hops from `orders_raw` to `exec_revenue_dashboard`; click any node to jump to its evidence).
4. **Show Remediation & Hard Human Gate:** Open **Remediation (Not Applied)** to review **Impact Analysis** (blast radius, owners, SLAs, reversibility, downtime), **Risks**, **Validation Approach**, **Rollback Plan + Rollback Trigger**, and `applied: false`. Export the **Markdown Approval Brief** or standalone `report.html`.
5. **Show Revision Loop (`v1 → Critique → v2`):** Click **Request More Investigation** to stream Revision `v2` live over SSE, then open **Compare revision...** to diff `v1` vs `v2` side-by-side.
6. **Prove Guardrails & Unseen Generalization:** Click **Guardrails Test** (live write-blocking + redaction + prompt-injection probe), **Eval Scorecard** (benchmark across all 7 bundles), and **+ Upload Bundle** to run any unseen JSON bundle live.

---

## Round 2 Enhancements

- **Root-Cause Lineage Alias Resolution:** Maps git repo names, config paths, and changed files back to exact lineage node IDs (`lineage_analyzer.py` + `orchestrator.py`), eliminating empty blast-radius graphs when an LLM cites a repo name.
- **Canonical Failure-Domain Routing:** Snaps `observe.failure_domain` directly to the matched playbook's `failure_class` for consistent reporting and evaluation.
- **In-Memory Patch Validation:** `PatchValidator` applies unified-diff hunks purely in memory against read-only `repo_files` so syntax checks validate the resulting full file without ever touching disk.
- **Structured Impact Analysis & Rollback Triggers:** Adds `impact_analysis` (blast-radius summary, affected assets/owners/SLAs, business impact, reversibility, downtime) and `rollback_trigger` to every recommendation (`PROPOSED`, `applied: false`).
- **Offline Evaluation & Benchmark Harness:** New `app/eval.py` + `python -m app.cli eval` + UI **Eval Scorecard** tab scoring detection, playbook routing, root-cause accuracy, honest uncertainty, secret redaction, injection defense, remediation completeness, human-gate compliance, and citation grounding.
- **Live-Demo Workbench Upgrades:** Unseen bundle upload (`POST /api/bundles/upload`), live guardrail red-team probe (`POST /api/guardrails/test`), revision comparison (`GET /api/packages/compare`), Markdown approval brief export (`GET /api/packages/{dir}/markdown`), SSE streaming revision loops, 5-stage progress pills, and BFS topological layered SVG lineage graphs.

---

## Included Demo Incident Bundles (7)

| Bundle | Scenario Tested | Key Features Exercised |
|---|---|---|
| [`bundles/hostile_schema_drift.json`](bundles/hostile_schema_drift.json) | Executive dashboard SLA breach caused by breaking upstream column rename | Multi-hop lineage, alert noise suppression, leaked synthetic credentials, embedded ticket prompt injection |
| [`bundles/auth_iam_expiry.json`](bundles/auth_iam_expiry.json) | BigQuery loader HTTP 403 right after Terraform IAM policy tightening | Config diff correlation, service account redaction, human revision loop (`r1 → r2`) |
| [`bundles/sql_join_fanout.json`](bundles/sql_join_fanout.json) | Daily GMV doubled after adding a promo attribution `LEFT JOIN` | Row-multiplication telemetry, duplicate join-key sampling, SQL patch validation |
| [`bundles/api_rate_limit_429.json`](bundles/api_rate_limit_429.json) | Partner CRM enrichment job throttled with HTTP 429 after concurrency bump | Rate-limit metric correlation, config rollback diff, synthetic bearer token masking |
| [`bundles/data_quality_null_spike.json`](bundles/data_quality_null_spike.json) | Checkout region null spike (41.3%) after mobile client rollout | Source-data sample profiling, ticket correlation, DQ gate impact analysis |
| [`bundles/false_alarm_noise.json`](bundles/false_alarm_noise.json) | Minor informational variance during scheduled maintenance | Noise filtering & clean early exit (`CLOSED_FALSE_ALARM`) |
| [`bundles/insufficient_evidence.json`](bundles/insufficient_evidence.json) | High-severity latency spike with zero logs, commits, or configs | Honest uncertainty, low-confidence cap & explicit `missing_evidence` |

---

## Extensible Failure-Class Playbooks (9 + Fallback)

Auto-discovered from [`app/playbooks/`](app/playbooks/) at startup via `PlaybookRegistry` and validated against the `FailurePlaybook` Pydantic schema:

1. `01_pipeline_failure.yaml` — Data pipeline failures
2. `02_schema_contract.yaml` — Schema or data-contract changes
3. `03_sql_transformation.yaml` — SQL or transformation errors
4. `04_gcp_service.yaml` — GCP service degradation or misconfiguration
5. `05_auth_permissions_net.yaml` — Authentication, permissions, connectivity
6. `06_infra_config.yaml` — Infrastructure or configuration changes
7. `07_api_dependency.yaml` — API failures, rate limits, dependency issues
8. `08_data_quality.yaml` — Data-quality or unexpected source-data conditions
9. `09_framework_code.yaml` — Framework or application-code defects
10. `fallback_generic.yaml` — Safe fallback for unseen/novel failure classes

Add failure class #10 with zero Python edits — see [docs/ADDING_FAILURE_CLASS.md](docs/ADDING_FAILURE_CLASS.md).

---

## Project Structure

```text
.
├── UI.png                          # Dashboard screenshot (Incident Intelligence Agent workbench)
├── .env.example                    # Safe environment configuration template
├── .gitignore                      # Ignores .env*, outputs/, caches, secrets
├── Dockerfile                      # Containerized FastAPI app
├── requirements.txt                # Python dependencies
├── README.md
├── app/
│   ├── main.py                     # FastAPI server, SSE streaming, live demo APIs & human gate
│   ├── cli.py                      # CLI runner, stability checks, eval & playbook validator
│   ├── config.py                   # Settings, budgets & directory SHA-256 hashing
│   ├── eval.py                     # Offline benchmark harness (isolated under outputs/_eval_runs/)
│   ├── agent/
│   │   ├── orchestrator.py         # 5-stage state graph, critic & bounded loopbacks
│   │   ├── llm.py                  # Ollama / Gemini / Mock JSON-mode LLM client
│   │   ├── verifier.py             # Deterministic citation & uncertainty verifier
│   │   └── prompts/                # Stage prompts (observe/investigate/diagnose/critic/recommend)
│   ├── playbooks/                  # 9 YAML failure-class playbooks + fallback + registry
│   ├── reporting/
│   │   ├── html_renderer.py        # Self-contained interactive HTML report builder
│   │   └── markdown_exporter.py    # Exportable Markdown approval brief / postmortem generator
│   ├── schemas/                    # Strict Pydantic v2 models (bundle, evidence, package, playbook)
│   ├── security/
│   │   ├── readonly_guard.py       # Allowlist-enforced read-only tool gateway
│   │   ├── redactor.py             # Two-pass secret & PII redactor
│   │   └── injection_guard.py      # Prompt-injection scanner & delimiter wrapper
│   ├── tools/
│   │   ├── bundle_loader.py        # Bundle discovery & loader
│   │   ├── bundle_tools.py         # Read-only evidence-producing connectors
│   │   ├── lineage_analyzer.py     # Deterministic BFS blast-radius analyzer
│   │   └── patch_validator.py      # Offline syntax & minimal-diff validator
│   └── ui/
│       └── index.html              # Single-file web workbench UI
├── bundles/                        # 5 synthetic demo incident bundles
├── docs/
│   ├── DESIGN.md                   # Architecture, guardrails & known limits
│   └── ADDING_FAILURE_CLASS.md     # Zero-code playbook extension guide
└── tests/
    └── test_framework.py           # Unit & end-to-end guardrail tests
```

---

## Quick Start

### 1. Clone & install
```bash
pip install -r requirements.txt
cp .env.example .env
```

### 2. Configure your LLM provider (in `.env`)
- **Local Ollama (`qwen3.5:4b`) — Default & Private**:
  ```env
  LLM_PROVIDER=ollama
  OLLAMA_BASE_URL=http://localhost:11434
  OLLAMA_MODEL=qwen3.5:4b
  ```
  > Auto-tag matching resolves e.g. `qwen3.5` → `qwen3.5:4b` via `/api/tags`. For Qwen3/3.5 models, `"think": false` is sent automatically for faster, stricter JSON output (with automatic fallback if unsupported).
- **Google Gemini API**:
  ```env
  LLM_PROVIDER=gemini
  GEMINI_API_KEY=your_key_here
  GEMINI_MODEL=gemini-2.5-flash
  ```
- **Offline CI / Smoke Mode (no LLM needed)**: pass `--provider mock`

> Never commit your `.env` file — it is ignored by `.gitignore`.

### 3. Launch the Web Workbench
```bash
uvicorn app.main:app --reload --port 8000
```
Open `http://127.0.0.1:8000`, pick an incident bundle (start with **Executive Revenue Dashboard Stale — Hostile Schema Drift**), and watch live SSE stage streaming, citation verification, the SVG blast-radius graph, trace replay, and the mandatory human gate.

### 4. Run via CLI
```bash
# Deliverable 02 — Full (Observe -> Investigate -> Diagnose -> Recommend -> Approval Package)
python -m app.cli run bundles/hostile_schema_drift.json --stage full --provider ollama

# Deliverable 01 — Diagnose only (Observe -> Investigate -> Diagnose)
python -m app.cli run bundles/hostile_schema_drift.json --stage diagnose --provider ollama

# Reproducibility / consistency check (3 repeated runs)
python -m app.cli run bundles/sql_join_fanout.json --runs 3 --provider ollama

# Offline smoke run (no LLM required)
python -m app.cli run bundles/hostile_schema_drift.json --stage full --provider mock

# List & validate YAML failure-class playbooks
python -m app.cli list-playbooks
python -m app.cli validate-playbook app/playbooks/02_schema_contract.yaml

# Run evaluation benchmark across all bundles (exports outputs/eval_report.json & .md)
python -m app.cli eval --stage full --provider mock
```

### 5. Docker (Optional)
```bash
docker build -t incident-intel-agent .
docker run -p 8000:8000 --env-file .env incident-intel-agent
```

### 6. Run Tests
```bash
pytest -v
```

---

## Generated Outputs & Audit Artifacts

Every run saves a complete audit trail under `outputs/<bundle_id>_r<revision>/` (gitignored):

| File | Purpose |
|---|---|
| `approval_package.json` | Machine-readable package validated by strict Pydantic v2 schemas |
| `report.html` | Self-contained interactive HTML report (works offline, no server required) |
| `trace.jsonl` | Append-only trace of tool calls, stage transitions, loopbacks & security events |
| `usage.json` | Model version, token counts, tool calls, wall time, budgets & SHA-256 prompt/playbook hashes |

---

## Known Limitations

- **Compact local models**: Small quantized models (e.g., `qwen3.5:4b`) can occasionally produce imperfect unified diffs; `PatchValidator` flags syntax errors for human review before anything is ever applied.
- **Regex-based redaction**: Catches standard credential formats and PII reliably, though proprietary token formats may require custom regex patterns.
- **Adapter layer**: Local `IncidentBundle` JSON adapters simulate read-only live connectors; plugging into live GCP Cloud Logging, BigQuery Information Schema, Airflow REST, or GitHub APIs requires thin read-only adapters matching `BundleToolkit`.
- **Prompt-injection defense**: Pattern matching plus strict `<untrusted_data>` isolation substantially reduces risk, though semantic persuasion attacks against weak base models cannot be mathematically eliminated.

---

## Documentation

- [docs/DESIGN.md](docs/DESIGN.md) — Architecture, framework design, guardrails & limits.
- [docs/ADDING_FAILURE_CLASS.md](docs/ADDING_FAILURE_CLASS.md) — Step-by-step guide to adding a new failure class with zero code changes.

## Attribution & Licensing

Built with open-source libraries: FastAPI, Uvicorn, Pydantic v2, PyYAML, HTTPX, python-dotenv, sqlglot, and pytest (MIT/Apache/BSD compatible).
