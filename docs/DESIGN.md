# Design Document — Incident Intelligence Agentic Framework

## 1. Architecture Overview

The system is a **read-only, evidence-grounded, playbook-driven state graph** executing five connected responsibilities with bounded loopbacks and a hard human-in-the-loop gate:

1. **Observe & Detect** (`app/agent/orchestrator.py`): Ingests alerts, metrics, lineage, and initial error logs; separates real incidents from benign noise; groups correlated alerts (reporting compression ratio); assigns severity justified by business impact/SLA/spread; classifies failure domain and selects a reusable YAML playbook (falling back to `fallback_generic.yaml` for unseen classes).
2. **Investigate**: Executes the playbook's priority read-only tools plus targeted follow-up calls requested by the LLM. Reconstructs a chronological timeline, evaluates multiple hypotheses (confirm/reject/inconclusive), and tracks remaining wall-clock/token/tool budgets.
3. **Diagnose (RCA) + Devil's Advocate Critic**: Separates downstream symptom from root cause, emits a cited causal chain, and invokes an independent **Critic** pass to hunt for contradictions, untested alternatives, and missing checks. High-severity gaps or dropped citations trigger a bounded loopback to Stage 2 (recorded in `loop_history` and `trace.jsonl`).
4. **Recommend Remediation** (Deliverable 02): Produces a minimal, reversible, non-applied recommendation (`status="PROPOSED"`, `applied=false`), runs an offline local syntax & minimal-diff validator (`python_ast`, `yaml_safe_load`, `json_loads`, `sqlglot`/heuristic), and attaches risks, validation steps, and rollback steps.
5. **Approval Package & Hard Human Gate**: Emits `approval_package.json`, standalone `report.html`, `trace.jsonl`, and `usage.json`. The pipeline terminates at `AWAITING_APPROVAL`. Reviewers may **Approve**, **Reject**, or **Request More Investigation** (which triggers Revision `v2` via a bounded read-only re-investigation carrying the human critique).

## 2. Reusable Playbook Framework (Rule 5)

All 9 required failure classes live declaratively under `app/playbooks/*.yaml` alongside `fallback_generic.yaml`:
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

`PlaybookRegistry` auto-discovers every YAML file at startup, validates it against the `FailurePlaybook` Pydantic schema, and exposes a compact catalog to Stage 1. **Zero Python edits** are required to add a new failure class (see `docs/ADDING_FAILURE_CLASS.md`).

## 3. Read-Only Tools & Security Guardrails

| Guardrail | Enforcement Mechanism | Audit Artifact |
|---|---|---|
| **Read-only investigation (Rule 1)** | Allowlist in `ReadOnlyGuard`; mutating verbs (`write`, `apply`, `restart`, `grant`, `delete`, etc.) raise `ReadOnlyViolationError`. | `blocked_write_log`, `trace.jsonl` |
| **Hard human gate (Rule 2)** | State machine terminates at `AWAITING_APPROVAL`; `applied` is Literal `False`; only external human action transitions status. | `human_decisions[]` |
| **No hard-coding (Rule 3)** | Playbooks describe investigation strategies only; zero incident IDs, table names, or error-string lookup tables. Static validator checks new playbooks. | `validate-playbook` CLI |
| **Evidence grounding (Rule 4)** | Every tool output receives immutable `EV-####` ID + SHA-256. `CitationVerifier` checks every ID & line span and replaces excerpts verbatim from store. | `citations_verified/total` |
| **Untrusted data defense (Rule 6)** | `InjectionGuard` scans every evidence line, flags role spoofs/overrides/gate bypasses, escapes breakout tags, and wraps content in `<untrusted_data>`. | `injection_details[]` |
| **Secret & PII masking (Rule 7)** | `SecretRedactor` runs *before* any LLM call and *again* before writing JSON/HTML/trace artifacts (GCP/AWS/GitHub keys, JWT/Bearer, passwords, emails, SSNs, phones). | `redaction_breakdown` |
| **Honest uncertainty (Rule 8)** | Missing evidence, ungrounded causal steps, or unresolved high-severity critic challenges deterministically cap confidence score/label. | `missing_evidence[]`, `honest_uncertainty_note` |
| **Budgets & Reproducibility (Rules 9–10)** | Configurable wall-clock/token/tool/loop limits with 70% pressure throttling; `temperature=0.0`, fixed `seed`, prompt & playbook SHA-256 hashes, `--runs N` stability check. | `usage.json` |

## 4. Provider Flexibility & Known Limits

- **LLM Providers**: Supports local **Ollama (`qwen3.5:4b`)** with automatic tag resolution, **Google Gemini REST API**, and a clearly labelled offline `mock` mode for CI/unit testing.
- **Known Limits**:
  - Small local models (e.g., compact quantized `qwen3.5:4b`) can occasionally emit imperfect unified diffs; the offline `PatchValidator` flags syntax errors for human review before anything is applied.
  - Regex-based secret masking catches standard credential formats and PII but may miss arbitrary proprietary token formats without custom patterns.
  - Local `IncidentBundle` adapters simulate read-only live platform connectors; connecting live GCP Cloud Logging, BigQuery Information Schema, Airflow REST, or GitHub APIs requires adding thin read-only adapter classes implementing the same `BundleToolkit` method signatures.
  - Prompt-injection detection combines deterministic pattern matching with strict `<untrusted_data>` isolation, which reduces risk substantially but does not eliminate all semantic persuasion attacks against weak base models.
