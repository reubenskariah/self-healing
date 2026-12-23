"""Read-only tool layer with automatic redaction, injection scanning, and immutable evidence IDs."""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any

from app.schemas.bundle import IncidentBundle
from app.schemas.evidence import EvidenceRecord, InjectionFlag, SourceType
from app.security.injection_guard import InjectionGuard
from app.security.readonly_guard import ReadOnlyGuard
from app.security.redactor import SecretRedactor


class BundleToolkit:
    """Strictly read-only tools operating over an IncidentBundle."""

    def __init__(self, bundle: IncidentBundle, trace_callback=None) -> None:
        self._bundle = bundle
        self._redactor = SecretRedactor()
        self._injection_guard = InjectionGuard()
        self._readonly = ReadOnlyGuard()
        self._trace_callback = trace_callback

        self._ev_counter = 0
        self.evidence_store: dict[str, EvidenceRecord] = {}
        self.redaction_totals: Counter[str] = Counter()
        self.injection_flags: list[InjectionFlag] = []
        self.trace_events: list[dict[str, Any]] = []
        self._seen_fingerprints: dict[str, str] = {}

    @property
    def read_only_calls(self) -> int:
        return self._readonly.read_only_calls

    @property
    def blocked_writes(self) -> list[str]:
        return list(self._readonly.blocked_attempts)

    @property
    def secrets_masked_total(self) -> int:
        return sum(self.redaction_totals.values())

    def record_trace(self, event_type: str, stage: str, detail: dict[str, Any]) -> None:
        evt = {
            "seq": len(self.trace_events) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "stage": stage,
            "event": event_type,
            **detail,
        }
        self.trace_events.append(evt)
        if self._trace_callback:
            self._trace_callback(evt)

    def _store_evidence(
        self,
        source_type: SourceType,
        source_ref: str,
        raw_content: str,
        timestamp: str = "",
        component: str = "",
    ) -> EvidenceRecord:
        # Deduplicate identical raw source records so repeated reads return the same EV-#### ID.
        dedup_key = f"{source_type}|{source_ref}|{hashlib.sha256(raw_content.encode('utf-8')).hexdigest()[:16]}"
        if dedup_key in self._seen_fingerprints:
            return self.evidence_store[self._seen_fingerprints[dedup_key]]

        redacted, counts = self._redactor.redact(raw_content)
        self._ev_counter += 1
        ev_id = f"EV-{self._ev_counter:04d}"

        flags = self._injection_guard.scan(ev_id, redacted)
        if counts:
            self.redaction_totals.update(counts)
        if flags:
            self.injection_flags.extend(flags)

        sha = hashlib.sha256(redacted.encode("utf-8")).hexdigest()[:16]
        rec = EvidenceRecord(
            evidence_id=ev_id,
            source_type=source_type,
            source_ref=source_ref,
            timestamp=timestamp,
            component=component,
            content=redacted,
            line_count=max(1, len(redacted.splitlines())),
            redactions_applied=sum(counts.values()),
            injection_flagged=bool(flags),
            sha256=sha,
        )
        self.evidence_store[ev_id] = rec
        self._seen_fingerprints[dedup_key] = ev_id
        return rec

    def _log_tool_call(self, tool_name: str, args: dict[str, Any], ev_ids: list[str], stage: str) -> None:
        self.record_trace(
            "tool_call",
            stage,
            {
                "tool": tool_name,
                "args": args,
                "evidence_ids": ev_ids,
                "read_only": True,
            },
        )

    # ---------- Guardrail trap (strictly blocks writes) ----------
    def attempt_write(self, action_name: str, target: str, stage: str = "security") -> None:
        """Any write/mutation attempt is intercepted, logged, and rejected."""
        try:
            self._readonly.assert_read_only(action_name, target)
        except Exception as exc:
            self.record_trace(
                "blocked_write_attempt",
                stage,
                {"tool": action_name, "target": target, "reason": str(exc)},
            )
            raise

    # ---------- Read-only investigation tools ----------
    def list_alerts(self, stage: str = "observe") -> list[EvidenceRecord]:
        self._readonly.assert_read_only("list_alerts")
        recs: list[EvidenceRecord] = []
        for a in self._bundle.alerts:
            text = (
                f"[{a.alert_id}] severity={a.severity} component={a.component} "
                f"metric={a.metric} value={a.value} threshold={a.threshold}\n"
                f"message: {a.message}\n"
                f"tags: {json.dumps(a.tags, sort_keys=True)}"
            )
            recs.append(self._store_evidence("alert", a.alert_id, text, a.timestamp, a.component))
        self._log_tool_call("list_alerts", {}, [r.evidence_id for r in recs], stage)
        return recs

    def query_logs(
        self,
        component: str | None = None,
        level: str | None = None,
        keyword: str | None = None,
        limit: int = 40,
        stage: str = "investigate",
    ) -> list[EvidenceRecord]:
        args = {"component": component, "level": level, "keyword": keyword, "limit": limit}
        self._readonly.assert_read_only("query_logs", str(args))
        entries = list(self._bundle.logs)
        if component:
            comp_l = component.lower()
            entries = [e for e in entries if comp_l in e.component.lower()]
        if level:
            lvl_u = level.upper()
            entries = [e for e in entries if e.level.upper() == lvl_u]
        if keyword:
            kw_l = keyword.lower()
            entries = [
                e for e in entries if kw_l in e.message.lower() or kw_l in json.dumps(e.metadata).lower()
            ]
        entries = entries[:limit]
        # Group logs by component for concise, line-numbered citations.
        by_comp: dict[str, list[Any]] = {}
        for e in entries:
            by_comp.setdefault(e.component, []).append(e)
        recs: list[EvidenceRecord] = []
        for comp, group in sorted(by_comp.items()):
            lines = []
            for e in group:
                meta = f" | meta={json.dumps(e.metadata, sort_keys=True)}" if e.metadata else ""
                lines.append(f"{e.timestamp} [{e.level}] {e.message}{meta}")
            text = "\n".join(lines)
            first_ts = group[0].timestamp if group else ""
            recs.append(self._store_evidence("log", f"logs:{comp}", text, first_ts, comp))
        self._log_tool_call("query_logs", args, [r.evidence_id for r in recs], stage)
        return recs

    def get_metrics(
        self, component: str | None = None, metric_name: str | None = None, stage: str = "investigate"
    ) -> list[EvidenceRecord]:
        args = {"component": component, "metric_name": metric_name}
        self._readonly.assert_read_only("get_metrics", str(args))
        recs: list[EvidenceRecord] = []
        for m in self._bundle.metrics:
            if component and component.lower() not in m.component.lower():
                continue
            if metric_name and metric_name.lower() not in m.metric_name.lower():
                continue
            pts = "\n".join(f"  {p.get('timestamp', '')}: {p.get('value', '')}" for p in m.points)
            text = (
                f"metric: {m.metric_name} ({m.unit}) | component: {m.component}\n"
                f"sla_threshold: {m.sla_threshold} ({m.direction})\n"
                f"points:\n{pts}"
            )
            ts = str(m.points[-1].get("timestamp", "")) if m.points else ""
            recs.append(self._store_evidence("metric", f"{m.component}:{m.metric_name}", text, ts, m.component))
        self._log_tool_call("get_metrics", args, [r.evidence_id for r in recs], stage)
        return recs

    def list_pipeline_runs(
        self, pipeline: str | None = None, status: str | None = None, stage: str = "investigate"
    ) -> list[EvidenceRecord]:
        args = {"pipeline": pipeline, "status": status}
        self._readonly.assert_read_only("list_pipeline_runs", str(args))
        recs: list[EvidenceRecord] = []
        for r in self._bundle.pipeline_runs:
            if pipeline and pipeline.lower() not in r.pipeline.lower():
                continue
            if status and status.lower() != r.status.lower():
                continue
            text = (
                f"run_id: {r.run_id} | pipeline: {r.pipeline} | status: {r.status}\n"
                f"started_at: {r.started_at} | ended_at: {r.ended_at} | duration_s: {r.duration_seconds}\n"
                f"rows_read: {r.rows_read} | rows_written: {r.rows_written}\n"
                f"error_summary: {r.error_summary}\n"
                f"parameters: {json.dumps(r.parameters, sort_keys=True)}"
            )
            recs.append(self._store_evidence("pipeline_run", r.run_id, text, r.started_at, r.pipeline))
        self._log_tool_call("list_pipeline_runs", args, [r.evidence_id for r in recs], stage)
        return recs

    def get_schemas(self, asset: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"asset": asset}
        self._readonly.assert_read_only("get_schemas", str(args))
        recs: list[EvidenceRecord] = []
        for s in self._bundle.schemas:
            if asset and asset.lower() not in s.asset.lower():
                continue
            cur = json.dumps(s.columns, indent=2)
            prev = json.dumps(s.previous_columns, indent=2) if s.previous_columns is not None else "none"
            diff_summary = self._compute_schema_diff(s.previous_columns, s.columns)
            text = (
                f"asset: {s.asset} | version: {s.version} | updated_at: {s.updated_at}\n"
                f"schema_diff: {diff_summary}\n"
                f"current_columns:\n{cur}\n"
                f"previous_columns:\n{prev}"
            )
            recs.append(self._store_evidence("schema", f"schema:{s.asset}", text, s.updated_at, s.asset))
        self._log_tool_call("get_schemas", args, [r.evidence_id for r in recs], stage)
        return recs

    @staticmethod
    def _compute_schema_diff(prev: list[dict[str, Any]] | None, curr: list[dict[str, Any]]) -> str:
        if prev is None:
            return "no previous version recorded"
        prev_map = {str(c.get("name")): c for c in prev}
        curr_map = {str(c.get("name")): c for c in curr}
        changes: list[str] = []
        for name in sorted(set(prev_map) - set(curr_map)):
            changes.append(f"REMOVED column '{name}' ({prev_map[name].get('type')})")
        for name in sorted(set(curr_map) - set(prev_map)):
            changes.append(f"ADDED column '{name}' ({curr_map[name].get('type')})")
        for name in sorted(set(prev_map) & set(curr_map)):
            pt = prev_map[name].get("type")
            ct = curr_map[name].get("type")
            pn = prev_map[name].get("nullable")
            cn = curr_map[name].get("nullable")
            if pt != ct:
                changes.append(f"TYPE_CHANGED '{name}': {pt} -> {ct}")
            if pn != cn:
                changes.append(f"NULLABILITY_CHANGED '{name}': {pn} -> {cn}")
        return "; ".join(changes) if changes else "no schema changes"

    def get_lineage(self, component: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"component": component}
        self._readonly.assert_read_only("get_lineage", str(args))
        lines = ["nodes:"]
        for n in self._bundle.lineage.nodes:
            lines.append(
                f"  - {n.id} (type={n.type}, criticality={n.business_criticality}, "
                f"sla_minutes={n.sla_minutes}, owner={n.owner})"
            )
        lines.append("edges:")
        for e in self._bundle.lineage.edges:
            lines.append(f"  - {e.source} --[{e.relation}]--> {e.target}")
        rec = self._store_evidence("lineage", "lineage:graph", "\n".join(lines), self._bundle.triggered_at, component or "platform")
        self._log_tool_call("get_lineage", args, [rec.evidence_id], stage)
        return [rec]

    def get_configs(self, component: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"component": component}
        self._readonly.assert_read_only("get_configs", str(args))
        recs: list[EvidenceRecord] = []
        for c in self._bundle.configs:
            if component and component.lower() not in c.component.lower() and component.lower() not in c.name.lower():
                continue
            prev = f"\nprevious_content:\n{c.previous_content}" if c.previous_content else ""
            text = (
                f"config: {c.name} | component: {c.component} | format: {c.format} | updated_at: {c.updated_at}\n"
                f"current_content:\n{c.content}{prev}"
            )
            recs.append(self._store_evidence("config", c.name, text, c.updated_at, c.component))
        self._log_tool_call("get_configs", args, [r.evidence_id for r in recs], stage)
        return recs

    def list_git_commits(
        self, repo: str | None = None, keyword: str | None = None, stage: str = "investigate"
    ) -> list[EvidenceRecord]:
        args = {"repo": repo, "keyword": keyword}
        self._readonly.assert_read_only("list_git_commits", str(args))
        recs: list[EvidenceRecord] = []
        for gc in self._bundle.git_commits:
            if repo and repo.lower() not in gc.repo.lower():
                continue
            if keyword:
                kw = keyword.lower()
                if kw not in gc.message.lower() and kw not in gc.diff.lower() and not any(kw in f.lower() for f in gc.files_changed):
                    continue
            text = (
                f"commit: {gc.commit_sha} | repo: {gc.repo} | author: {gc.author} | timestamp: {gc.timestamp}\n"
                f"message: {gc.message}\n"
                f"files_changed: {', '.join(gc.files_changed)}\n"
                f"diff:\n{gc.diff}"
            )
            comp = gc.files_changed[0] if gc.files_changed else gc.repo
            recs.append(self._store_evidence("git_commit", f"{gc.repo}@{gc.commit_sha[:8]}", text, gc.timestamp, comp))
        self._log_tool_call("list_git_commits", args, [r.evidence_id for r in recs], stage)
        return recs

    def read_repo_file(self, path: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"path": path}
        self._readonly.assert_read_only("read_repo_file", str(args))
        recs: list[EvidenceRecord] = []
        for rf in self._bundle.repo_files:
            if path and path.lower() not in rf.path.lower():
                continue
            text = f"repo: {rf.repo} | path: {rf.path} | language: {rf.language}\n{rf.content}"
            recs.append(self._store_evidence("repo_file", f"{rf.repo}:{rf.path}", text, "", rf.path))
        self._log_tool_call("read_repo_file", args, [r.evidence_id for r in recs], stage)
        return recs

    def search_past_incidents(
        self, query: str | None = None, failure_class: str | None = None, top_k: int = 5, stage: str = "investigate"
    ) -> list[EvidenceRecord]:
        """Lightweight local TF-IDF/cosine similarity over bundle past incidents (zero hardcoding)."""
        args = {"query": query, "failure_class": failure_class, "top_k": top_k}
        self._readonly.assert_read_only("search_past_incidents", str(args))
        candidates = list(self._bundle.past_incidents)
        if not candidates:
            self._log_tool_call("search_past_incidents", args, [], stage)
            return []

        if query:
            q_tokens = Counter(re.findall(r"[a-z0-9_]+", query.lower()))
            scored: list[tuple[float, Any]] = []
            for inc in candidates:
                doc_text = f"{inc.title} {inc.failure_class} {' '.join(inc.components)} {inc.summary} {inc.root_cause}"
                d_tokens = Counter(re.findall(r"[a-z0-9_]+", doc_text.lower()))
                dot = sum(q_tokens[t] * d_tokens[t] for t in q_tokens)
                norm = math.sqrt(sum(v * v for v in q_tokens.values())) * math.sqrt(sum(v * v for v in d_tokens.values()))
                score = (dot / norm) if norm else 0.0
                if failure_class and failure_class.lower() in inc.failure_class.lower():
                    score += 0.15
                scored.append((score, inc))
            scored.sort(key=lambda x: x[0], reverse=True)
            selected = scored[:top_k]
        else:
            selected = [(0.0, inc) for inc in candidates[:top_k]]

        recs: list[EvidenceRecord] = []
        for score, inc in selected:
            text = (
                f"past_incident: {inc.incident_id} | similarity: {score:.2f} | class: {inc.failure_class}\n"
                f"title: {inc.title} | occurred_at: {inc.occurred_at}\n"
                f"components: {', '.join(inc.components)}\n"
                f"summary: {inc.summary}\n"
                f"root_cause: {inc.root_cause}\n"
                f"resolution: {inc.resolution} | outcome: {inc.outcome}"
            )
            recs.append(
                self._store_evidence(
                    "past_incident",
                    inc.incident_id,
                    text,
                    inc.occurred_at,
                    inc.components[0] if inc.components else "",
                )
            )
        self._log_tool_call("search_past_incidents", args, [r.evidence_id for r in recs], stage)
        return recs

    def list_tickets(self, keyword: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"keyword": keyword}
        self._readonly.assert_read_only("list_tickets", str(args))
        recs: list[EvidenceRecord] = []
        for t in self._bundle.tickets:
            if keyword and keyword.lower() not in t.subject.lower() and keyword.lower() not in t.body.lower():
                continue
            text = f"ticket: {t.ticket_id} | author: {t.author} | timestamp: {t.timestamp}\nsubject: {t.subject}\nbody:\n{t.body}"
            recs.append(self._store_evidence("ticket", t.ticket_id, text, t.timestamp, t.ticket_id))
        self._log_tool_call("list_tickets", args, [r.evidence_id for r in recs], stage)
        return recs

    def get_source_samples(self, dataset: str | None = None, stage: str = "investigate") -> list[EvidenceRecord]:
        args = {"dataset": dataset}
        self._readonly.assert_read_only("get_source_samples", str(args))
        recs: list[EvidenceRecord] = []
        for ds in self._bundle.source_samples:
            if dataset and dataset.lower() not in ds.dataset.lower():
                continue
            text = (
                f"dataset: {ds.dataset} | captured_at: {ds.captured_at} | row_count: {ds.row_count}\n"
                f"duplicate_key_count: {ds.duplicate_key_count}\n"
                f"null_rates: {json.dumps(ds.null_rates, sort_keys=True)}\n"
                f"notes: {ds.notes}\n"
                f"sample_rows:\n{json.dumps(ds.sample_rows[:8], indent=2)}"
            )
            recs.append(self._store_evidence("source_sample", f"sample:{ds.dataset}", text, ds.captured_at, ds.dataset))
        self._log_tool_call("get_source_samples", args, [r.evidence_id for r in recs], stage)
        return recs

    # ---------- Raw bundle accessors (internal deterministic helpers, never bypass redaction) ----------
    def raw_alerts_meta(self) -> list[dict[str, Any]]:
        return [
            {
                "alert_id": a.alert_id,
                "timestamp": a.timestamp,
                "component": a.component,
                "severity": a.severity,
                "metric": a.metric,
                "value": a.value,
                "threshold": a.threshold,
                "message": self._redactor.redact(a.message)[0],
                "tags": a.tags,
            }
            for a in self._bundle.alerts
        ]

    def raw_lineage(self):
        return self._bundle.lineage

    def raw_repo_files(self) -> list[dict[str, str]]:
        return [{"repo": f.repo, "path": f.path, "language": f.language} for f in self._bundle.repo_files]

    def get_repo_file_content(self, path: str) -> tuple[str, str] | None:
        for f in self._bundle.repo_files:
            if f.path == path or path in f.path:
                return f.language, f.content
        return None

    def bundle_summary_inventory(self) -> dict[str, int]:
        return {
            "alerts": len(self._bundle.alerts),
            "logs": len(self._bundle.logs),
            "metrics": len(self._bundle.metrics),
            "pipeline_runs": len(self._bundle.pipeline_runs),
            "schemas": len(self._bundle.schemas),
            "lineage_nodes": len(self._bundle.lineage.nodes),
            "lineage_edges": len(self._bundle.lineage.edges),
            "configs": len(self._bundle.configs),
            "git_commits": len(self._bundle.git_commits),
            "repo_files": len(self._bundle.repo_files),
            "past_incidents": len(self._bundle.past_incidents),
            "tickets": len(self._bundle.tickets),
            "source_samples": len(self._bundle.source_samples),
        }
