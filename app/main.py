"""FastAPI server for live incident investigations, SSE trace streaming, replay, and human approval gate."""
from __future__ import annotations

import asyncio
import dataclasses
import json
import queue
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from app.agent.llm import LLMClient
from app.agent.orchestrator import IncidentOrchestrator
from app.config import get_settings
from app.playbooks.registry import PlaybookRegistry
from app.schemas.package import ApprovalPackage
from app.tools.bundle_loader import list_available_bundles, load_bundle

app = FastAPI(title="Incident Intelligence Agentic Framework", version="1.0.0")
UI_FILE = Path(__file__).resolve().parent / "ui" / "index.html"


class DecisionRequest(BaseModel):
    decision: str
    reviewer: str = "on-call-engineer"
    reason_code: str = ""
    comment: str = ""
    provider: str | None = None


def _settings_for(provider: str | None):
    base = get_settings()
    if provider and provider in {"ollama", "gemini", "mock"}:
        return dataclasses.replace(base, llm_provider=provider)
    return base


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(UI_FILE.read_text(encoding="utf-8"))


@app.get("/api/health")
def health(provider: str | None = Query(default=None)):
    settings = _settings_for(provider)
    client = LLMClient(settings)
    return client.check_health()


@app.get("/api/playbooks")
def playbooks():
    reg = PlaybookRegistry(get_settings().playbooks_dir)
    return [pb.model_dump() for pb in reg.list_all()]


@app.get("/api/bundles")
def bundles():
    return list_available_bundles(get_settings().bundles_dir)


@app.get("/api/packages")
def list_packages():
    out_dir = get_settings().outputs_dir
    if not out_dir.exists():
        return []
    items = []
    for d in sorted(out_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        pkg_path = d / "approval_package.json"
        if d.is_dir() and pkg_path.exists():
            try:
                raw = json.loads(pkg_path.read_text(encoding="utf-8"))
                items.append(
                    {
                        "dir_name": d.name,
                        "package_id": raw.get("package_id"),
                        "bundle_id": raw.get("bundle_id"),
                        "title": raw.get("title"),
                        "severity": raw.get("observe", {}).get("severity", "SEV2"),
                        "status": raw.get("workflow_status"),
                        "revision": raw.get("revision", 1),
                    }
                )
            except Exception:
                continue
    return items


@app.get("/api/packages/{dir_name}")
def get_package(dir_name: str):
    pkg_dir = get_settings().outputs_dir / dir_name
    pkg_path = pkg_dir / "approval_package.json"
    if not pkg_path.exists():
        raise HTTPException(status_code=404, detail="Package not found")
    pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
    trace_path = pkg_dir / "trace.jsonl"
    trace = []
    if trace_path.exists():
        for line in trace_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                trace.append(json.loads(line))
    return {"package": pkg, "trace": trace}


@app.get("/api/packages/{dir_name}/report", response_class=HTMLResponse)
def get_package_report(dir_name: str):
    html_path = get_settings().outputs_dir / dir_name / "report.html"
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="Report not found")
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/api/packages/{dir_name}/json")
def get_package_json(dir_name: str):
    pkg_path = get_settings().outputs_dir / dir_name / "approval_package.json"
    if not pkg_path.exists():
        raise HTTPException(status_code=404, detail="Package JSON not found")
    return FileResponse(pkg_path, media_type="application/json", filename=f"{dir_name}_approval_package.json")


@app.get("/api/run/stream")
async def run_stream(
    bundle_id: str = Query(...),
    provider: str | None = Query(default=None),
    stage: str = Query(default="full"),
):
    settings = _settings_for(provider)
    bundle_list = list_available_bundles(settings.bundles_dir)
    match = next((b for b in bundle_list if b["bundle_id"] == bundle_id), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Bundle '{bundle_id}' not found")
    bundle = load_bundle(match["file"])

    q: queue.Queue[dict[str, Any]] = queue.Queue()

    def on_trace(evt: dict[str, Any]) -> None:
        q.put({"type": "trace", "data": evt})

    def worker() -> None:
        try:
            orch = IncidentOrchestrator(settings, trace_callback=on_trace)
            pkg = orch.run_bundle(bundle, stage="diagnose" if stage == "diagnose" else "full")
            dir_name = f"{bundle.bundle_id}_r{pkg.revision}"
            q.put({"type": "done", "dir_name": dir_name, "package_id": pkg.package_id})
        except Exception as exc:
            q.put({"type": "error", "error": str(exc)})

    threading.Thread(target=worker, daemon=True).start()

    async def event_gen():
        while True:
            try:
                msg = q.get_nowait()
                yield f"data: {json.dumps(msg)}\n\n"
                if msg["type"] in {"done", "error"}:
                    break
            except queue.Empty:
                await asyncio.sleep(0.1)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/packages/{dir_name}/decision")
def submit_decision(dir_name: str, req: DecisionRequest):
    settings = _settings_for(req.provider)
    pkg_dir = settings.outputs_dir / dir_name
    if not (pkg_dir / "approval_package.json").exists():
        raise HTTPException(status_code=404, detail="Package not found")
    orch = IncidentOrchestrator(settings)
    updated = orch.record_human_decision(pkg_dir, req.decision, req.reviewer, req.reason_code, req.comment)

    # Human Feedback Loop (v1 -> Critique -> v2): strictly read-only re-investigation!
    if req.decision == "request_more_investigation":
        bundles_list = list_available_bundles(settings.bundles_dir)
        match = next((b for b in bundles_list if b["bundle_id"] == updated.bundle_id), None)
        if not match:
            return JSONResponse({"status": "updated", "dir_name": dir_name, "note": "Source bundle not found for re-run"})
        bundle = load_bundle(match["file"])
        prev_summary = f"[{req.reason_code}] {req.comment} (previous root={updated.diagnosis.root_cause_component if updated.diagnosis else 'none'})"
        v2 = orch.run_bundle(
            bundle,
            stage=updated.stage_completed,
            revision=updated.revision + 1,
            human_feedback={"reason_code": req.reason_code, "comment": req.comment},
            previous_revision_summary=prev_summary,
        )
        new_dir = f"{bundle.bundle_id}_r{v2.revision}"
        return {"status": "re_investigated", "dir_name": new_dir, "revision": v2.revision}

    return {"status": updated.workflow_status, "dir_name": dir_name, "revision": updated.revision}
