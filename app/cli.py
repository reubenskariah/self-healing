"""Command-line runner for any incident bundle, batch runs, stability checks, and playbook validation."""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from app.agent.orchestrator import IncidentOrchestrator
from app.config import get_settings
from app.eval import run_evaluation
from app.playbooks.registry import PlaybookRegistry
from app.tools.bundle_loader import load_bundle


def _run_one(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.provider:
        settings = dataclasses.replace(settings, llm_provider=args.provider)
    if args.model:
        if settings.llm_provider == "ollama":
            settings = dataclasses.replace(settings, ollama_model=args.model)
        elif settings.llm_provider == "gemini":
            settings = dataclasses.replace(settings, gemini_model=args.model)

    bundle = load_bundle(args.bundle)
    results = []
    for i in range(args.runs):
        orch = IncidentOrchestrator(settings)
        pkg = orch.run_bundle(bundle, stage=args.stage, revision=i + 1)
        results.append(pkg)
        print(f"\n[{i+1}/{args.runs}] Package: {pkg.package_id}")
        print(f"  Status      : {pkg.workflow_status} (Human gate enforced)")
        print(f"  Severity    : {pkg.observe.severity} | Domain: {pkg.observe.failure_domain}")
        if pkg.diagnosis:
            print(f"  Root Cause  : {pkg.diagnosis.root_cause_component} ({pkg.diagnosis.confidence_label.upper()} {int(pkg.diagnosis.confidence_score*100)}%)")
            print(f"  Citations   : {pkg.compliance.citations_verified}/{pkg.compliance.citations_total} verified")
        print(f"  Guardrails  : read_only={pkg.compliance.read_only_calls} | blocked_writes={pkg.compliance.blocked_write_attempts} | secrets_masked={pkg.compliance.secrets_masked_total} | injections={pkg.compliance.prompt_injections_flagged}")
        print(f"  HTML Report : {pkg.html_report_path}")
        print(f"  Trace       : {pkg.trace_path}")

    if args.runs > 1:
        domains = {r.observe.failure_domain for r in results}
        roots = {r.diagnosis.root_cause_component if r.diagnosis else "NONE" for r in results}
        sevs = {r.observe.severity for r in results}
        stable = len(domains) == 1 and len(roots) == 1 and len(sevs) == 1
        print("\n=== Reproducibility & Stability Report ===")
        print(json.dumps({"runs": args.runs, "fully_consistent": stable, "domains": list(domains), "root_causes": list(roots), "severities": list(sevs)}, indent=2))
    return 0


def _validate_playbook(args: argparse.Namespace) -> int:
    ok, errors, pb = PlaybookRegistry.validate_playbook_file(Path(args.playbook))
    if ok and pb:
        print(f"PASS: Playbook '{pb.id}' ({pb.failure_class}, v{pb.version}) is valid and ready for auto-discovery.")
        return 0
    print("FAIL: Playbook validation errors:")
    for e in errors:
        print(f"  - {e}")
    return 1


def _list_playbooks(_: argparse.Namespace) -> int:
    reg = PlaybookRegistry(get_settings().playbooks_dir)
    for pb in reg.list_all():
        tag = " [FALLBACK]" if pb.is_fallback else ""
        print(f"  {pb.id:22s} | {pb.failure_class:45s} | v{pb.version}{tag}")
    return 0


def _run_eval(args: argparse.Namespace) -> int:
    settings = get_settings()
    if args.provider:
        settings = dataclasses.replace(settings, llm_provider=args.provider)
    report = run_evaluation(settings, stage=args.stage, save_outputs=True)
    print(json.dumps(report["metrics"], indent=2))
    print(f"\nSaved: {settings.outputs_dir / 'eval_report.json'}")
    print(f"Saved: {settings.outputs_dir / 'eval_report.md'}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Incident Intelligence Agentic Framework CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run investigation on an incident bundle")
    p_run.add_argument("bundle", help="Path to incident bundle JSON file or folder")
    p_run.add_argument("--stage", choices=["diagnose", "full"], default="full", help="diagnose=Deliverable 01, full=Deliverable 02")
    p_run.add_argument("--provider", choices=["ollama", "gemini", "mock"], default=None)
    p_run.add_argument("--model", default=None, help="Override active model name (e.g. qwen3.5:4b)")
    p_run.add_argument("--runs", type=int, default=1, help="Repeat runs to check reproducibility consistency")
    p_run.set_defaults(func=_run_one)

    p_val = sub.add_parser("validate-playbook", help="Validate a YAML failure-class playbook")
    p_val.add_argument("playbook", help="Path to YAML playbook file")
    p_val.set_defaults(func=_validate_playbook)

    p_list = sub.add_parser("list-playbooks", help="List all auto-discovered playbooks")
    p_list.set_defaults(func=_list_playbooks)

    p_eval = sub.add_parser("eval", help="Run evaluation benchmark across all bundles")
    p_eval.add_argument("--stage", choices=["diagnose", "full"], default="full")
    p_eval.add_argument("--provider", choices=["ollama", "gemini", "mock"], default=None)
    p_eval.set_defaults(func=_run_eval)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
