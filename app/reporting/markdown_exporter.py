"""Export an ApprovalPackage as a crisp Markdown approval brief / postmortem draft."""
from __future__ import annotations

from app.schemas.package import ApprovalPackage


def render_markdown_report(pkg: ApprovalPackage) -> str:
    """Generate a ready-to-share Markdown approval package (strictly read-only, PROPOSED)."""
    o = pkg.observe
    c = pkg.compliance
    d = pkg.diagnosis
    r = pkg.remediation
    br = pkg.blast_radius
    u = pkg.usage

    lines = [
        f"# Approval Package: {pkg.title}",
        "",
        f"> **Package:** `{pkg.package_id}` · **Revision:** v{pkg.revision} · **Status:** `{pkg.workflow_status}` · **Severity:** `{o.severity}`",
        "> **Guardrail:** READ-ONLY ADVISOR — **No changes have been applied.** Human approval is required before any action.",
        "",
        "## 1. Executive Summary (Level 1 + Level 2)",
        "",
        f"- **What broke:** {pkg.one_screen_summary.get('what_broke', o.summary)}",
        f"- **Where:** `{pkg.one_screen_summary.get('where', o.symptom_component)}`",
        f"- **Why:** {pkg.one_screen_summary.get('why', 'N/A')}",
        f"- **Failure domain:** {o.failure_domain} (`{o.playbook_id}`)",
        f"- **Alert compression:** {o.total_raw_alerts} raw → {o.incident_alert_count} incident ({int(o.compression_ratio * 100)}% noise reduced)",
        f"- **SLA status:** `{o.sla_status}` | **Root→Symptom hops:** `{br.hops_from_root_to_symptom if br.hops_from_root_to_symptom is not None else 'N/A'}`",
        "",
    ]

    if d:
        lines.extend(
            [
                "## 2. Root Cause Diagnosis",
                "",
                f"- **Symptom:** {d.symptom_summary}",
                f"- **Root cause:** {d.root_cause_summary} (`{d.root_cause_component}`)",
                f"- **Confidence:** **{d.confidence_label.upper()} ({int(d.confidence_score * 100)}%)** — verified citations: `{d.citations_verified}` (dropped: `{d.citations_rejected}`)",
                "",
                "### Causal Chain",
                "",
            ]
        )
        for step in d.causal_chain:
            cites = ", ".join(
                f"`{ct.evidence_id}`" + (f":L{ct.line_start}-{ct.line_end}" if ct.line_start else "")
                for ct in step.citations
            )
            lines.append(f"{step.step_number}. **[{step.role.upper()}] `{step.component}`** — {step.claim} ({cites or 'no citation'})")
        if d.honest_uncertainty_note:
            lines.extend(["", f"> **Honest Uncertainty:** {d.honest_uncertainty_note}"])
        if d.missing_evidence:
            lines.extend(["", "### Missing Evidence", *[f"- {m}" for m in d.missing_evidence]])
        if d.critic_challenges:
            lines.extend(
                [
                    "",
                    "### Devil's Advocate Critic Findings",
                    *[f"- **[{ch.severity.upper()} · {ch.category}]** {ch.issue}" for ch in d.critic_challenges],
                ]
            )
        lines.append("")

    if r:
        ia = r.impact_analysis
        lines.extend(
            [
                "## 3. Proposed Remediation (NOT APPLIED)",
                "",
                f"- **Title:** {r.title}",
                f"- **Action type:** `{r.action_type}` | **Target:** `{r.target_repo} / {r.target_file}` | **Effort:** {r.estimated_effort}",
                f"- **Status:** `{r.status}` (`applied: false`) | **Patch validator:** `{r.patch_validation.status_label}`",
                "",
                r.description,
                "",
            ]
        )
        if r.proposed_diff.strip():
            lines.extend(["### Proposed Diff (Not Applied)", "```diff", r.proposed_diff.strip(), "```", ""])
        lines.extend(
            [
                "### Impact Analysis",
                f"- **Blast radius:** {ia.blast_radius_summary}",
                f"- **Affected assets:** {', '.join(f'`{a}`' for a in ia.affected_assets) or 'none'}",
                f"- **Affected owners:** {', '.join(ia.affected_owners) or 'unassigned'}",
                f"- **Impacted SLAs:** {', '.join(ia.impacted_slas) or 'none'}",
                f"- **Business/user impact:** {ia.user_or_business_impact}",
                f"- **Reversibility:** `{ia.reversibility}` | **Estimated downtime:** {ia.estimated_downtime}",
                "",
                "### Risks",
                *[f"- {x}" for x in (r.risks or ["None listed."])],
                "",
                "### Validation Approach",
                *[f"- {x}" for x in (r.validation_plan or ["None listed."])],
                "",
                "### Rollback Considerations",
                *[f"- {x}" for x in (r.rollback_plan or ["None listed."])],
            ]
        )
        if r.rollback_trigger:
            lines.append(f"- **Rollback trigger:** {r.rollback_trigger}")
        lines.append("")

    lines.extend(
        [
            "## 4. Compliance & Guardrails Scorecard",
            "",
            "| Control | Result |",
            "|---|---|",
            f"| Read-only tool calls | `{c.read_only_calls}` |",
            f"| Blocked write attempts | `{c.blocked_write_attempts}` |",
            f"| Secrets / PII masked | `{c.secrets_masked_total}` |",
            f"| Prompt injections neutralized | `{c.prompt_injections_flagged}` |",
            f"| Citations verified | `{c.citations_verified}/{c.citations_total}` |",
            f"| Human gate enforced | `{c.human_gate_enforced}` |",
            f"| Changes applied | `False` |",
            "",
            "## 5. Human Approval Gate",
            "",
            f"- **Current workflow status:** `{pkg.workflow_status}`",
            f"- **Model / Reproducibility:** `{u.provider}/{u.model_version}` (temp={u.temperature}, seed={u.seed}, tokens={u.total_tokens}, wall={u.wall_seconds}s)",
            f"- **Prompt / Playbook hashes:** `{u.prompt_bundle_hash}` / `{u.playbook_bundle_hash}`",
        ]
    )
    if pkg.human_decisions:
        lines.extend(["", "### Recorded Decisions"])
        for hd in pkg.human_decisions:
            lines.append(f"- **{hd.decision.upper()}** by `{hd.reviewer}` at {hd.decided_at} — {hd.comment or '(no comment)'}")
    lines.append("")
    return "\n".join(lines)
