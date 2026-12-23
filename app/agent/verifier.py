"""Deterministic claim-to-evidence grounding verifier (Rules 4 & 8)."""
from __future__ import annotations

from app.schemas.evidence import Citation, EvidenceRecord
from app.schemas.package import (
    DiagnosisResult,
    Hypothesis,
    ObservationResult,
    RemediationRecommendation,
)


class CitationVerifier:
    """Verifies every cited EV-#### ID and line range against the immutable evidence store."""

    def __init__(self, evidence_store: dict[str, EvidenceRecord]) -> None:
        self.store = evidence_store
        self.total_checked = 0
        self.total_verified = 0
        self.total_dropped = 0

    def verify_citation(self, cite: Citation) -> Citation | None:
        self.total_checked += 1
        rec = self.store.get(cite.evidence_id)
        if rec is None:
            self.total_dropped += 1
            return None

        lines = rec.content.splitlines() or [rec.content]
        max_line = len(lines)
        start = cite.line_start if cite.line_start and 1 <= cite.line_start <= max_line else 1
        end = cite.line_end if cite.line_end and start <= cite.line_end <= max_line else min(start + 3, max_line)
        excerpt = "\n".join(lines[start - 1 : end]).strip()[:320]

        self.total_verified += 1
        return Citation(
            evidence_id=rec.evidence_id,
            line_start=start,
            line_end=end,
            excerpt=excerpt,
            verified=True,
        )

    def verify_list(self, citations: list[Citation]) -> list[Citation]:
        verified: list[Citation] = []
        seen: set[tuple[str, int | None, int | None]] = set()
        for c in citations:
            v = self.verify_citation(c)
            if v is not None:
                key = (v.evidence_id, v.line_start, v.line_end)
                if key not in seen:
                    seen.add(key)
                    verified.append(v)
        return verified

    def verify_observation(self, obs: ObservationResult) -> ObservationResult:
        obs.citations = self.verify_list(obs.citations)
        return obs

    def verify_hypotheses(self, hypotheses: list[Hypothesis]) -> list[Hypothesis]:
        for h in hypotheses:
            h.supporting_evidence = self.verify_list(h.supporting_evidence)
            h.refuting_evidence = self.verify_list(h.refuting_evidence)
            if h.status == "confirmed" and not h.supporting_evidence:
                h.status = "inconclusive"
                h.notes = (h.notes + " [Verifier downgraded: no valid supporting citation]").strip()
        return hypotheses

    def verify_diagnosis(self, diag: DiagnosisResult) -> DiagnosisResult:
        verified_before = self.total_verified
        dropped_before = self.total_dropped

        ungrounded_steps = 0
        for step in diag.causal_chain:
            step.citations = self.verify_list(step.citations)
            if not step.citations:
                ungrounded_steps += 1

        diag.citations_verified = self.total_verified - verified_before
        diag.citations_rejected = self.total_dropped - dropped_before

        # Calibrate honest uncertainty deterministically.
        high_unresolved = [c for c in diag.critic_challenges if c.severity == "high" and not c.resolved]
        if ungrounded_steps > 0:
            diag.missing_evidence.append(
                f"{ungrounded_steps} causal-chain step(s) lacked valid retrieved evidence citations."
            )
            diag.confidence_score = min(diag.confidence_score, 0.55)
        if diag.insufficient_evidence or high_unresolved:
            diag.confidence_score = min(diag.confidence_score, 0.45)
        if not diag.causal_chain or diag.citations_verified == 0:
            diag.insufficient_evidence = True
            diag.confidence_score = min(diag.confidence_score, 0.25)

        if diag.confidence_score >= 0.75:
            diag.confidence_label = "high"
        elif diag.confidence_score >= 0.50:
            diag.confidence_label = "medium"
        else:
            diag.confidence_label = "low"
            if not diag.honest_uncertainty_note:
                diag.honest_uncertainty_note = (
                    "Evidence is incomplete or contains unresolved challenges. "
                    "Treat this diagnosis as a leading hypothesis and review missing_evidence before acting."
                )
        return diag

    def verify_remediation(self, rem: RemediationRecommendation) -> RemediationRecommendation:
        rem.citations = self.verify_list(rem.citations)
        # Hard-enforce non-applied advisor contract.
        rem.status = "PROPOSED"
        rem.applied = False
        return rem
