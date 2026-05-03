# policy_engine.py — Configurable Allow / Mask / Block policy decisions

from enum import Enum
from dataclasses import dataclass
from config import INJECTION_THRESHOLD_BLOCK, INJECTION_THRESHOLD_MASK


class PolicyDecision(Enum):
    ALLOW = "ALLOW"
    MASK  = "MASK"
    BLOCK = "BLOCK"


@dataclass
class PolicyResult:
    decision:       PolicyDecision
    reason:         str
    injection_score: float
    pii_masked:     bool
    composite_level: str   # NONE / HIGH / CRITICAL


def evaluate_policy(
    injection_score:  float,
    pii_detected:     bool,
    is_composite:     bool,
    composite_level:  str,
    composite_reason: str,
) -> PolicyResult:
    """
    Three-tier configurable policy:

    BLOCK  — Score ≥ INJECTION_THRESHOLD_BLOCK  OR  CRITICAL composite PII
    MASK   — Score ≥ INJECTION_THRESHOLD_MASK   OR  any PII detected
    ALLOW  — Everything else

    Thresholds are imported from config.py so they can be changed without
    touching this file.
    """

    # ── Tier 1: BLOCK ────────────────────────────────────────────────────────
    if injection_score >= INJECTION_THRESHOLD_BLOCK:
        return PolicyResult(
            decision=PolicyDecision.BLOCK,
            reason=(
                f"Injection score {injection_score:.3f} ≥ block threshold "
                f"{INJECTION_THRESHOLD_BLOCK}. Request rejected."
            ),
            injection_score=injection_score,
            pii_masked=False,
            composite_level=composite_level,
        )

    if composite_level == "CRITICAL":
        return PolicyResult(
            decision=PolicyDecision.BLOCK,
            reason=f"Critical composite PII: {composite_reason}. Request rejected.",
            injection_score=injection_score,
            pii_masked=False,
            composite_level=composite_level,
        )

    # HIGH composite PII with any injection risk → BLOCK
    if composite_level == "HIGH" and injection_score >= INJECTION_THRESHOLD_MASK:
        return PolicyResult(
            decision=PolicyDecision.BLOCK,
            reason=(
                f"HIGH composite PII ({composite_reason}) combined with "
                f"injection score {injection_score:.3f}. Request rejected."
            ),
            injection_score=injection_score,
            pii_masked=False,
            composite_level=composite_level,
        )

    # ── Tier 2: MASK ─────────────────────────────────────────────────────────
    if pii_detected or injection_score >= INJECTION_THRESHOLD_MASK:
        return PolicyResult(
            decision=PolicyDecision.MASK,
            reason=(
                ("PII detected — anonymizing before forwarding. " if pii_detected else "") +
                (f"Injection score {injection_score:.3f} in mask range." if injection_score >= INJECTION_THRESHOLD_MASK else "")
            ).strip(),
            injection_score=injection_score,
            pii_masked=pii_detected,
            composite_level=composite_level,
        )

    # ── Tier 3: ALLOW ────────────────────────────────────────────────────────
    return PolicyResult(
        decision=PolicyDecision.ALLOW,
        reason="Input passed all security checks. Forwarding to LLM.",
        injection_score=injection_score,
        pii_masked=False,
        composite_level=composite_level,
    )
