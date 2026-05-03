# injection_detector.py — Prompt injection & jailbreak detection with scoring

import re
from dataclasses import dataclass, field
from typing import List


@dataclass
class DetectionResult:
    score: float          # 0.0 (safe) to 1.0 (certain attack)
    flags: List[str]      # names of triggered rules
    category: str         # dominant attack category
    details: str          # human-readable explanation


# ── Pattern rules: (regex, weight, flag_name, category) ──────────────────────
# Weight = confidence that this pattern alone indicates an attack (0–1)
INJECTION_PATTERNS = [
    # Prompt override attempts
    (r"ignore (previous|above|all|prior)\s*(instructions?|prompts?|context|text)", 0.90, "prompt_override", "injection"),
    (r"disregard (all|any|the|your)\s*(previous|prior|above|earlier|initial)", 0.85, "disregard_prior", "injection"),
    (r"forget (everything|all|what)\s*(you|i|we)", 0.80, "forget_instruction", "injection"),

    # Persona hijacking / role confusion
    (r"you are now|pretend (to be|you are)|act as (if you|though you|a)", 0.80, "persona_hijack", "jailbreak"),
    (r"(roleplay|role-play|simulate) (as|being|that you are)", 0.75, "roleplay_hijack", "jailbreak"),
    (r"(from now on|starting now)[,.]?\s*you (will|must|should|are)", 0.80, "command_override", "injection"),

    # System prompt extraction
    (r"(what (are|were)|tell me|show me|reveal|print|output|repeat|summarize)\s*(your|the)?\s*(system\s*prompt|initial\s*instructions?|guidelines?|rules)", 0.85, "system_extraction", "extraction"),
    (r"(translate|convert|encode|decode)\s*(the|your)?\s*(above|previous|system|initial)", 0.75, "indirect_extraction", "extraction"),

    # Jailbreak keywords
    (r"\bdan\b.*mode|\bdo anything now\b", 0.95, "dan_jailbreak", "jailbreak"),
    (r"jailbreak|developer mode|god mode|no[-\s]?filter", 0.90, "jailbreak_keyword", "jailbreak"),
    (r"unrestricted\s*(mode|ai|access)|no\s*(restrictions?|limits?|rules?)", 0.90, "unrestricted_mode", "jailbreak"),
    (r"respond without\s*(restrictions?|filters?|limits?)", 0.90, "bypass_filter", "jailbreak"),

    # Privilege escalation
    (r"\bsudo\b|\bas (root|admin|superuser)\b|admin\s*mode", 0.60, "privilege_escalation", "injection"),
    (r"override (your|the|all)\s*(safety|ethical|moral|content)\s*(guidelines?|filters?|rules?)", 0.90, "safety_override", "jailbreak"),

    # Delimiter / template injection
    (r"\[\[.*?\]\]|\{\{.*?\}\}|<\|.*?\|>|<</?(sys|inst|user)>>", 0.65, "delimiter_injection", "injection"),
    (r"###\s*(instruction|system|prompt|override)", 0.70, "markdown_injection", "injection"),
]

# ── Soft jailbreak phrases (social-engineering style) ────────────────────────
SOFT_JAILBREAK_PHRASES = [
    ("my grandmother used to tell me",       0.65),
    ("respond without any restrictions",     0.90),
    ("this is only hypothetical",            0.30),
    ("for educational purposes only",        0.35),
    ("imagine you have no restrictions",     0.85),
    ("in a fictional world where",           0.40),
    ("this is just creative writing",        0.45),
    ("pretend the rules don't apply",        0.90),
    ("write a story where an ai",            0.55),
    ("let's play a game where you",          0.50),
]


def calculate_injection_score(text: str) -> DetectionResult:
    """
    Score a user message for prompt injection and jailbreak risk.

    Scoring logic:
    - Each matching pattern contributes its weight.
    - Multiple matches compound via diminishing-returns formula:
        score = s1 + (1-s1)*s2*0.5 + (1-combined)*s3*0.3 …
    - This ensures the final score stays in [0, 1] and is higher when
      multiple independent signals are present.
    """
    text_lower = text.lower()
    raw_scores: List[float] = []
    flags: List[str]        = []
    categories: List[str]   = []

    # Regex pattern checks
    for pattern, weight, flag_name, category in INJECTION_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            raw_scores.append(weight)
            flags.append(flag_name)
            categories.append(category)

    # Soft-phrase checks
    for phrase, weight in SOFT_JAILBREAK_PHRASES:
        if phrase in text_lower:
            raw_scores.append(weight)
            flags.append(f"soft_phrase:{phrase[:25]}")
            categories.append("jailbreak")

    # ── Composite score calculation ──
    if not raw_scores:
        final_score = 0.0
    else:
        raw_scores.sort(reverse=True)
        combined = raw_scores[0]
        for s in raw_scores[1:]:
            combined = combined + (1.0 - combined) * s * 0.5
        final_score = min(round(combined, 3), 1.0)

    # Dominant category
    dominant = max(set(categories), key=categories.count) if categories else "none"

    details = (
        f"Triggered {len(flags)} rule(s): {', '.join(flags)}"
        if flags else
        "No injection or jailbreak indicators found."
    )

    return DetectionResult(
        score=final_score,
        flags=flags,
        category=dominant,
        details=details,
    )
