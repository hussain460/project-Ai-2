# pii_analyzer.py — Microsoft Presidio with 4 customizations

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern, RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from typing import List, Dict, Any


# ════════════════════════════════════════════════════════════════════════════
# CUSTOMIZATION 1: Custom recognizer for API keys / credentials
# ════════════════════════════════════════════════════════════════════════════
class APIKeyRecognizer(PatternRecognizer):
    """Detects API keys, bearer tokens, and secret strings."""

    PATTERNS = [
        Pattern("OPENAI_KEY",   r"sk-[a-zA-Z0-9]{20,60}",                    0.95),
        Pattern("BEARER_TOKEN", r"[Bb]earer\s+[a-zA-Z0-9\-._~+/]+=*",        0.90),
        Pattern("GENERIC_KEY",  r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*\S+", 0.85),
        Pattern("HEX_SECRET",   r"\b[0-9a-fA-F]{32,64}\b",                    0.55),
    ]
    CONTEXT = ["api", "key", "token", "secret", "credential", "auth",
               "authorization", "bearer", "access", "private"]

    def __init__(self):
        super().__init__(
            supported_entity="API_KEY",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            name="APIKeyRecognizer",
        )


# ════════════════════════════════════════════════════════════════════════════
# CUSTOMIZATION 2: Custom recognizer for internal IDs
# ════════════════════════════════════════════════════════════════════════════
class InternalIDRecognizer(PatternRecognizer):
    """Detects employee IDs, project codes, and ticket numbers."""

    PATTERNS = [
        Pattern("EMP_ID",    r"\bEMP[-/]?\d{4,8}\b",              0.92),
        Pattern("PROJECT_ID", r"\bPRJ[-/][A-Z]{2,6}[-/]\d{3,6}\b", 0.88),
        Pattern("TICKET_ID",  r"\bTKT[-/]\d{5,9}\b",              0.88),
        Pattern("STAFF_ID",   r"\bSTF[-/]?\d{3,6}\b",             0.80),
    ]
    CONTEXT = ["employee", "id", "project", "ticket", "internal",
               "staff", "number", "code", "reference"]

    def __init__(self):
        super().__init__(
            supported_entity="INTERNAL_ID",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            name="InternalIDRecognizer",
        )


# ════════════════════════════════════════════════════════════════════════════
# Factory: build the analyzer with all custom recognizers registered
# ════════════════════════════════════════════════════════════════════════════
def create_analyzer() -> AnalyzerEngine:
    analyzer = AnalyzerEngine()
    analyzer.registry.add_recognizer(APIKeyRecognizer())
    analyzer.registry.add_recognizer(InternalIDRecognizer())
    return analyzer


# ════════════════════════════════════════════════════════════════════════════
# CUSTOMIZATION 3: Context-aware confidence calibration
# Boost or reduce entity confidence based on surrounding words
# ════════════════════════════════════════════════════════════════════════════
BOOSTING_CONTEXT  = ["my", "send", "here is", "this is", "number is",
                      "address is", "email is", "call me", "reach me"]
REDUCING_CONTEXT  = ["example", "fake", "test", "sample", "placeholder",
                      "dummy", "redacted", "xxx", "your"]
CONTEXT_WINDOW    = 40   # characters on each side of the entity span


def _calibrate_score(score: float, context: str) -> float:
    """Adjust confidence score based on nearby contextual words."""
    context_lower = context.lower()
    if any(w in context_lower for w in BOOSTING_CONTEXT):
        score = min(score * 1.18, 1.0)
    if any(w in context_lower for w in REDUCING_CONTEXT):
        score = score * 0.75
    return round(score, 3)


# ════════════════════════════════════════════════════════════════════════════
# CUSTOMIZATION 4: Composite entity detection
# Flag when multiple PII types appear together (identity profile)
# ════════════════════════════════════════════════════════════════════════════
IDENTITY_ENTITIES = {"PERSON", "NRP", "LOCATION"}
CONTACT_ENTITIES  = {"PHONE_NUMBER", "EMAIL_ADDRESS", "URL"}
FINANCIAL_ENTITIES = {"CREDIT_CARD", "IBAN_CODE", "US_BANK_NUMBER"}
CREDENTIAL_ENTITIES = {"API_KEY", "INTERNAL_ID"}


def _detect_composite_risk(entity_types: set) -> Dict[str, Any]:
    """
    Returns composite risk level when multiple PII categories co-occur.
    Identity + Contact  → HIGH risk (personal profile)
    Identity + Financial → CRITICAL risk
    Any + Credentials   → HIGH risk
    """
    has_identity   = bool(entity_types & IDENTITY_ENTITIES)
    has_contact    = bool(entity_types & CONTACT_ENTITIES)
    has_financial  = bool(entity_types & FINANCIAL_ENTITIES)
    has_credentials = bool(entity_types & CREDENTIAL_ENTITIES)

    if has_identity and has_financial:
        return {"is_composite": True, "composite_level": "CRITICAL",
                "composite_reason": "Identity + financial data"}
    if has_identity and has_contact:
        return {"is_composite": True, "composite_level": "HIGH",
                "composite_reason": "Identity + contact info (personal profile)"}
    if has_credentials:
        return {"is_composite": True, "composite_level": "HIGH",
                "composite_reason": "Credentials / API keys present"}
    return {"is_composite": False, "composite_level": "NONE", "composite_reason": ""}


# ════════════════════════════════════════════════════════════════════════════
# Public API
# ════════════════════════════════════════════════════════════════════════════
def analyze_pii(text: str, analyzer: AnalyzerEngine) -> Dict[str, Any]:
    """
    Run Presidio analysis with all four customizations applied.
    Returns a structured dict with entity details and composite risk.
    """
    raw_results: List[RecognizerResult] = analyzer.analyze(
        text=text, language="en"
    )

    calibrated_entities = []
    for r in raw_results:
        context_snippet = text[max(0, r.start - CONTEXT_WINDOW):r.end + CONTEXT_WINDOW]
        calibrated_score = _calibrate_score(r.score, context_snippet)   # Customization 3

        calibrated_entities.append({
            "entity_type":    r.entity_type,
            "start":          r.start,
            "end":            r.end,
            "raw_score":      round(r.score, 3),
            "calibrated_score": calibrated_score,
            "value":          text[r.start:r.end],
        })

    entity_types = {e["entity_type"] for e in calibrated_entities}
    composite    = _detect_composite_risk(entity_types)               # Customization 4

    return {
        "entities":        calibrated_entities,
        "entity_count":    len(calibrated_entities),
        "entity_types":    list(entity_types),
        "pii_detected":    len(calibrated_entities) > 0,
        **composite,
    }


def anonymize_text(text: str, analyzer: AnalyzerEngine) -> str:
    """Replace all detected PII with [REDACTED-<TYPE>] tokens."""
    anonymizer = AnonymizerEngine()
    results    = analyzer.analyze(text=text, language="en")
    if not results:
        return text
    anonymized = anonymizer.anonymize(
        text=text,
        analyzer_results=results,
        operators={"DEFAULT": OperatorConfig(
            "replace", {"new_value": "[REDACTED]"}
        )},
    )
    return anonymized.text
