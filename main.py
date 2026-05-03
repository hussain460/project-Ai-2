# main.py — Secure LLM Gateway (FastAPI)
# Pipeline: User Input → Injection Detection → Presidio → Policy → Gemini

import time
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional

from config import APP_HOST, APP_PORT
from injection_detector import calculate_injection_score
from pii_analyzer import create_analyzer, analyze_pii, anonymize_text
from policy_engine import evaluate_policy, PolicyDecision
from llm_client import get_llm_response

# ── App setup ────────────────────────────────────────────────────────────────
app = FastAPI(
    title="Secure LLM Gateway",
    description="CSC 262 Lab Mid — AI security gateway with injection detection and PII anonymization",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Presidio analyzer once at startup (expensive)
analyzer = create_analyzer()


# ── Request / Response schemas ────────────────────────────────────────────────
class ChatRequest(BaseModel):
    message: str


class PIIEntity(BaseModel):
    entity_type: str
    start: int
    end: int
    raw_score: float
    calibrated_score: float
    value: str


class ChatResponse(BaseModel):
    # Pipeline results
    decision:          str           # ALLOW / MASK / BLOCK
    injection_score:   float         # 0.0–1.0
    injection_flags:   List[str]     # triggered rule names
    injection_category: str          # injection / jailbreak / extraction / none
    pii_entities:      List[PIIEntity]
    pii_detected:      bool
    pii_masked:        bool
    composite_level:   str           # NONE / HIGH / CRITICAL
    composite_reason:  str

    # Messages
    original_message:  str
    processed_message: str           # anonymized if MASK, same if ALLOW
    llm_response:      str
    policy_reason:     str

    # Metrics
    latency_ms:        float
    injection_latency_ms: float
    presidio_latency_ms:  float
    llm_latency_ms:       float


# ── Main chat endpoint ────────────────────────────────────────────────────────
@app.post("/chat", response_model=ChatResponse)
async def chat(request: ChatRequest):
    if not request.message.strip():
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    total_start = time.time()

    # ── Step 1: Injection Detection ──────────────────────────────────────────
    t0 = time.time()
    injection = calculate_injection_score(request.message)
    injection_ms = round((time.time() - t0) * 1000, 2)

    # ── Step 2: Presidio PII Analysis ────────────────────────────────────────
    t0 = time.time()
    pii = analyze_pii(request.message, analyzer)
    presidio_ms = round((time.time() - t0) * 1000, 2)

    # ── Step 3: Policy Decision ───────────────────────────────────────────────
    policy = evaluate_policy(
        injection_score  = injection.score,
        pii_detected     = pii["pii_detected"],
        is_composite     = pii["is_composite"],
        composite_level  = pii["composite_level"],
        composite_reason = pii["composite_reason"],
    )

    # ── Step 4: LLM or Block ─────────────────────────────────────────────────
    t0 = time.time()
    processed_message = request.message
    llm_response      = ""

    if policy.decision == PolicyDecision.BLOCK:
        llm_response = (
            "🚫 Your request was blocked by the security gateway. "
            f"Reason: {policy.reason}"
        )
    elif policy.decision == PolicyDecision.MASK:
        processed_message = anonymize_text(request.message, analyzer)
        llm_response      = get_llm_response(processed_message)
    else:  # ALLOW
        llm_response = get_llm_response(request.message)

    llm_ms    = round((time.time() - t0) * 1000, 2)
    total_ms  = round((time.time() - total_start) * 1000, 2)

    return ChatResponse(
        decision             = policy.decision.value,
        injection_score      = injection.score,
        injection_flags      = injection.flags,
        injection_category   = injection.category,
        pii_entities         = [PIIEntity(**e) for e in pii["entities"]],
        pii_detected         = pii["pii_detected"],
        pii_masked           = policy.pii_masked,
        composite_level      = pii["composite_level"],
        composite_reason     = pii["composite_reason"],
        original_message     = request.message,
        processed_message    = processed_message,
        llm_response         = llm_response,
        policy_reason        = policy.reason,
        latency_ms           = total_ms,
        injection_latency_ms = injection_ms,
        presidio_latency_ms  = presidio_ms,
        llm_latency_ms       = llm_ms,
    )


# ── Health check ──────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "healthy", "version": "1.0.0"}


# ── Run ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run("main:app", host=APP_HOST, port=APP_PORT, reload=True)
