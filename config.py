# config.py — Centralized configuration and thresholds

# --- Injection Detection Thresholds ---
INJECTION_THRESHOLD_BLOCK = 0.70   # Score >= this → BLOCK request
INJECTION_THRESHOLD_MASK  = 0.30   # Score >= this → MASK PII before forwarding

# --- Gemini API ---
import os
from dotenv import load_dotenv
load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "YOUR_GEMINI_API_KEY_HERE")
GEMINI_MODEL   = "gemini-1.5-flash"   # Free-tier model

# --- Presidio ---
PRESIDIO_LANGUAGE = "en"

# --- App ---
APP_HOST = "0.0.0.0"
APP_PORT = 8000
