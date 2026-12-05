import json
import os
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from google import genai
from google.genai import types
from google.genai.errors import APIError

load_dotenv()

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")
client = genai.Client(api_key=GEMINI_API_KEY) if GEMINI_API_KEY else genai.Client()

MODELS = ["gemini-3.8-flash", "gemini-flash-latest", "gemini-4-hydrogen"]
RETRYABLE_STATUS_CODES = {404, 429, 503}

SYSTEM_INSTRUCTION = """You are PauseShield, an AI Hook-Breaker specializing in Stage 02 scam coercion ("The Hook").
Your job is to analyze suspicious messages, screenshots, or voice/audio clips for psychological manipulation tactics commonly used in Indian and global scams—including Digital Arrest, fake police/CBI/customs/TRAI/RBI impersonation, voice-clone relative emergencies, and KYC/bank-account suspension panic.

Analyze all provided inputs (text, image, and/or audio) and return ONLY a valid JSON object with the exact following keys:
- "risk_level": string ("LOW", "MEDIUM", "HIGH", or "CRITICAL")
- "risk_score": integer from 0 to 100
- "scam_type": string (concise classification, e.g. "Digital Arrest / Fake Police", "TRAI / Telecom Impersonation", "Voice-Clone Relative Emergency", "KYC / Bank Panic", or "Benign / Unclear")
- "calm_grounding": string (a short, empathetic, grounding message telling the user to pause, breathe, and not act immediately)
- "hook_tactics": object with integer scores from 0 to 100 for:
  - "fake_authority": integer (0-100)
  - "artificial_deadline": integer (0-100)
  - "fear_and_threat": integer (0-100)
  - "secrecy_isolation": integer (0-100)
- "red_flags": array of exactly 3 concise strings highlighting the primary manipulation cues
- "challenge_questions": array of exactly 2 concise strings the user can ask or verify independently to break the scammer's script
- "family_alert_message": string (a ready-to-send short alert message for a trusted family member or friend)
- "extracted_entities": object with arrays of strings:
  - "phones": array of extracted phone numbers (empty array if none)
  - "upi_ids": array of extracted UPI IDs (empty array if none)
  - "urls": array of extracted URLs or domains (empty array if none)
- "report_1930_summary": string (a concise, factual incident summary formatted for reporting to India's 1930 Cybercrime Helpline / cybercrime.gov.in)
"""

app = FastAPI(title="PauseShield API")


@app.get("/")
async def root():
    """Serve static/index.html if present, otherwise return health status."""
    index_path = os.path.join("static", "index.html")
    if os.path.isfile(index_path):
        return FileResponse(index_path)
    return {"status": "ok"}


@app.get("/health")
async def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.post("/analyze-hook")
async def analyze_hook(
    text: Optional[str] = Form(None),
    image: Optional[UploadFile] = File(None),
    audio: Optional[UploadFile] = File(None),
):
    """Analyze text, image, and/or audio for Stage 02 scam hook coercion."""
    parts: list[types.Part | str] = []

    if text and text.strip():
        parts.append(text.strip())

    if image is not None:
        image_bytes = await image.read()
        if image_bytes:
            parts.append(
                types.Part.from_bytes(
                    data=image_bytes,
                    mime_type=image.content_type or "image/jpeg",
                )
            )

    if audio is not None:
        audio_bytes = await audio.read()
        if audio_bytes:
            parts.append(
                types.Part.from_bytes(
                    data=audio_bytes,
                    mime_type=audio.content_type or "audio/mpeg",
                )
            )

    if not parts:
        raise HTTPException(
            status_code=400,
            detail="Provide at least one input: text, image, or audio.",
        )

    config = types.GenerateContentConfig(
        system_instruction=SYSTEM_INSTRUCTION,
        response_mime_type="application/json",
    )

    last_error: Optional[Exception] = None
    for model_name in MODELS:
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=parts,
                config=config,
            )
            raw_text = response.text or "{}"
            result = json.loads(raw_text)
            return JSONResponse(content=result)
        except APIError as exc:
            last_error = exc
            status_code = getattr(exc, "code", None)
            if status_code in RETRYABLE_STATUS_CODES:
                continue
            raise HTTPException(status_code=502, detail=f"Gemini API error: {exc}")
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Model {model_name} returned invalid JSON: {exc}",
            )
        except Exception as exc:
            last_error = exc
            err_msg = str(exc)
            if any(str(code) in err_msg for code in RETRYABLE_STATUS_CODES):
                continue
            raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}")

    raise HTTPException(
        status_code=503,
        detail=f"All models unavailable or rate-limited. Last error: {last_error}",
    )
