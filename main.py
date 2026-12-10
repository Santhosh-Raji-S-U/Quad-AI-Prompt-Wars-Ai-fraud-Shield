import asyncio
import json
import os
import re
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

MODEL_FALLBACK_ORDER = [
    "gemini-3.8-flash",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-flash-latest",
    "gemini-4-hydrogen",
]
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


def offline_hook_fallback(text: str) -> dict:
    """Deterministic Indian scam hook analyzer used when all Gemini models are unavailable."""
    lowered = text.lower()

    phones = sorted(set(re.findall(r"(?:\+?91[\s-]?)?[6-9]\d{9}\b", text)))
    upi_ids = sorted(set(re.findall(r"\b[a-zA-Z0-9._-]+@[a-zA-Z0-9]{2,}\b(?!\.)", text)))
    urls = sorted(
        set(
            re.findall(
                r"https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-zA-Z0-9-]+\.(?:com|in|org|net|co\.in|xyz|top|tk|info)\b(?:/[^\s<>\"']*)?",
                text,
            )
        )
    )

    tactic_rules = {
        "fake_authority": ["digital arrest", "trai", "cbi", "police", "cyber cell", "inspector", "rbi", "customs", "aadhaar", "kyc"],
        "artificial_deadline": ["urgent", "immediately", "2 hours", "within", "today", "suspended", "disconnected", "blocked"],
        "fear_and_threat": ["arrest", "warrant", "money laundering", "illegal", "drugs", "lock me up", "accident", "hospital", "jail"],
        "secrecy_isolation": ["do not tell", "don't tell", "do not disconnect", "don't disconnect", "skype", "don't call", "do not inform"],
    }

    hook_tactics = {}
    matched_keywords: list[str] = []
    for tactic, keywords in tactic_rules.items():
        hits = [kw for kw in keywords if kw in lowered]
        matched_keywords.extend(hits)
        hook_tactics[tactic] = min(100, len(hits) * 35)

    has_apk = ".apk" in lowered
    has_upi = "upi" in lowered or bool(upi_ids)
    has_emergency = any(k in lowered for k in ("hospital", "accident", "mom", "dad"))

    if has_apk:
        hook_tactics["fear_and_threat"] = max(hook_tactics["fear_and_threat"], 70)
        matched_keywords.append(".apk")
    if has_upi:
        hook_tactics["artificial_deadline"] = max(hook_tactics["artificial_deadline"], 60)

    total_hits = len(set(matched_keywords))
    risk_score = min(98, total_hits * 18 + (15 if upi_ids else 0) + (15 if has_apk else 0))

    if risk_score >= 80:
        risk_level = "CRITICAL"
    elif risk_score >= 55:
        risk_level = "HIGH"
    elif risk_score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if any(k in lowered for k in ("digital arrest", "cbi", "police", "skype", "trai")):
        scam_type = "Digital Arrest / Fake Authority Impersonation"
    elif has_emergency and (has_upi or "don't call" in lowered):
        scam_type = "Voice-Clone / Relative Emergency Scam"
    elif "kyc" in lowered or "aadhaar" in lowered or has_apk:
        scam_type = "KYC / Bank / Malware Panic Scam"
    elif risk_score >= 30:
        scam_type = "Suspicious Coercion / Urgency Hook"
    else:
        scam_type = "Low-Risk / Likely Benign"

    red_flags = []
    if hook_tactics["fake_authority"] >= 35:
        red_flags.append("Claims authority (police, CBI, TRAI, or bank) to intimidate you into obeying.")
    if hook_tactics["secrecy_isolation"] >= 35:
        red_flags.append("Pressures you to stay on the call, switch to video, or keep it secret from family.")
    if hook_tactics["artificial_deadline"] >= 35 or hook_tactics["fear_and_threat"] >= 35:
        red_flags.append("Uses extreme urgency, threats of arrest/suspension, or emergency panic.")
    if has_apk:
        red_flags.append("Mentions an .apk file, which can install malicious screen-sharing or banking spyware.")
    if has_upi:
        red_flags.append("Requests urgent money transfer via UPI before independent verification.")

    default_flags = [
        "No major coercion keywords detected, but always verify independently.",
        "Never share OTPs, PINs, or remote screen access with any caller.",
        "Use only official bank apps or saved family phone numbers to confirm.",
    ]
    while len(red_flags) < 3:
        red_flags.append(default_flags[len(red_flags)])
    red_flags = red_flags[:3]

    challenge_questions = [
        "Hang up and call your family member or official helpline (e.g., bank or 1930) using a saved number—not the caller's number.",
        "Ask for an official written notice or verifiable case number; real police and TRAI never conduct 'Digital Arrest' on Skype or demand UPI transfers.",
    ]

    if risk_score >= 40:
        calm_grounding = (
            "Please pause and take a deep breath. Real police, TRAI, and banks never demand immediate UPI payments "
            "or force you to stay on secret video calls. Hang up and verify safely. "
            "(Verified via PauseShield Offline Guard while AI servers are busy)"
        )
    else:
        calm_grounding = (
            "This message shows low coercion risk, but always pause and verify through an official app before acting. "
            "(Verified via PauseShield Offline Guard while AI servers are busy)"
        )

    family_alert_message = (
        f"I just received a suspicious '{scam_type}' call/message asking for urgent action. "
        "I am pausing before doing anything—can we verify this together?"
    )

    entity_parts = []
    if phones:
        entity_parts.append(f"Phones: {', '.join(phones)}")
    if upi_ids:
        entity_parts.append(f"UPI IDs: {', '.join(upi_ids)}")
    if urls:
        entity_parts.append(f"URLs: {', '.join(urls)}")
    entities_note = "; ".join(entity_parts) if entity_parts else "None extracted"

    report_1930_summary = (
        f"Suspected {scam_type} (Risk Score: {risk_score}/100). "
        f"Extracted identifiers — {entities_note}. "
        f"Summary of message/call: {text[:280]}"
    )

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "scam_type": scam_type,
        "calm_grounding": calm_grounding,
        "hook_tactics": hook_tactics,
        "red_flags": red_flags,
        "challenge_questions": challenge_questions,
        "family_alert_message": family_alert_message,
        "extracted_entities": {
            "phones": phones,
            "upi_ids": upi_ids,
            "urls": urls,
        },
        "report_1930_summary": report_1930_summary,
    }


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
    for model_name in MODEL_FALLBACK_ORDER:
        for attempt in range(2):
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
                if status_code == 503 and attempt == 0:
                    await asyncio.sleep(1)
                    continue
                if status_code in RETRYABLE_STATUS_CODES:
                    break
                raise HTTPException(status_code=502, detail=f"Gemini API error: {exc}")
            except json.JSONDecodeError as exc:
                raise HTTPException(
                    status_code=502,
                    detail=f"Model {model_name} returned invalid JSON: {exc}",
                )
            except Exception as exc:
                last_error = exc
                err_msg = str(exc)
                if "503" in err_msg and attempt == 0:
                    await asyncio.sleep(1)
                    continue
                if any(str(code) in err_msg for code in RETRYABLE_STATUS_CODES):
                    break
                raise HTTPException(status_code=500, detail=f"Analysis failed: {exc}")

    if text and text.strip():
        return JSONResponse(content=offline_hook_fallback(text.strip()))

    raise HTTPException(
        status_code=503,
        detail=f"All models unavailable or rate-limited. Last error: {last_error}",
    )
