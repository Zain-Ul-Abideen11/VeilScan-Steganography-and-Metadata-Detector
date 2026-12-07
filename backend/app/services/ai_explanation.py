"""Async Groq explanation client with strict data minimization and safe degradation."""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import Settings
from app.schemas.analysis import AIExplanation, AIFieldExplanation, RiskAssessment, SteganographyAnalysisResponse
from app.schemas.scan import Finding


_GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"


async def generate_ai_explanation(
    findings: list[Finding],
    assessment: RiskAssessment,
    steganography: SteganographyAnalysisResponse | None,
    settings: Settings,
) -> AIExplanation:
    if not settings.groq_api_key:
        return _unavailable("GROQ_API_KEY is not configured; deterministic forensic results remain available.")

    safe_context = _safe_context(findings, assessment, steganography)
    request_body = {
        "model": settings.groq_model,
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {
                "role": "system",
                "content": (
                    "You explain VeilScan's supplied deterministic security results in simple English. "
                    "Return JSON with simple_explanation, overall_risk_summary, finding_explanations, and practical_recommendations. "
                    "Use only the supplied field names. Do not assert field values, invent metadata, alter scores or verdicts, "
                    "claim steganography without a SUPPORTED_PAYLOAD_DETECTED status, reveal or fabricate any hidden message, "
                    "or call statistical suspicion proof. Give concise, practical guidance."
                ),
            },
            {"role": "user", "content": json.dumps(safe_context, separators=(",", ":"))},
        ],
    }
    try:
        timeout = httpx.Timeout(settings.groq_timeout_seconds, connect=min(5.0, settings.groq_timeout_seconds))
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.post(
                _GROQ_URL,
                headers={"Authorization": f"Bearer {settings.groq_api_key}", "Content-Type": "application/json"},
                json=request_body,
            )
        if response.status_code == 429:
            return _unavailable("AI explanation service is rate-limited; deterministic forensic results remain available.")
        if response.status_code >= 400:
            return _unavailable("AI explanation service is unavailable; deterministic forensic results remain available.")
        payload = response.json()
        content = payload["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        return _validated_response(parsed, {finding.field_name for finding in findings})
    except (httpx.TimeoutException, httpx.RequestError):
        return _unavailable("AI explanation service timed out or could not be reached; deterministic forensic results remain available.")
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError):
        return _unavailable("AI explanation service returned an unusable response; deterministic forensic results remain available.")


def _safe_context(
    findings: list[Finding], assessment: RiskAssessment, steganography: SteganographyAnalysisResponse | None
) -> dict[str, object]:
    """Do not transmit files, filenames, extracted metadata values, or extracted hidden messages."""
    context: dict[str, object] = {
        "metadata_fields": [
            {
                "field_name": finding.field_name,
                "category": finding.category,
                "privacy_sensitive": finding.privacy_sensitive,
                "technical_description": finding.description,
            }
            for finding in findings
        ],
        "deterministic_risk": {
            "score": assessment.score,
            "verdict": assessment.verdict,
            "finding_severities": [
                {"field_name": item.field_name, "severity": item.severity, "explanation": item.explanation}
                for item in assessment.findings
            ],
            "recommendations": assessment.recommendations,
        },
    }
    if steganography is None:
        context["steganography"] = {"applicable": False}
    else:
        context["steganography"] = {
            "applicable": True,
            "detection_status": steganography.detection_status,
            "confidence_basis": steganography.confidence_basis,
            "suspicious_indicators": steganography.suspicious_indicators,
        }
    return context


def _validated_response(payload: Any, allowed_fields: set[str]) -> AIExplanation:
    if not isinstance(payload, dict):
        return _unavailable("AI explanation service returned an unusable response; deterministic forensic results remain available.")
    explanations: list[AIFieldExplanation] = []
    seen: set[str] = set()
    for item in payload.get("finding_explanations", []):
        if not isinstance(item, dict):
            continue
        field_name, explanation = item.get("field_name"), item.get("explanation")
        if field_name in allowed_fields and field_name not in seen and isinstance(explanation, str) and explanation.strip():
            explanations.append(AIFieldExplanation(field_name=field_name, explanation=explanation.strip()[:600]))
            seen.add(field_name)
    recommendations = [
        item.strip()[:400] for item in payload.get("practical_recommendations", [])
        if isinstance(item, str) and item.strip()
    ][:6]
    simple = payload.get("simple_explanation")
    overall = payload.get("overall_risk_summary")
    return AIExplanation(
        status="generated",
        simple_explanation=simple.strip()[:1200] if isinstance(simple, str) and simple.strip() else None,
        overall_risk_summary=overall.strip()[:1200] if isinstance(overall, str) and overall.strip() else None,
        finding_explanations=explanations,
        practical_recommendations=recommendations,
    )


def _unavailable(reason: str) -> AIExplanation:
    return AIExplanation(status="unavailable", unavailable_reason=reason)
