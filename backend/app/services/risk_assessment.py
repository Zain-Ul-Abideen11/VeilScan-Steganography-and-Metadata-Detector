"""Documented deterministic privacy-risk scoring; no AI or probabilistic inference."""

from __future__ import annotations

from app.schemas.analysis import RiskAssessment, RiskFinding
from app.schemas.scan import Finding


_RULES: dict[str, tuple[str, int, str, str]] = {
    "gps latitude": ("HIGH", 40, "Precise location data can reveal where the image was created.", "Remove GPS metadata before sharing the file."),
    "gps longitude": ("HIGH", 40, "Precise location data can reveal where the image was created.", "Remove GPS metadata before sharing the file."),
    "author": ("MEDIUM", 20, "Author metadata can identify a person or account.", "Remove author and editor properties before external sharing."),
    "last modified by": ("MEDIUM", 20, "Last-editor metadata can identify a person or account.", "Remove author and editor properties before external sharing."),
    "comments": ("MEDIUM", 20, "Comments metadata may disclose internal context.", "Remove comments and review the document before sharing."),
    "capture date and time": ("MEDIUM", 15, "A timestamp can reveal when an event occurred.", "Remove capture timestamps when timing information is sensitive."),
    "camera/device manufacturer": ("LOW", 5, "Manufacturer metadata can aid device fingerprinting.", "Remove device metadata for stricter privacy."),
    "device model": ("LOW", 5, "Model metadata can aid device fingerprinting.", "Remove device metadata for stricter privacy."),
    "software used": ("LOW", 5, "Software metadata can reveal the tools used to prepare a file.", "Remove software metadata before sharing if workflow details are sensitive."),
    "application/software": ("LOW", 5, "Application metadata can reveal the editing environment.", "Remove application metadata for stricter privacy."),
    "creator": ("LOW", 5, "Creator metadata can reveal the software used to prepare a document.", "Remove creator metadata for stricter privacy."),
    "producer": ("LOW", 5, "Producer metadata can reveal a processing library or application.", "Remove producer metadata for stricter privacy."),
    "keywords": ("MEDIUM", 10, "Keywords may expose categorization or internal context.", "Remove keywords before sharing externally."),
    "title": ("LOW", 5, "A title can disclose contextual information.", "Review the title before sharing externally."),
    "subject": ("LOW", 5, "A subject can disclose contextual information.", "Review the subject before sharing externally."),
}


def assess_privacy_risk(findings: list[Finding]) -> RiskAssessment:
    scored: list[RiskFinding] = []
    recommendations: list[str] = []
    total = 0
    for finding in findings:
        rule = _RULES.get(finding.field_name.lower())
        if rule is None:
            continue
        severity, points, explanation, recommendation = rule
        total += points
        scored.append(RiskFinding(field_name=finding.field_name, severity=severity, points=points, explanation=explanation))
        if recommendation not in recommendations:
            recommendations.append(recommendation)
    score = min(total, 100)
    verdict = "SAFE" if score == 0 else "LOW" if score < 20 else "MEDIUM" if score < 50 else "HIGH"
    if score == 0:
        recommendations.append("No scored privacy metadata was found; still review file content before sharing.")
    return RiskAssessment(
        score=score,
        verdict=verdict,
        scoring_method=(
            "Deterministic additive privacy-exposure score, capped at 100: GPS 40 points per coordinate; "
            "author/editor/comments 20; timestamps 15; keywords 10; listed device, software, title, and subject fields 5. "
            "SAFE=0, LOW=1-19, MEDIUM=20-49, HIGH=50-100."
        ),
        findings=scored,
        recommendations=recommendations,
    )
