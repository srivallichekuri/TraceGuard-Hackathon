SEVERITY_WEIGHTS = {
    "LOW": 5,
    "MEDIUM": 10,
    "HIGH": 15,
    "CRITICAL": 30
}

CORRELATION_WEIGHT = 10


def calculate_exposure_score(findings, correlations):
    """
    Calculate a deterministic digital exposure score.

    Score range: 0–100.
    Higher score indicates greater identified exposure.

    This is an exposure indicator, not a probability
    of account compromise.
    """

    total_score = 0
    seen_findings = set()

    # Process exposure findings
    for finding in findings:

        severity = finding.get("severity", "LOW").upper()
        confidence = finding.get("confidence", 1.0)

        weight = SEVERITY_WEIGHTS.get(severity, 0)

        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0

        confidence = max(0.0, min(confidence, 1.0))

        # Prevent duplicate findings from increasing the score.
        unique_key = (
            finding.get("category"),
            finding.get("title"),
            finding.get("evidence")
        )

        if unique_key in seen_findings:
            continue

        seen_findings.add(unique_key)

        total_score += weight * confidence

    # Process meaningful cross-platform correlations
    for correlation in correlations:

        correlation_type = correlation.get("type", "").upper()

        confidence = correlation.get("confidence", 0)

        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0

        confidence = max(0.0, min(confidence, 1.0))

        # Weak contextual matches should not inflate risk.
        if correlation_type == "EXACT_MATCH":
            total_score += CORRELATION_WEIGHT * confidence

        elif correlation_type == "CONTEXTUAL_MATCH":
            if confidence >= 0.80:
                total_score += CORRELATION_WEIGHT * 0.5 * confidence

    # Keep the final score within 0–100.
    return min(100, round(total_score))
