import re


PATTERNS = {
    "email": {
        "regex": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "title": "Public Email Address",
        "category": "Personal Information",
        "severity": "MEDIUM"
    },
    "phone": {
        "regex": r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\d[-.\s]?){9,12}\d(?!\w)",
        "title": "Possible Phone Number",
        "category": "Personal Information",
        "severity": "HIGH"
    },
    "api_key": {
        "regex": r"\b(?:AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,})\b",
        "title": "Possible Exposed API Key",
        "category": "Credential Exposure",
        "severity": "CRITICAL"
    }
}


def redact(value, pattern_type):
    """Redact sensitive values before returning findings."""

    if pattern_type == "email":
        name, _, domain = value.partition("@")
        return f"{name[:2]}****@{domain}"

    if pattern_type == "phone":
        digits = re.sub(r"\D", "", value)
        return f"******{digits[-4:]}"

    if pattern_type == "api_key":
        return value[:4] + "********"

    return "[REDACTED]"


def analyze_exposures(profile_results):
    """
    Analyze collected public profile data.

    Expected input:
    [
        {
            "platform": "github",
            "data": {
                "bio": "...",
                "email": "...",
                "description": "..."
            }
        }
    ]
    """

    findings = []
    seen = set()

    for profile in profile_results:

        platform = profile.get("platform", "unknown")
        data = profile.get("data", {})

        if not isinstance(data, dict):
            continue

        searchable_text = " ".join(
            str(value)
            for value in data.values()
            if isinstance(value, (str, int, float))
        )

        for pattern_type, config in PATTERNS.items():

            matches = re.findall(config["regex"], searchable_text)

            for match in matches:

                unique_key = (pattern_type, match.lower())

                if unique_key in seen:
                    continue

                seen.add(unique_key)

                findings.append({
                    "title": config["title"],
                    "category": config["category"],
                    "severity": config["severity"],
                    "platform": platform,
                    "description": (
                        "A potentially exposed item was detected "
                        "in publicly available profile information."
                    ),
                    "evidence": redact(match, pattern_type),
                    "confidence": 0.95
                })

    return findings
