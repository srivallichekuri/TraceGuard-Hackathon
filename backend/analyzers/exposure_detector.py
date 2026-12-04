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


# Recursively extract text from dictionaries and lists.
def extract_searchable_text(value):

    if isinstance(value, dict):
        return " ".join(
            extract_searchable_text(item)
            for item in value.values()
        )

    elif isinstance(value, (list, tuple)):
        return " ".join(
            extract_searchable_text(item)
            for item in value
        )

    elif isinstance(value, (str, int, float)):
        return str(value)

    return ""


# Redact sensitive evidence before displaying or sharing findings.
def redact(value, pattern_type):

    if pattern_type == "email":
        name, _, domain = value.partition("@")
        return f"{name[:2]}****@{domain}"

    if pattern_type == "phone":
        digits = re.sub(r"\D", "", value)
        return f"******{digits[-4:]}"

    if pattern_type == "api_key":
        return value[:4] + "********"

    return "[REDACTED]"


# Detect and deduplicate exposures across platforms.
def analyze_exposures(profile_results):

    findings = {}

    for profile in profile_results:

        platform = profile.get("platform", "unknown")
        data = profile.get("data", {})

        if not isinstance(data, dict):
            continue

        # Search both top-level and nested information.
        searchable_text = extract_searchable_text(data)

        for pattern_type, config in PATTERNS.items():

            matches = re.findall(
                config["regex"],
                searchable_text,
                flags=re.IGNORECASE
            )

            for match in matches:

                # Normalize only for comparison.
                unique_key = (pattern_type, match.casefold())

                if unique_key not in findings:

                    findings[unique_key] = {
                        "title": config["title"],
                        "category": config["category"],
                        "severity": config["severity"],
                        "platform": platform,
                        "platforms": [],
                        "description": (
                            "A potentially exposed item was detected "
                            "in publicly available profile information."
                        ),
                        "evidence": redact(match, pattern_type),
                        "confidence": 0.95
                    }

                # Preserve every platform where the exposure appears.
                if platform not in findings[unique_key]["platforms"]:
                    findings[unique_key]["platforms"].append(platform)

    return list(findings.values())