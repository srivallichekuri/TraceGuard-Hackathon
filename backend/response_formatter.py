
PLATFORM_NAMES = {
    "github": "GitHub",
    "linkedin": "LinkedIn",
    "reddit": "Reddit",
    "twitter": "Twitter",
    "instagram": "Instagram",
    "facebook": "Facebook",
    "unknown": "Unknown"
}


def format_platform(platform):
    platform = str(platform).lower()
    return PLATFORM_NAMES.get(platform, platform.title())


def format_confidence(confidence):
    if isinstance(confidence, str):
        value = confidence.upper()

        if value in ("HIGH", "MEDIUM", "LOW"):
            return value

    if isinstance(confidence, (int, float)):
        if confidence >= 0.80:
            return "HIGH"
        elif confidence >= 0.50:
            return "MEDIUM"

    return "LOW"


def finding_recommendation(title):
    title = title.lower()

    if "email" in title:
        return (
            "Review public email visibility and remove "
            "unnecessary contact information."
        )

    if any(word in title for word in
           ("credential", "secret", "token", "api key", "password")):
        return (
            "Review potentially exposed credentials and "
            "rotate any confirmed exposed keys."
        )

    if "repository" in title:
        return (
            "Review public repositories for unnecessary "
            "sensitive information."
        )

    if "phone" in title:
        return "Restrict public visibility of phone numbers."

    return "Review and limit unnecessary public information."


def format_findings(findings):
    formatted = []

    for finding in findings:
        title = finding.get(
            "title", finding.get("type", "Unknown Finding")
        )

        formatted.append({
            "type": title,
            "severity": finding.get("severity", "LOW"),
            "description": finding.get("description", ""),
            "source": format_platform(
                finding.get("platform", "unknown")
            ),
            "confidence": format_confidence(
                finding.get("confidence")
            ),
            "recommendation": finding.get("recommendation")
                or finding_recommendation(title)
        })

    return formatted


def format_correlations(correlations):
    formatted = []

    for correlation in correlations:
        field = correlation.get("field", "information")
        match_type = correlation.get("type", "")

        if match_type == "EXACT_MATCH":
            title = f"Matching {field.title()}"
        elif match_type == "CONTEXTUAL_MATCH":
            title = f"Similar {field.title()}"
        else:
            title = "Cross-Platform Correlation"

        formatted.append({
            "title": correlation.get("title", title),
            "description": correlation.get("description", ""),
            "platforms": [
                format_platform(platform)
                for platform in correlation.get("platforms", [])
            ],
            "confidence": format_confidence(
                correlation.get("confidence")
            )
        })

    return formatted


def scenario_recommendations(title):
    title = title.lower()

    if "phishing" in title:
        return [
            "Verify unexpected messages independently.",
            "Enable multifactor authentication."
        ]

    if any(word in title for word in
           ("credential", "token", "secret", "api key")):
        return [
            "Review potentially exposed credentials.",
            "Revoke and rotate confirmed exposed keys."
        ]

    if "identity" in title or "profiling" in title:
        return [
            "Limit unnecessary public personal information.",
            "Review privacy settings across platforms."
        ]

    return [
        "Review publicly available information.",
        "Strengthen account security and privacy settings."
    ]


def format_attack_scenarios(scenarios):
    formatted = []

    for scenario in scenarios:
        title = scenario.get("title", "Potential Risk")

        formatted.append({
            "title": title,
            "description": scenario.get("description", ""),
            "recommendations": scenario.get("recommendations")
                or scenario_recommendations(title)
        })

    return formatted


def format_recommendations(recommendations):
    formatted = []

    for recommendation in recommendations:
        if isinstance(recommendation, str):
            formatted.append(recommendation)

        elif isinstance(recommendation, dict):
            title = recommendation.get("title", "")
            description = recommendation.get("description", "")

            if title and description:
                formatted.append(f"{title}: {description}")
            elif description:
                formatted.append(description)
            elif title:
                formatted.append(title)

    return formatted


def format_profile_results(profile_results):
    return [
        {
            "platform": profile.get("platform", "unknown"),
            "profile_url": profile.get("profile_url", ""),
            "status": profile.get("status", "error")
        }
        for profile in profile_results
    ]


def format_scan_response(response):
    return {
        "success": response.get("success", False),

        "scan_summary": response.get("scan_summary", {}),

        "profile_results": format_profile_results(
            response.get("profile_results", [])
        ),

        "exposure_score": response.get("exposure_score"),

        "risk_level": response.get(
            "risk_level", "UNAVAILABLE"
        ),

        "findings": format_findings(
            response.get("findings", [])
        ),

        "correlations": format_correlations(
            response.get("correlations", [])
        ),

        "attack_scenarios": format_attack_scenarios(
            response.get("attack_scenarios", [])
        ),

        "recommendations": format_recommendations(
            response.get("recommendations", [])
        ),

        "summary": response.get("summary", ""),

        "ai_status": response.get("ai_status", "fallback")
    }
