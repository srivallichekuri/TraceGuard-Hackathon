from backend.risk_engine.scoring import calculate_exposure_score

findings = [
    {
        "title": "Public Email Address",
        "category": "Personal Information",
        "severity": "MEDIUM",
        "evidence": "te****@gmail.com",
        "confidence": 0.95
    },
    {
        "title": "Possible Phone Number",
        "category": "Personal Information",
        "severity": "HIGH",
        "evidence": "******3210",
        "confidence": 0.95
    },
    {
        "title": "Possible Exposed API Key",
        "category": "Credential Exposure",
        "severity": "CRITICAL",
        "evidence": "ghp_********",
        "confidence": 0.90
    }
]

correlations = [
    {
        "type": "EXACT_MATCH",
        "field": "email",
        "confidence": 0.99
    },
    {
        "type": "CONTEXTUAL_MATCH",
        "field": "location",
        "confidence": 0.75
    }
]

score = calculate_exposure_score(findings, correlations)

print("Digital Exposure Score:", score, "/ 100")
