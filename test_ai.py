from backend.ai.ai_analyzer import generate_ai_analysis


findings = [
    {
        "title": "Public Email Address",
        "category": "Personal Information",
        "severity": "MEDIUM",
        "platform": "github",
        "description": "A publicly visible email was identified.",
        "evidence": "te****@gmail.com",
        "confidence": 0.95
    },
    {
        "title": "Possible Phone Number",
        "category": "Personal Information",
        "severity": "HIGH",
        "platform": "reddit",
        "description": "A possible phone number was identified.",
        "evidence": "******3210",
        "confidence": 0.90
    }
]

correlations = [
    {
        "type": "EXACT_MATCH",
        "field": "email",
        "platforms": ["github", "reddit"],
        "confidence": 0.99,
        "implication": "Profiles may share a digital identity."
    }
]


result = generate_ai_analysis(
    findings=findings,
    correlations=correlations,
    score=65,
    risk_level="HIGH"
)


print("\n========== TRACEGUARD AI ANALYSIS ==========")

print("\nSummary:")
print(result["summary"])

print("\nAttack Scenarios:")

for scenario in result["attack_scenarios"]:
    print(scenario)

print("\nRecommendations:")

for recommendation in result["recommendations"]:
    print(recommendation)

print("\nAI Status:", result["ai_status"])
