from unittest.mock import patch

from backend.analyzers.analysis_pipeline import run_analysis_pipeline


sample_profiles = [
    {
        "platform": "github",
        "status": "success",
        "data": {
            "username": "alex_dev",
            "name": "Alex Kumar",
            "public_email": "alex@gmail.com",
            "location": "Bangalore",
            "bio": "Python developer",
            "repositories": [
                {
                    "name": "TraceGuard",
                    "description": "Security analysis project",
                    "language": "Python"
                }
            ]
        },
        "errors": []
    },
    {
        "platform": "reddit",
        "status": "success",
        "data": {
            "username": "alex_dev",
            "name": "Alex Kumar",
            "email": "alex@gmail.com",
            "location": "Bangalore"
        },
        "errors": []
    },
    {
        "platform": "linkedin",
        "status": "unavailable",
        "data": {},
        "errors": ["Automated collection unavailable"]
    }
]


mock_ai_response = {
    "summary": "Test AI analysis completed.",
    "attack_scenarios": [],
    "recommendations": [],
    "ai_status": "success"
}


with patch(
    "backend.analyzers.analysis_pipeline.generate_ai_analysis",
    return_value=mock_ai_response
):

    results = run_analysis_pipeline(sample_profiles)


print("\n========== TRACEGUARD PIPELINE TEST ==========\n")

print("Scan Summary:")
print(results["scan_summary"])

print("\nExposure Score:")
print(results["exposure_score"])

print("\nRisk Level:")
print(results["risk_level"])

print("\nFindings:")
for finding in results["findings"]:
    print(finding)

print("\nCorrelations:")
for correlation in results["correlations"]:
    print(correlation)

print("\nAI Summary:")
print(results["summary"])

print("\nAI Status:")
print(results["ai_status"])


# Verify the complete pipeline.
assert results["success"] is True

assert results["scan_summary"]["total_profiles"] == 3
assert results["scan_summary"]["successful_scans"] == 2
assert results["scan_summary"]["failed_scans"] == 1

assert len(results["findings"]) >= 1

assert results["exposure_score"] >= 0
assert 0 <= results["exposure_score"] <= 100

assert results["risk_level"] in [
    "LOW", "MODERATE", "ELEVATED", "HIGH", "CRITICAL"
]

assert results["ai_status"] == "success"

print("\nTEST PASSED: Complete analysis pipeline is working!")