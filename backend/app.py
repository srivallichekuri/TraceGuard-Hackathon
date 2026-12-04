from flask import Flask, jsonify, request

from backend.collectors.url_validator import validate_profile_url
from backend.collectors.collector_manager import collect_profile


app = Flask(__name__)


@app.get("/api/health")
def health():
    return jsonify({
        "success": True,
        "message": "TraceGuard backend is running"
    }), 200


@app.post("/api/scan")
def scan():
    body = request.get_json(silent=True)

    if not isinstance(body, dict):
        return jsonify({
            "success": False,
            "error": "Request body must be valid JSON"
        }), 400

    profile_urls = body.get("profile_urls")

    if not isinstance(profile_urls, list) or not profile_urls:
        return jsonify({
            "success": False,
            "error": "profile_urls must be a non-empty array"
        }), 400

    results = []
    collected_profiles = {}

    for profile_url in profile_urls:
        validation = validate_profile_url(profile_url)

        if not validation["valid"]:
            results.append({
                "platform": "unknown",
                "profile_url": profile_url,
                "status": "error",
                "data": {},
                "errors": [validation["error"]]
            })
            continue

        normalized_url = validation["profile_url"]

        # Collect each valid URL only once.
        # Keep a result for every URL submitted by the user.
        if normalized_url not in collected_profiles:
            collected_profiles[normalized_url] = collect_profile(validation)

        results.append(collected_profiles[normalized_url])

    successful_scans = sum(
        result["status"] == "success"
        for result in results
    )

    return jsonify({
        "success": True,
        "scan_summary": {
            "total_profiles": len(profile_urls),
            "successful_scans": successful_scans,
            "failed_scans": len(results) - successful_scans
        },
        "profile_results": results,
        "exposure_score": None,
        "risk_level": "pending_analysis",
        "findings": [],
        "correlations": [],
        "attack_scenarios": [],
        "recommendations": []
    }), 200


if __name__ == "__main__":
    app.run(debug=False)