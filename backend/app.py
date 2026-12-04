from flask import Flask, jsonify, request
from flask_cors import CORS

from backend.collectors.url_validator import validate_profile_url
from backend.collectors.collector_manager import collect_profile
from backend.analyzers.analysis_pipeline import run_analysis_pipeline
from backend.response_formatter import format_scan_response


app = Flask(__name__)

CORS(app, resources={
    r"/api/*": {
        "origins": [
            "http://localhost:5173",
            "http://127.0.0.1:5173"
        ]
    }
})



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

            # Ensure every collector result has a profile URL.
            collected_profiles[normalized_url]["profile_url"] = normalized_url

        results.append(collected_profiles[normalized_url])

    # Run normalization, exposure detection, correlation,
    # risk scoring, classification, and AI analysis.
    analysis_response = run_analysis_pipeline(results)

    # Convert the analysis response to the frontend API contract.
    formatted_response = format_scan_response(analysis_response)

    return jsonify(formatted_response), 200


if __name__ == "__main__":
    app.run(debug=False)
