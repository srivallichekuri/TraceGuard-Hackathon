import os

from flask import Flask, jsonify, request, send_from_directory

from backend.collectors.url_validator import validate_profile_url
from backend.collectors.collector_manager import collect_profile
from backend.analysis import analyze
from backend.demo_data import DEMO_RESULTS


app = Flask(__name__)
FRONTEND = os.path.join(os.path.dirname(__file__), "..", "frontend")


@app.get("/")
def index():
    return send_from_directory(FRONTEND, "index.html")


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

    if body.get("demo"):
        analysis = analyze(DEMO_RESULTS)
        return jsonify({
            "success": True, "demo": True,
            "scan_summary": {"total_profiles": len(DEMO_RESULTS),
                             "successful_scans": sum(r["status"] == "success" for r in DEMO_RESULTS),
                             "failed_scans": sum(r["status"] != "success" for r in DEMO_RESULTS)},
            "profile_results": DEMO_RESULTS, **analysis
        }), 200

    profile_urls = body.get("profile_urls")

    if not isinstance(profile_urls, list) or not profile_urls:
        return jsonify({
            "success": False,
            "error": "profile_urls must be a non-empty array"
        }), 400

    results = []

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

        results.append(collect_profile(validation))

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
        **analyze(results)
    }), 200


if __name__ == "__main__":
    app.run(debug=True)
