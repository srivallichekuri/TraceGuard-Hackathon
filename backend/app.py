import os

from flask import Flask, jsonify, request, send_from_directory

from backend.collectors.collector_manager import collect_profiles, MAX_PROFILES
from backend.analysis import analyze
from backend.ai_report import generate_ai_report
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
        results, duplicates = DEMO_RESULTS, 0
    else:
        profile_urls = body.get("profile_urls")

        if not isinstance(profile_urls, list) or not profile_urls:
            return jsonify({
                "success": False,
                "error": "profile_urls must be a non-empty array"
            }), 400

        if len(profile_urls) > MAX_PROFILES:
            return jsonify({
                "success": False,
                "error": f"At most {MAX_PROFILES} profile URLs per investigation"
            }), 400

        results, duplicates = collect_profiles(profile_urls)

    successful_scans = sum(result["status"] == "success" for result in results)
    by_status = {}
    for result in results:
        by_status[result["status"]] = by_status.get(result["status"], 0) + 1

    report = {
        "success": True,
        "demo": bool(body.get("demo")),
        "scan_summary": {
            "total_profiles": len(results),
            "successful_scans": successful_scans,
            "failed_scans": len(results) - successful_scans,
            "duplicates_skipped": duplicates,
            "by_status": by_status,
            "platforms": [{"platform": r["platform"], "profile_url": r["profile_url"],
                           "status": r["status"], "errors": r["errors"]} for r in results]
        },
        "profile_results": results,
        **analyze(results)
    }
    if body.get("ai", True):
        report["ai_report"] = generate_ai_report(report)

    return jsonify(report), 200


if __name__ == "__main__":
    app.run(debug=True)
