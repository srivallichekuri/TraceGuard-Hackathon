from flask import Flask, jsonify, request
from urllib.parse import urlparse
import requests
import re

app = Flask(__name__)

GITHUB_USERNAME = re.compile(r"^[A-Za-z0-9-]{1,39}$")


def validate_github_url(profile_url):
    if not isinstance(profile_url, str) or not profile_url.strip():
        return False, "URL is required", None

    try:
        parsed = urlparse(profile_url.strip())
        port = parsed.port
    except ValueError:
        return False, "Invalid URL", None

    if parsed.scheme not in ("http", "https"):
        return False, "Only HTTP and HTTPS URLs are allowed", None

    if parsed.hostname != "github.com":
        return False, "Only public GitHub profile URLs are supported", None

    if parsed.username or parsed.password:
        return False, "URLs containing credentials are not allowed", None

    if port is not None and port not in (80, 443):
        return False, "Unsupported port", None

    parts = parsed.path.strip("/").split("/")
    if not parts or not GITHUB_USERNAME.fullmatch(parts[0]):
        return False, "Invalid GitHub username", None

    username = parts[0]
    if username.endswith("-"):
        return False, "Invalid GitHub username", None

    return True, "Valid URL", username


@app.get("/api/health")
def health():
    return jsonify({
        "success": True,
        "message": "TraceGuard backend is running"
    })


@app.post("/api/scan")
def scan():
    body = request.get_json(silent=True) or {}
    profile_urls = body.get("profile_urls")

    if not isinstance(profile_urls, list) or not profile_urls:
        return jsonify({
            "success": False,
            "error": "profile_urls must be a non-empty array"
        }), 400

    results = []

    for profile_url in profile_urls:
        valid, message, username = validate_github_url(profile_url)

        if not valid:
            results.append({
                "platform": "Unknown",
                "profile_url": profile_url,
                "status": "error",
                "data": None,
                "errors": [message]
            })
            continue

        try:
            response = requests.get(
                f"https://api.github.com/users/{username}",
                headers={"Accept": "application/vnd.github+json"},
                timeout=8,
                allow_redirects=False
            )

            if response.status_code == 404:
                results.append({
                    "platform": "GitHub",
                    "profile_url": profile_url,
                    "status": "error",
                    "data": None,
                    "errors": ["GitHub user not found"]
                })
                continue

            response.raise_for_status()
            user_data = response.json()

            repos = []
            repos_error = None

            try:
                repos_response = requests.get(
                    f"https://api.github.com/users/{username}/repos",
                    params={"per_page": 10, "sort": "updated"},
                    headers={"Accept": "application/vnd.github+json"},
                    timeout=8,
                    allow_redirects=False
                )

                repos_response.raise_for_status()
                repos = [
                    {
                        "name": repo.get("name"),
                        "description": repo.get("description"),
                        "url": repo.get("html_url"),
                        "language": repo.get("language"),
                        "stars": repo.get("stargazers_count")
                    }
                    for repo in repos_response.json()
                ]

            except (requests.RequestException, ValueError):
                repos_error = "Could not retrieve repositories"

            results.append({
                "platform": "GitHub",
                "profile_url": profile_url,
                "status": "success",
                "data": {
                    "username": user_data.get("login"),
                    "name": user_data.get("name"),
                    "bio": user_data.get("bio"),
                    "public_repos": user_data.get("public_repos"),
                    "followers": user_data.get("followers"),
                    "following": user_data.get("following"),
                    "profile_url": user_data.get("html_url"),
                    "repositories": repos
                },
                "errors": [repos_error] if repos_error else []
            })

        except (requests.RequestException, ValueError):
            results.append({
                "platform": "GitHub",
                "profile_url": profile_url,
                "status": "error",
                "data": None,
                "errors": ["Could not retrieve GitHub profile"]
            })

    successful = sum(
        item["status"] == "success" for item in results
    )

    return jsonify({
        "success": True,
        "scan_summary": {
            "profiles_received": len(profile_urls),
            "successful": successful,
            "failed_or_unsupported": len(results) - successful
        },
        "profile_results": results,
        "exposure_score": None,
        "risk_level": "pending_analysis",
        "findings": [],
        "correlations": [],
        "attack_scenarios": [],
        "recommendations": []
    })


if __name__ == "__main__":
    app.run(debug=True)