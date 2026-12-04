import os

import requests

from backend.collectors.github_repo_scanner import scan_repositories

API_BASE = "https://api.github.com"


def collect_github_profile(username, profile_url):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "TraceGuard"
    }
    if os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.getenv('GITHUB_TOKEN')}"

    try:
        profile_response = requests.get(
            f"{API_BASE}/users/{username}",
            headers=headers,
            timeout=10
        )

        if profile_response.status_code == 404:
            return {"status": "error", "data": {}, "errors": ["GitHub user not found"]}

        if profile_response.status_code == 403:
            return {"status": "error", "data": {}, "errors": ["GitHub API rate limit or access restriction"]}

        profile_response.raise_for_status()
        profile = profile_response.json()

        repos_response = requests.get(
            f"{API_BASE}/users/{username}/repos",
            headers=headers,
            params={"per_page": 100, "sort": "updated"},
            timeout=10
        )
        repos_response.raise_for_status()
        repos = repos_response.json()

        data = {
            "username": profile.get("login"),
            "name": profile.get("name"),
            "bio": profile.get("bio"),
            "location": profile.get("location"),
            "public_email": profile.get("email"),
            "website": profile.get("blog"),
            "company": profile.get("company"),
            "twitter_username": profile.get("twitter_username"),
            "created_at": profile.get("created_at"),
            "hireable": profile.get("hireable"),
            "commit_emails": collect_commit_emails(username, headers),
            "followers": profile.get("followers"),
            "following": profile.get("following"),
            "public_repos": profile.get("public_repos"),
            "profile_url": profile_url,
            "repositories": [
                {
                    "name": repo.get("name"),
                    "description": repo.get("description"),
                    "language": repo.get("language"),
                    "stars": repo.get("stargazers_count"),
                    "url": repo.get("html_url"),
                    "visibility": repo.get("visibility"),
                    "fork": repo.get("fork"),
                    "archived": repo.get("archived"),
                    "default_branch": repo.get("default_branch"),
                    "size": repo.get("size")
                }
                for repo in repos
            ]
        }

        if os.getenv("TRACEGUARD_REPO_SCAN", "1") != "0":
            try:
                data["repo_security"] = scan_repositories(username, data["repositories"], headers)
            except Exception as error:  # a scan problem must never fail the profile collection
                data["repo_security"] = {"scanned_repos": [], "sensitive_files": [], "secret_hits": [],
                                         "notes": [f"Repository scan failed: {error}"]}

        return {"status": "success", "data": data, "errors": []}

    except requests.RequestException as error:
        return {"status": "error", "data": {}, "errors": [str(error)]}


NOREPLY = ("noreply.github.com", "users.noreply")


def collect_commit_emails(username, headers):
    """Emails hidden in public push events (git author metadata).

    Many users hide their profile email but git still embeds the real one in
    every commit. Best-effort: never fails the scan.
    """
    found = {}
    try:
        r = requests.get(
            f"{API_BASE}/users/{username}/events/public",
            headers=headers, params={"per_page": 100}, timeout=10,
        )
        if r.status_code != 200:
            return []
        for event in r.json():
            if event.get("type") != "PushEvent":
                continue
            repo = (event.get("repo") or {}).get("name")
            for commit in (event.get("payload") or {}).get("commits", []):
                author = commit.get("author") or {}
                email = (author.get("email") or "").lower()
                if email and not any(n in email for n in NOREPLY):
                    found.setdefault(email, {"email": email, "name": author.get("name"), "repo": repo})
    except (requests.RequestException, ValueError):
        return []
    return list(found.values())
