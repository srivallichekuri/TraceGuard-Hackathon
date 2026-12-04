import requests

API_BASE = "https://api.github.com"


def collect_github_profile(username, profile_url):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "TraceGuard"
    }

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
                    "visibility": repo.get("visibility")
                }
                for repo in repos
            ]
        }

        return {"status": "success", "data": data, "errors": []}

    except requests.RequestException as error:
        return {"status": "error", "data": {}, "errors": [str(error)]}