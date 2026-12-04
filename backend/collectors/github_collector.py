import json
import requests

API_BASE = "https://api.github.com"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB


def get_github_json(url, headers, params=None):
    with requests.get(
        url,
        headers=headers,
        params=params,
        timeout=10,
        allow_redirects=False,
        stream=True
    ) as response:

        # Never follow redirects to another destination.
        if 300 <= response.status_code < 400:
            raise requests.RequestException("GitHub API redirect blocked")

        # Let the caller handle expected 403 and 404 responses.
        if response.status_code in (403, 404):
            return response.status_code, None

        response.raise_for_status()

        # Reject oversized responses based on the declared size.
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_RESPONSE_BYTES:
            raise requests.RequestException("GitHub API response exceeded size limit")

        # Also enforce the limit while reading, in case no size was declared.
        content = bytearray()

        for chunk in response.iter_content(chunk_size=8192):
            content.extend(chunk)

            if len(content) > MAX_RESPONSE_BYTES:
                raise requests.RequestException("GitHub API response exceeded size limit")

        return response.status_code, json.loads(content)


def collect_github_profile(username, profile_url):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "TraceGuard"
    }

    try:
        profile_status, profile = get_github_json(
            f"{API_BASE}/users/{username}",
            headers
        )

        if profile_status == 404:
            return {
                "status": "error",
                "data": {},
                "errors": ["GitHub user not found"]
            }

        if profile_status == 403:
            return {
                "status": "error",
                "data": {},
                "errors": ["GitHub API rate limit or access restriction"]
            }

        _, repos = get_github_json(
            f"{API_BASE}/users/{username}/repos",
            headers,
            params={"per_page": 100, "sort": "updated"}
        )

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

    except (requests.RequestException, ValueError) as error:
        return {
            "status": "error",
            "data": {},
            "errors": [str(error)]
        }