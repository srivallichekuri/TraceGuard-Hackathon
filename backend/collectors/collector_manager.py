from concurrent.futures import ThreadPoolExecutor

from backend.collectors.github_collector import collect_github_profile
from backend.collectors.reddit_collector import collect_reddit_profile
from backend.collectors.x_collector import collect_x_profile
from backend.collectors.instagram_collector import collect_instagram_profile
from backend.collectors.linkedin_collector import collect_linkedin_profile
from backend.collectors.url_validator import validate_profile_url

# platform -> collector(identifier, profile_url) -> {"status", "data", "errors"}
# Statuses: success | unavailable | authentication_required | error
COLLECTORS = {
    "github": collect_github_profile,
    "reddit": collect_reddit_profile,
    "x": collect_x_profile,
    "instagram": collect_instagram_profile,
    "linkedin": collect_linkedin_profile,
}
VALID_STATUSES = {"success", "unavailable", "authentication_required", "error"}
MAX_PROFILES = 10


def _result(platform, identifier, profile_url, status, data, errors):
    return {"platform": platform, "identifier": identifier, "profile_url": profile_url,
            "status": status, "data": data, "errors": errors}


def collect_profile(validation):
    """Collect one validated profile. Never raises."""
    platform = validation["platform"]
    profile_url = validation["profile_url"]
    identifier = validation["identifier"]

    collector = COLLECTORS.get(platform)
    if collector is None:
        return _result(platform, identifier, profile_url, "unavailable", {},
                       ["Automated collection is unavailable for this platform."])
    if not identifier:
        return _result(platform, None, profile_url, "error", {},
                       [f"A {platform} profile identifier could not be extracted from this URL."])
    try:
        result = collector(identifier, profile_url)
        status = result.get("status")
        if status not in VALID_STATUSES:
            status = "error"
        return _result(platform, identifier, profile_url, status, result.get("data") or {},
                       result.get("errors") or [])
    except Exception as error:  # one broken collector must not take down the investigation
        return _result(platform, identifier, profile_url, "error", {}, [f"Collector crashed: {error}"])


def _process(profile_url):
    validation = validate_profile_url(profile_url)
    if not validation["valid"]:
        return {"platform": "unknown", "identifier": None, "profile_url": profile_url, "status": "error",
                "data": {}, "errors": [validation["error"]]}
    return collect_profile(validation)


def collect_profiles(profile_urls):
    """Collect many URLs in parallel, preserving input order. Duplicate URLs are skipped.
    Returns (results, duplicates_skipped)."""
    unique, seen = [], set()
    for url in profile_urls:
        key = url.strip().lower().rstrip("/") if isinstance(url, str) else repr(url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(url)
    with ThreadPoolExecutor(max_workers=min(5, max(1, len(unique)))) as pool:
        results = list(pool.map(_process, unique))
    return results, len(profile_urls) - len(unique)
