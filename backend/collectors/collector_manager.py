from backend.collectors.github_collector import collect_github_profile


def collect_profile(validation):
    platform = validation["platform"]
    profile_url = validation["profile_url"]
    identifier = validation["identifier"]

    if platform != "github":
        return {
            "platform": platform,
            "identifier": identifier,
            "profile_url": profile_url,
            "status": "unavailable",
            "data": {},
            "errors": [
                "Automated collection is unavailable for this platform."
            ]
        }

    if not identifier:
        return {
            "platform": "github",
            "profile_url": profile_url,
            "status": "error",
            "data": {},
            "errors": ["A GitHub username could not be extracted."]
        }

    result = collect_github_profile(
        username=identifier,
        profile_url=profile_url
    )

    return {
        "platform": "github",
        "identifier": identifier,
        "profile_url": profile_url,
        "status": result["status"],
        "data": result["data"],
        "errors": result["errors"]
    }