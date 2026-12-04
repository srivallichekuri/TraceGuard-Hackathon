"""X (Twitter) collector. The X API v2 requires a paid bearer token for user
lookups; without X_BEARER_TOKEN this returns authentication_required rather
than scraping."""
import os

import requests

from backend.patterns import extract_emails, extract_phones, extract_urls

API = "https://api.twitter.com/2/users/by/username/{}"
FIELDS = "created_at,description,location,url,verified,protected,public_metrics,entities"


def collect_x_profile(username, profile_url):
    token = os.getenv("X_BEARER_TOKEN")
    if not token:
        return {"status": "authentication_required", "data": {},
                "errors": ["X API access requires a paid developer bearer token. Set X_BEARER_TOKEN to enable collection."]}
    try:
        r = requests.get(API.format(username), params={"user.fields": FIELDS},
                         headers={"Authorization": f"Bearer {token}", "User-Agent": "TraceGuard"}, timeout=10)
        if r.status_code in (401, 403):
            return {"status": "authentication_required", "data": {},
                    "errors": ["X rejected the token or the API tier does not allow user lookups."]}
        if r.status_code == 402:
            return {"status": "unavailable", "data": {}, "errors": ["X API credits are exhausted."]}
        if r.status_code == 429:
            return {"status": "error", "data": {}, "errors": ["X API rate limit hit"]}
        r.raise_for_status()
        body = r.json()
        if "data" not in body:
            detail = (body.get("errors") or [{}])[0].get("detail", "X user not found")
            return {"status": "error", "data": {}, "errors": [detail]}
        u = body["data"]
        urls = [x.get("expanded_url") for x in ((u.get("entities") or {}).get("url") or {}).get("urls", [])
                if x.get("expanded_url")]
        desc = u.get("description") or ""
        metrics = u.get("public_metrics") or {}
        data = {
            "username": u.get("username"), "display_name": u.get("name"), "bio": desc or None,
            "location": u.get("location") or None, "website": urls[0] if urls else None,
            "created_at": u.get("created_at"), "verified": u.get("verified"), "protected": u.get("protected"),
            "followers": metrics.get("followers_count"), "following": metrics.get("following_count"),
            "tweet_count": metrics.get("tweet_count"), "profile_url": profile_url,
            "emails_found": extract_emails(desc), "phones_found": extract_phones(desc),
            "links_found": sorted(set(urls + extract_urls(desc)))[:15],
        }
        return {"status": "success", "data": data, "errors": []}
    except (requests.RequestException, ValueError) as error:
        return {"status": "error", "data": {}, "errors": [f"X request failed: {error}"]}
