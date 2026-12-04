"""Reddit collector.

Access paths (no restriction bypassing):
  * With REDDIT_CLIENT_ID + REDDIT_CLIENT_SECRET: official OAuth (app-only) API.
  * Without: Reddit's public .json endpoints. Reddit often blocks these for
    unauthenticated clients; that is reported as authentication_required.
"""
import os
import time
from datetime import datetime, timezone

import requests

from backend.patterns import extract_emails, extract_phones, extract_self_disclosures, extract_urls, scan_secrets

PUBLIC_BASE = "https://www.reddit.com"
OAUTH_BASE = "https://oauth.reddit.com"
USER_AGENT = os.getenv("REDDIT_USER_AGENT", "python:traceguard:1.0 (public footprint self-audit tool)")
_token = {"value": None, "expires": 0}


def _oauth_token():
    cid, secret = os.getenv("REDDIT_CLIENT_ID"), os.getenv("REDDIT_CLIENT_SECRET")
    if not (cid and secret):
        return None
    if _token["value"] and _token["expires"] > time.time() + 30:
        return _token["value"]
    r = requests.post(f"{PUBLIC_BASE}/api/v1/access_token", auth=(cid, secret),
                      data={"grant_type": "client_credentials"},
                      headers={"User-Agent": USER_AGENT}, timeout=10)
    r.raise_for_status()
    body = r.json()
    _token.update(value=body["access_token"], expires=time.time() + int(body.get("expires_in", 3600)))
    return _token["value"]


def _get(path, params=None):
    token = _oauth_token()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"bearer {token}"
        return requests.get(f"{OAUTH_BASE}{path}", headers=headers, params=params, timeout=10), True
    return requests.get(f"{PUBLIC_BASE}{path}.json", headers=headers, params=params, timeout=10), False


def collect_reddit_profile(username, profile_url):
    def fail(status, msg):
        return {"status": status, "data": {}, "errors": [msg]}

    try:
        r, authed = _get(f"/user/{username}/about")
        if r.status_code == 404:
            return fail("error", "Reddit user not found")
        if r.status_code in (401, 403):
            return fail("authentication_required",
                        "Reddit refused unauthenticated access. Set REDDIT_CLIENT_ID and REDDIT_CLIENT_SECRET "
                        "(free script/app credentials at reddit.com/prefs/apps).")
        if r.status_code == 429:
            return fail("error", f"Reddit rate limit hit (retry after {r.headers.get('Retry-After', '?')}s)")
        r.raise_for_status()
        about = (r.json() or {}).get("data") or {}
        if about.get("is_suspended"):
            return fail("error", "Reddit account is suspended; no public data available")

        sub = about.get("subreddit") or {}
        created = about.get("created_utc")
        created_dt = datetime.fromtimestamp(created, tz=timezone.utc) if created else None
        description = sub.get("public_description") or ""

        texts, subreddit_counts, notes = [], {}, []
        for kind in ("comments", "submitted"):
            try:
                rr, _ = _get(f"/user/{username}/{kind}", {"limit": 100})
                if rr.status_code != 200:
                    notes.append(f"{kind} unavailable (HTTP {rr.status_code})")
                    continue
                for child in ((rr.json() or {}).get("data") or {}).get("children", []):
                    d = child.get("data") or {}
                    texts.append(" ".join(filter(None, [d.get("body"), d.get("title"), d.get("selftext")])))
                    if d.get("subreddit"):
                        subreddit_counts[d["subreddit"]] = subreddit_counts.get(d["subreddit"], 0) + 1
            except (requests.RequestException, ValueError):
                notes.append(f"{kind} could not be fetched")

        corpus = "\n".join(texts + [description])
        data = {
            "username": about.get("name") or username,
            "display_name": sub.get("title") or None,
            "bio": description or None,
            "created_at": created_dt.isoformat() if created_dt else None,
            "account_age_days": (datetime.now(timezone.utc) - created_dt).days if created_dt else None,
            "link_karma": about.get("link_karma"),
            "comment_karma": about.get("comment_karma"),
            "is_employee": about.get("is_employee"),
            "profile_url": profile_url,
            "collection_mode": "oauth" if authed else "public_json",
            "activity_sample_size": len(texts),
            "top_subreddits": sorted(({"name": k, "count": v} for k, v in subreddit_counts.items()),
                                     key=lambda x: -x["count"])[:8],
            "emails_found": extract_emails(corpus),
            "phones_found": extract_phones(corpus),
            "links_found": extract_urls(corpus)[:15],
            "self_disclosures": extract_self_disclosures(corpus),
            "secret_hits": scan_secrets(corpus),
            "notes": notes,
        }
        return {"status": "success", "data": data, "errors": notes}

    except (requests.RequestException, ValueError, KeyError) as error:
        return fail("error", f"Reddit request failed: {error}")
