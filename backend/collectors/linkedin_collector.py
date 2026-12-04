"""LinkedIn: its API needs member OAuth consent or partner approval, and public
profile pages cannot be fetched without sign-in. Nothing is collected."""


def collect_linkedin_profile(username, profile_url):
    return {"status": "unavailable", "data": {},
            "errors": ["LinkedIn does not allow automated profile retrieval without partner approval or the "
                       "member's own OAuth consent. Only the handle from the URL was recorded."]}
