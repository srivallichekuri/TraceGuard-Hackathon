"""Instagram: Meta's Graph API only exposes accounts that authorise your app
(business/creator). There is no sanctioned way to read an arbitrary public
profile, and scraping violates Instagram's terms, so nothing is collected."""


def collect_instagram_profile(username, profile_url):
    return {"status": "unavailable", "data": {},
            "errors": ["Instagram has no public API for arbitrary profiles (Graph API needs the account owner's "
                       "authorisation). Only the handle from the URL was recorded; nothing was collected."]}
