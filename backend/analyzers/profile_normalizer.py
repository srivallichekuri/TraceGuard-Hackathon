FIELD_ALIASES = {
    "public_email": "email",
    "login": "username",
    "user_name": "username",
    "display_name": "name"
}


def normalize_profiles(profile_results):
    normalized_profiles = []

    for profile in profile_results:

        if not isinstance(profile, dict):
            continue

        # Ignore unsuccessful collections.
        if profile.get("status") != "success":
            continue

        platform = profile.get("platform", "unknown")
        data = profile.get("data", {})

        if not isinstance(data, dict):
            continue

        normalized_data = {}

        for key, value in data.items():

            normalized_key = FIELD_ALIASES.get(key, key)

            if value is not None:
                normalized_data[normalized_key] = value

        normalized_profiles.append({
            "platform": platform,
            "data": normalized_data,
            "email": normalized_data.get("email"),
            "phone": normalized_data.get("phone"),
            "username": normalized_data.get("username"),
            "name": normalized_data.get("name"),
            "location": normalized_data.get("location")
        })

    return normalized_profiles