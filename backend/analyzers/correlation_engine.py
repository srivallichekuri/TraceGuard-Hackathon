def normalize(value):
    """Normalize values before comparison."""
    if not value:
        return ""

    return str(value).strip().lower()


def correlate_profiles(profiles):
    """
    Identify exact and contextual relationships
    between publicly available profile information.
    """

    correlations = []
    seen = set()

    exact_fields = ["email", "phone", "username"]
    contextual_fields = ["name", "location"]

    for i in range(len(profiles)):
        for j in range(i + 1, len(profiles)):

            first = profiles[i]
            second = profiles[j]

            platform_a = first.get("platform", "unknown")
            platform_b = second.get("platform", "unknown")

            # Avoid comparing a profile with itself.
            if platform_a == platform_b:
                continue

            # Exact matching
            for field in exact_fields:

                value_a = normalize(first.get(field))
                value_b = normalize(second.get(field))

                if value_a and value_a == value_b:

                    key = (field, value_a, platform_a, platform_b)

                    if key in seen:
                        continue

                    seen.add(key)

                    confidence = {
                        "email": 0.99,
                        "phone": 0.99,
                        "username": 0.85
                    }[field]

                    correlations.append({
                        "type": "EXACT_MATCH",
                        "field": field,
                        "description": f"Matching {field} found across platforms.",
                        "platforms": [platform_a, platform_b],
                        "confidence": confidence,
                        "evidence": f"Matching {field} detected.",
                        "implication": (
                            "These profiles may be associated "
                            "with the same digital identity."
                        )
                    })

            # Contextual matching
            for field in contextual_fields:

                value_a = normalize(first.get(field))
                value_b = normalize(second.get(field))

                if not value_a or not value_b:
                    continue

                if value_a == value_b:
                    confidence = 0.75
                elif (
                    field == "name"
                    and len(value_a) >= 4
                    and len(value_b) >= 4
                    and (
                        value_a in value_b
                        or value_b in value_a
                    )
                ):
                    confidence = 0.55
                else:
                    continue

                key = (field, value_a, value_b, platform_a, platform_b)

                if key in seen:
                    continue

                seen.add(key)

                correlations.append({
                    "type": "CONTEXTUAL_MATCH",
                    "field": field,
                    "description": f"Similar {field} information found across platforms.",
                    "platforms": [platform_a, platform_b],
                    "confidence": confidence,
                    "evidence": f"Similar {field} information detected.",
                    "implication": (
                        "This similarity may indicate a relationship "
                        "between the profiles, but does not establish identity."
                    )
                })

    return correlations
