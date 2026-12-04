def classify_risk(score):
    """
    Classify digital exposure based on score.
    """

    if not isinstance(score, (int, float)):
        raise ValueError("Score must be numeric.")

    if not 0 <= score <= 100:
        raise ValueError("Score must be between 0 and 100.")

    if score <= 20:
        return "LOW"

    elif score <= 40:
        return "MODERATE"

    elif score <= 60:
        return "ELEVATED"

    elif score <= 80:
        return "HIGH"

    else:
        return "CRITICAL"
