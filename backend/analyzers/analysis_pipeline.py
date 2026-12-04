from backend.analyzers.profile_normalizer import normalize_profiles
from backend.analyzers.exposure_detector import analyze_exposures
from backend.analyzers.correlation_engine import correlate_profiles

from backend.risk_engine.scoring import calculate_exposure_score
from backend.risk_engine.risk_classifier import classify_risk

from backend.ai.ai_analyzer import generate_ai_analysis


def run_analysis_pipeline(profile_results):

    # Validate collector output.
    if not isinstance(profile_results, list):
        raise ValueError("Profile results must be a list.")

    # STEP 1: Normalize collector results.
    normalized_profiles = normalize_profiles(profile_results)
        # Handle cases where all profile collections fail.
    if not normalized_profiles:
        return {
            "success": True,

            "scan_summary": {
                "total_profiles": len(profile_results),
                "successful_scans": 0,
                "failed_scans": len(profile_results)
            },

            "profile_results": profile_results,

            "exposure_score": None,
            "risk_level": "UNAVAILABLE",

            "findings": [],
            "correlations": [],

            "summary": "No profiles could be successfully scanned. Risk assessment is unavailable.",

            "attack_scenarios": [],
            "recommendations": [],

            "ai_status": "skipped"
        }
    # STEP 2: Detect exposures.
    findings = analyze_exposures(normalized_profiles)

    # STEP 3: Correlate profiles across platforms.
    correlations = correlate_profiles(normalized_profiles)

    # STEP 4: Calculate deterministic exposure score.
    exposure_score = calculate_exposure_score(
        findings,
        correlations
    )

    # STEP 5: Classify risk.
    risk_level = classify_risk(exposure_score)

    # STEP 6: Generate AI analysis.
    ai_analysis = generate_ai_analysis(
        findings,
        correlations,
        exposure_score,
        risk_level
    )

    # Calculate collection statistics.
    successful_scans = len(normalized_profiles)
    total_profiles = len(profile_results)

    failed_scans = total_profiles - successful_scans

    # STEP 7: Construct final analysis response.
    return {
        "success": True,

        "scan_summary": {
            "total_profiles": total_profiles,
            "successful_scans": successful_scans,
            "failed_scans": failed_scans
        },

        "profile_results": profile_results,

        "exposure_score": exposure_score,

        "risk_level": risk_level,

        "findings": findings,

        "correlations": correlations,

        "summary": ai_analysis.get(
            "summary",
            "AI summary unavailable."
        ),

        "attack_scenarios": ai_analysis.get(
            "attack_scenarios",
            []
        ),

        "recommendations": ai_analysis.get(
            "recommendations",
            []
        ),

        "ai_status": ai_analysis.get(
            "ai_status",
            "fallback"
        )
    }