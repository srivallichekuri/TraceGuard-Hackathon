"""AI narrative layer (Gemini). It only *explains* the deterministic analysis:
it receives redacted structured evidence, never raw secrets, and cannot change
the score. Without GEMINI_API_KEY (or on any failure) a deterministic report
with the same shape is returned."""
import json
import os

import requests

ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
DISCLAIMER = ("Generated from public data only. Pattern matches are potential exposures, not confirmed leaks; scenarios are "
              "hypothetical and do not indicate that any account is compromised.")

SYSTEM_PROMPT = """You are the reporting layer of TraceGuard, a defensive digital-footprint tool.
You receive structured, already-redacted evidence from a multi-platform investigation.
Rules:
- Use ONLY the supplied evidence. Never invent findings, platforms, people or data.
- Never claim a credential is valid, an account is compromised, or an attack has happened. Pattern matches are "potential".
- Do not claim two profiles belong to the same person unless the correlation confidence is high; for medium say "may", for low say weak similarity only.
- Clearly separate observed evidence, inferred relationships, and hypothetical scenarios.
- Do not output or alter any score; the score is deterministic.
Return JSON with keys: summary (string), important_findings (array of strings), cross_platform_exposure (array of strings),
hypothetical_attack_scenarios (array of strings, each starting with 'Hypothetically,'), recommendations (array of strings, prioritised)."""


def build_evidence(report):
    """Compact, redacted evidence packet. Findings already contain masked values only."""
    return {
        "platform_statuses": [{"platform": r["platform"], "status": r["status"]} for r in report["profile_results"]],
        "exposure_score": report["exposure_score"], "risk_level": report["risk_level"],
        "findings": [{k: f[k] for k in ("category", "severity", "confidence", "title", "platforms", "evidence")}
                     for f in report["findings"]],
        "correlations": [{"platforms": c["platforms"], "confidence": c["confidence"], "indicators": [i["detail"] for i in c["indicators"]]}
                         for c in report["correlations"]],
        "exposure_chains": [{"title": c["title"], "observed": c["observed"], "inferred": c["inferred"]}
                            for c in report["exposure_chains"]],
        "recommendations": [r["action"] for r in report["recommendations"][:8]],
    }


def deterministic_report(report):
    f = report["findings"]
    crit = [x for x in f if x["severity"] in ("critical", "high")]
    scanned = [r["platform"] for r in report["profile_results"] if r["status"] == "success"]
    skipped = [r["platform"] for r in report["profile_results"] if r["status"] != "success"]
    summary = (f"Scanned {len(scanned)} platform(s) ({', '.join(scanned) or 'none'})"
               + (f"; {len(skipped)} could not be collected ({', '.join(skipped)})" if skipped else "")
               + f". {len(f)} potential exposure(s) found, {len(crit)} of high or critical severity. "
               f"Exposure score {report['exposure_score']}/100 ({report['risk_level']} risk).")
    return {
        "source": "deterministic", "summary": summary,
        "important_findings": [f"[{x['severity'].upper()}] {x['title']} - {x['evidence']}" for x in (crit or f)[:6]],
        "cross_platform_exposure": [f"{c['statement']} ({' <-> '.join(c['platforms'])}, {c['confidence'].upper()})"
                                    for c in report["correlations"]]
        + [f"{c['title']}: {c['hypothetical']}" for c in report["exposure_chains"]],
        "hypothetical_attack_scenarios": ["Hypothetically, " + s["narrative"][0].lower() + s["narrative"][1:]
                                          for s in report["attack_scenarios"][:5]],
        "recommendations": [r["action"] for r in report["recommendations"][:6]],
        "disclaimer": DISCLAIMER,
    }


def _as_str_list(v):
    return [str(x)[:400] for x in v][:10] if isinstance(v, list) else []


def generate_ai_report(report):
    base = deterministic_report(report)
    key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    if not key:
        base["note"] = "Set GEMINI_API_KEY to enable the Gemini narrative."
        return base
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    try:
        r = requests.post(
            ENDPOINT.format(model=model), headers={"x-goog-api-key": key, "Content-Type": "application/json"},
            json={"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                  "contents": [{"role": "user", "parts": [{"text": json.dumps(build_evidence(report))}]}],
                  "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2}},
            timeout=25)
        r.raise_for_status()
        out = json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])
        if not isinstance(out, dict) or not isinstance(out.get("summary"), str):
            raise ValueError("unexpected response shape")
        return {"source": "gemini", "model": model, "summary": out["summary"][:1200],
                "important_findings": _as_str_list(out.get("important_findings")),
                "cross_platform_exposure": _as_str_list(out.get("cross_platform_exposure")),
                "hypothetical_attack_scenarios": _as_str_list(out.get("hypothetical_attack_scenarios")),
                "recommendations": _as_str_list(out.get("recommendations")), "disclaimer": DISCLAIMER}
    except (requests.RequestException, ValueError, KeyError, IndexError, TypeError) as error:
        base["note"] = f"Gemini unavailable ({type(error).__name__}); showing deterministic report."
        return base
