"""TraceGuard analysis engine: turns collected profile data into an exposure
score, evidence-backed findings, cross-platform correlations, attack
scenarios and a prioritised fix list. Pure functions, no network."""
import re

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){9,11}(?!\d)")
SENSITIVE_REPO_WORDS = (
    "password", "passwd", "secret", "credential", "token", "apikey", "api-key",
    ".env", "id_rsa", "aws", "dump", "backup", "passport", "aadhaar", "private-key",
)
EDU_HINTS = (".edu", ".ac.in", ".edu.in", ".ac.uk")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _mask(email):
    user, _, domain = email.partition("@")
    return f"{user[:2]}***@{domain}"


def _finding(fid, severity, title, platform, evidence, why, points, fix):
    return {"id": fid, "severity": severity, "title": title, "platform": platform,
            "evidence": evidence, "why_it_matters": why, "points": points, "fix": fix}


def _github_findings(d):
    out = []
    texts = [d.get("bio") or "", d.get("website") or ""]
    texts += [r.get("description") or "" for r in d.get("repositories", [])]
    blob = " ".join(texts)

    if d.get("public_email"):
        out.append(_finding("public_email", "high", "Email address shown on profile", "github",
                            d["public_email"],
                            "Anyone can scrape it for phishing, spam and breach look-ups.", 15,
                            "GitHub > Settings > Public profile > set Public email to 'Don't show'."))

    hidden = [e for e in d.get("commit_emails", []) if e["email"] != (d.get("public_email") or "").lower()]
    if hidden:
        evidence = ", ".join(f'{_mask(e["email"])} (repo {e["repo"]})' for e in hidden[:3])
        out.append(_finding("commit_email_leak", "critical",
                            "Real email leaked inside commit history", "github", evidence,
                            "Hiding your profile email doesn't help: git embeds your address in every public commit, "
                            "and it can be harvested from the events API.", 25,
                            "Enable 'Keep my email addresses private' + 'Block command line pushes that expose my email', "
                            "then set git config user.email to your noreply address."))

    if d.get("location"):
        out.append(_finding("location", "medium", "Physical location disclosed", "github", d["location"],
                            "Narrows targeting to a city; combined with employer/college it identifies you.", 8,
                            "Generalise to country/region or clear the field."))
    if d.get("company"):
        out.append(_finding("employer", "medium", "Employer / organisation disclosed", "github", d["company"],
                            "Gives attackers a believable pretext (fake HR / recruiter / IT messages).", 8,
                            "Remove the company field or use a generic value."))
    if d.get("name"):
        out.append(_finding("real_name", "low", "Real name linked to handle", "github", d["name"],
                            "Lets the handle be pivoted to LinkedIn, leaked databases and people-search sites.", 5,
                            "Use a display name or initials if anonymity matters."))

    phones = [m.strip() for m in PHONE_RE.findall(blob) if len(re.sub(r"\D", "", m)) >= 10]
    if phones:
        out.append(_finding("phone", "critical", "Phone number found in public text", "github", phones[0],
                            "Enables SIM-swap pretexts, WhatsApp/SMS phishing and OTP fraud.", 20,
                            "Remove the number from bio / READMEs / descriptions."))

    stray = {e.lower() for e in EMAIL_RE.findall(blob)} - {(d.get("public_email") or "").lower()}
    if stray:
        out.append(_finding("email_in_text", "high", "Email address embedded in bio or repo text", "github",
                            _mask(sorted(stray)[0]), "Text emails are scraped just like profile emails.", 12,
                            "Remove or obfuscate the address."))

    risky = [r["name"] for r in d.get("repositories", [])
             if any(w in (r["name"] or "").lower() for w in SENSITIVE_REPO_WORDS)]
    if risky:
        out.append(_finding("sensitive_repos", "high", "Repository names suggest secrets or personal documents",
                            "github", ", ".join(risky[:4]),
                            "Public repos with names like these are prime targets for secret scanners.", 12,
                            "Make them private, rotate any credentials ever committed, purge history."))

    domains = [e["email"].split("@")[1] for e in d.get("commit_emails", [])]
    if d.get("public_email"):
        domains.append(d["public_email"].split("@")[1])
    edu = sorted({x for x in domains if any(x.endswith(h) for h in EDU_HINTS)})
    if edu:
        out.append(_finding("institution_email", "medium", "Email domain reveals your institution", "github",
                            ", ".join(edu), "Confirms where you study/work and enables campus-targeted phishing.", 6,
                            "Use a personal or noreply address for public work."))
    return out


def _correlations(results, handle_map):
    cors = []
    for gh in (r for r in results if r["platform"] == "github" and r["status"] == "success"):
        d = gh["data"]
        tw = d.get("twitter_username")
        if tw:
            cors.append({"type": "declared_link", "from": "github", "to": "x",
                         "detail": f"GitHub profile declares X handle @{tw}", "confidence": 0.99})
        site = d.get("website") or ""
        for plat, host in (("linkedin", "linkedin.com"), ("instagram", "instagram.com"), ("x", "twitter.com")):
            if host in site:
                cors.append({"type": "declared_link", "from": "github", "to": plat,
                             "detail": f"Website field links to {plat}", "confidence": 0.99})
        for e in d.get("commit_emails", []):
            if d.get("public_email") and e["email"] == d["public_email"].lower():
                cors.append({"type": "identity_match", "from": "commit history", "to": "profile email",
                             "detail": "Commit email matches the public email", "confidence": 0.95})
    names = {}
    for plat, h in handle_map.items():
        names.setdefault(h.lower(), []).append(plat)
    for h, plats in names.items():
        if len(plats) > 1:
            cors.append({"type": "username_reuse", "from": plats[0], "to": ", ".join(plats[1:]),
                         "detail": f"Same handle '{h}' reused on {', '.join(plats)}", "confidence": 0.8})
    return cors


SCENARIOS = {
    "commit_email_leak": ("Targeted spear-phishing via harvested email", "high",
                          "An attacker scrapes your commit email in seconds, then sends a fake 'GitHub security alert' "
                          "or recruiter email referencing your real repos so it looks legitimate."),
    "public_email": ("Credential stuffing & breach look-up", "medium",
                     "Your email is checked against breach dumps; reused passwords unlock other accounts."),
    "phone": ("SIM-swap / OTP fraud", "high",
              "With your number, name and city an attacker can impersonate you to a telecom provider."),
    "employer": ("Pretext attack posing as your employer or college", "medium",
                 "A fake HR/IT message mentions your real organisation and projects to harvest credentials."),
    "sensitive_repos": ("Secret scraping from public repositories", "high",
                        "Bots continuously scan public repos for keys and tokens; leaked secrets are abused within minutes."),
    "username_reuse": ("Cross-platform profiling", "medium",
                       "One handle links all accounts, building a complete picture of habits, location and contacts."),
    "location": ("Physical-world targeting", "low",
                 "City + institution + photos can be combined to infer routines and whereabouts."),
}


def _scenarios(findings, cors):
    ids = {f["id"] for f in findings}
    if any(c["type"] == "username_reuse" for c in cors):
        ids.add("username_reuse")
    out = [{"title": t, "likelihood": l, "narrative": n, "enabled_by": k}
           for k, (t, l, n) in SCENARIOS.items() if k in ids]
    if {"commit_email_leak", "location", "employer"} <= ids or {"public_email", "location", "employer"} <= ids:
        out.insert(0, {"title": "Full identity dossier / doxxing", "likelihood": "high",
                       "narrative": "Email + location + employer together are enough to find you on any people-search "
                                    "or breach database and build a complete dossier.",
                       "enabled_by": "combination"})
    return out


def analyze(results):
    findings, handle_map = [], {}
    for r in results:
        if r["status"] != "success":
            continue
        d = r["data"]
        if r["platform"] == "github":
            findings += _github_findings(d)
            handle_map["github"] = d.get("username") or ""
    for r in results:  # handles from URLs we cannot collect from
        ident = r.get("identifier")
        if ident and r["platform"] not in handle_map:
            handle_map[r["platform"]] = ident

    cors = _correlations(results, handle_map)
    if any(c["type"] == "username_reuse" for c in cors):
        findings.append(_finding("username_reuse", "medium", "Same username reused across platforms",
                                 "multiple", next(c["detail"] for c in cors if c["type"] == "username_reuse"),
                                 "Makes it trivial to link all of your accounts.", 10,
                                 "Use distinct handles for public vs. personal accounts."))
    if any(c["type"] == "declared_link" for c in cors):
        findings.append(_finding("linked_accounts", "low", "Profiles explicitly link to each other", "multiple",
                                 "; ".join(c["detail"] for c in cors if c["type"] == "declared_link"),
                                 "Declared links give attackers verified identity connections.", 5,
                                 "Remove cross-links you don't need."))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["points"]))
    # Diminishing returns so the score stays meaningful: 100 * (1 - e^(-x/45))
    raw = sum(f["points"] for f in findings)
    score = round(100 * (1 - 2.718281828 ** (-raw / 45))) if raw else 0
    if not any(r["status"] == "success" for r in results):
        level = "unknown"
    else:
        level = "low" if score < 25 else "moderate" if score < 50 else "high" if score < 75 else "critical"

    recs = [{"priority": i + 1, "action": f["fix"], "fixes": f["title"],
             "score_reduction": round(score * f["points"] / raw) if raw else 0}
            for i, f in enumerate(sorted(findings, key=lambda f: -f["points"]))]
    after = max(0, score - sum(r["score_reduction"] for r in recs[:3]))
    return {"exposure_score": score, "risk_level": level, "findings": findings,
            "correlations": cors, "attack_scenarios": _scenarios(findings, cors),
            "recommendations": recs, "score_after_top3_fixes": after}
