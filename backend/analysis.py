"""TraceGuard analysis engine (deterministic and explainable).

Pipeline: collected profiles -> normalised facts -> findings (de-duplicated)
-> confidence-based cross-platform correlations -> exposure chains -> score.

Evidence vocabulary used throughout the report:
  observed     - read directly from a public profile
  inferred     - a relationship derived from observed data (carries a confidence)
  hypothetical - what an attacker *could* do; never evidence of compromise
"""
import math
import re
from difflib import SequenceMatcher

from backend.collectors.url_validator import validate_profile_url
from backend.patterns import (extract_emails, extract_phones, extract_self_disclosures, extract_urls,
                              host_of, mask_email, scan_secrets)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CONF_WEIGHT = {"high": 1.0, "medium": 0.7, "low": 0.4}
CORR_BONUS = {"high": 8, "medium": 4, "low": 1}
CATEGORIES = {
    "contact_info": "Contact information",
    "credentials": "Potential credential exposure",
    "repository_security": "Repository security",
    "identity": "Identity indicators",
    "personal_info": "Personal information",
    "account_linkage": "Account linkage",
}
SOCIAL_HOSTS = ("github.com", "linkedin.com", "instagram.com", "x.com", "twitter.com", "reddit.com", "facebook.com",
                "youtube.com", "t.me", "linktr.ee")
EDU_HINTS = (".edu", ".ac.in", ".edu.in", ".ac.uk")
SENSITIVE_REPO_WORDS = ("password", "passwd", "secret", "credential", "token", "apikey", "api-key", ".env", "id_rsa",
                        "aws", "dump", "backup", "passport", "aadhaar", "private-key")
FILE_KIND = {  # kind -> (title, severity, points, fix)
    "env_file": ("Committed .env file", "high", 12,
                 "Remove the .env file from the repo and its history, add it to .gitignore, and rotate every value it held."),
    "private_key": ("Private key file committed", "critical", 20,
                    "Delete the key from the repo and history and generate a new key pair; treat the old one as exposed."),
    "credentials_file": ("Credentials file committed", "high", 12,
                         "Remove the file from history and rotate the credentials it contains."),
    "database_dump": ("Database dump / backup file committed", "medium", 8,
                      "Remove the dump from the repo and history; it may contain personal data."),
}


# ---------------------------------------------------------------- findings --
def _finding(fid, category, severity, confidence, title, platforms, evidence, why, points, fix, key=None):
    return {"id": fid, "category": category, "severity": severity, "confidence": confidence,
            "evidence_type": "observed", "title": title, "platforms": sorted(set(platforms)),
            "platform": ", ".join(sorted(set(platforms))), "evidence": evidence, "why_it_matters": why,
            "points": points, "fix": fix, "_key": (fid, (key or evidence).lower())}


class Findings:
    """Collects findings and merges duplicates (same id + same subject) across platforms."""

    def __init__(self):
        self._by_key = {}

    def add(self, f):
        existing = self._by_key.get(f["_key"])
        if not existing:
            self._by_key[f["_key"]] = f
            return
        existing["platforms"] = sorted(set(existing["platforms"]) | set(f["platforms"]))
        existing["platform"] = ", ".join(existing["platforms"])
        if SEVERITY_ORDER[f["severity"]] < SEVERITY_ORDER[existing["severity"]]:
            existing["severity"] = f["severity"]
        existing["evidence"] += f" (also seen on {', '.join(f['platforms'])})" \
            if not set(f["platforms"]) <= set(existing["platforms"]) else ""

    def all(self):
        out = []
        for f in self._by_key.values():
            f = {k: v for k, v in f.items() if k != "_key"}
            out.append(f)
        return out


def _text_findings(F, platform, text, public_email=None):
    for email in extract_emails(text):
        if email != (public_email or "").lower():
            F.add(_finding("email_in_text", "contact_info", "high", "high", "Email address in public text", [platform],
                           mask_email(email), "Emails in bios and posts are scraped just like profile emails.", 12,
                           "Remove or obfuscate the address.", key=email))
    for phone in extract_phones(text):
        F.add(_finding("phone", "contact_info", "critical", "medium", "Possible phone number in public text", [platform],
                       phone, "Could enable SIM-swap pretexts and WhatsApp/SMS phishing.", 20,
                       "Remove the number from public bios and posts.", key=re.sub(r"\D", "", phone)[-10:]))
    for hit in scan_secrets(text):
        F.add(_secret_finding(platform, "public text", hit))


def _secret_finding(platform, where, hit):
    sev = hit["severity"]
    pts = {"critical": 25, "high": 20, "medium": 10}[sev]
    return _finding("potential_" + hit["type"], "credentials", sev, hit["confidence"],
                    f"Potential exposure: {hit['label']}", [platform],
                    f"{hit['preview']} in {where}, line {hit['line']} (pattern match, not validated)",
                    "Pattern matches are not proof of a live credential, but anything that looks like a secret in "
                    "public should be treated as exposed until checked.", pts,
                    "Verify and, if real, revoke/rotate it immediately; then remove it from the repo history.",
                    key=f"{hit['type']}|{where}|{hit['line']}")


def _github_findings(F, d):
    pe = (d.get("public_email") or "").lower()
    if pe:
        F.add(_finding("public_email", "contact_info", "high", "high", "Email address shown on profile", ["github"],
                       mask_email(pe), "Anyone can scrape it for phishing, spam and breach look-ups.", 15,
                       "GitHub > Settings > Public profile > Public email: Don't show.", key=pe))
    for e in d.get("commit_emails", []):
        if e["email"] != pe:
            F.add(_finding("commit_email_leak", "contact_info", "critical", "high",
                           "Real email leaked inside commit history", ["github"],
                           f'{mask_email(e["email"])} (repo {e["repo"]})',
                           "Hiding the profile email doesn't help: git embeds the address in public commits.", 25,
                           "Enable 'Keep my email addresses private' and 'Block command line pushes that expose my "
                           "email', then set git config user.email to your noreply address.", key=e["email"]))
    if d.get("location"):
        F.add(_finding("location", "identity", "medium", "high", "Physical location disclosed", ["github"], d["location"],
                       "Narrows targeting to a place; combined with employer/college it identifies you.", 8,
                       "Generalise or clear the location field."))
    if d.get("company"):
        F.add(_finding("employer", "identity", "medium", "high", "Employer / organisation disclosed", ["github"],
                       d["company"], "Gives attackers a believable pretext (fake HR / recruiter / IT messages).", 8,
                       "Remove the company field or use a generic value."))
    if d.get("name"):
        F.add(_finding("real_name", "identity", "low", "high", "Real name linked to handle", ["github"], d["name"],
                       "Lets the handle be pivoted to other sites and people-search databases.", 5,
                       "Use a display name or initials if anonymity matters."))
    _text_findings(F, "github", " ".join([d.get("bio") or "", d.get("website") or ""]
                                         + [r.get("description") or "" for r in d.get("repositories", [])]), pe)

    risky = [r["name"] for r in d.get("repositories", [])
             if any(w in (r["name"] or "").lower() for w in SENSITIVE_REPO_WORDS)]
    if risky:
        F.add(_finding("sensitive_repo_names", "repository_security", "medium", "medium",
                       "Repository names suggest secrets or personal documents", ["github"], ", ".join(risky[:4]),
                       "Names like these attract secret scanners and manual snooping.", 8,
                       "Make them private or rename them; check that they hold no credentials."))
    rs = d.get("repo_security") or {}
    for sf in rs.get("sensitive_files", []):
        title, sev, pts, fix = FILE_KIND[sf["kind"]]
        F.add(_finding("sensitive_file_" + sf["kind"], "repository_security", sev, "medium", title, ["github"],
                       f'{sf["repo"]}/{sf["path"]}', "Files like this commonly contain secrets or personal data.", pts,
                       fix, key=f'{sf["repo"]}/{sf["path"]}'))
    for hit in rs.get("secret_hits", []):
        F.add(_secret_finding("github", f'{hit["repo"]}/{hit["path"]}', hit))

    domains = [e["email"].split("@")[1] for e in d.get("commit_emails", [])] + ([pe.split("@")[1]] if pe else [])
    edu = sorted({x for x in domains if any(x.endswith(h) for h in EDU_HINTS)})
    if edu:
        F.add(_finding("institution_email", "identity", "medium", "high", "Email domain reveals your institution",
                       ["github"], ", ".join(edu), "Confirms where you study/work; enables campus-targeted phishing.", 6,
                       "Use a personal or noreply address for public work."))


def _reddit_findings(F, d):
    for email in d.get("emails_found", []):
        F.add(_finding("email_in_text", "contact_info", "high", "high", "Email address in public text", ["reddit"],
                       mask_email(email), "Emails in bios and posts are scraped just like profile emails.", 12,
                       "Edit or delete the posts/comments containing it.", key=email))
    for phone in d.get("phones_found", []):
        F.add(_finding("phone", "contact_info", "critical", "medium", "Possible phone number in public text", ["reddit"],
                       phone, "Could enable SIM-swap pretexts and WhatsApp/SMS phishing.", 20,
                       "Edit or delete the posts/comments containing it.", key=re.sub(r"\D", "", phone)[-10:]))
    for hit in d.get("secret_hits", []):
        F.add(_secret_finding("reddit", "Reddit posts/comments", hit))
    for snippet in d.get("self_disclosures", []):
        F.add(_finding("self_disclosure", "personal_info", "medium", "medium", "Self-disclosed personal detail",
                       ["reddit"], snippet, "Personal statements in public posts help attackers build pretexts.", 6,
                       "Edit or delete posts that reveal where you live, work or study."))
    if d.get("activity_sample_size", 0) >= 20 and d.get("top_subreddits"):
        subs = ", ".join("r/" + s["name"] for s in d["top_subreddits"][:4])
        F.add(_finding("activity_footprint", "identity", "low", "high", "Public activity history reveals interests",
                       ["reddit"], f"Most active in {subs}", "Topic and community patterns can support profiling.", 3,
                       "Consider using a separate account for sensitive topics or hiding history."))


def _x_findings(F, d):
    if d.get("location"):
        F.add(_finding("location", "identity", "medium", "high", "Physical location disclosed", ["x"], d["location"],
                       "Narrows targeting to a place.", 8, "Generalise or clear the location field."))
    if d.get("display_name") and len(d["display_name"].split()) >= 2:
        F.add(_finding("real_name", "identity", "low", "medium", "Name shown on profile", ["x"], d["display_name"],
                       "Lets the handle be pivoted to other sites.", 5, "Use a display name if anonymity matters."))
    _text_findings(F, "x", d.get("bio") or "")


# ------------------------------------------------------------ correlation --
def _facts(r):
    d, p = r.get("data") or {}, r["platform"]
    emails = set(d.get("emails_found", []))
    if p == "github":
        emails |= {e["email"] for e in d.get("commit_emails", [])}
        if d.get("public_email"):
            emails.add(d["public_email"].lower())
        emails |= set(extract_emails(" ".join([d.get("bio") or "", d.get("website") or ""]
                                              + [r.get("description") or "" for r in d.get("repositories", [])])))
    text = " ".join(str(x) for x in (d.get("bio"), d.get("website"), " ".join(d.get("links_found", []))) if x)
    declared = set()
    handles = [(("x", d["twitter_username"].lower()))] if d.get("twitter_username") else []
    for url in extract_urls(text) + ([d["website"]] if d.get("website") else []):
        v = validate_profile_url(url)
        if v["valid"] and v["identifier"] and v["platform"] in ("github", "reddit", "x", "instagram", "linkedin"):
            handles.append((v["platform"], v["identifier"].lower()))
    declared = {h for h in handles if h[0] != p}
    sites = {host_of(u) for u in extract_urls(text) + ([d.get("website")] if d.get("website") else [])}
    sites = {s for s in sites if s and not any(s == h or s.endswith("." + h) for h in SOCIAL_HOSTS)}
    return {"platform": p, "username": (d.get("username") or r.get("identifier") or "").lower(),
            "display_name": d.get("name") or d.get("display_name") or "", "emails": emails, "sites": sites,
            "location": (d.get("location") or "").strip().lower(), "declared": declared,
            "collected": r["status"] == "success", "url": r["profile_url"]}


def _name_tokens(name):
    return frozenset(t for t in re.findall(r"[a-z]+", name.lower()) if len(t) > 1)


def _compare(a, b):
    ind, score = [], 0.0
    shared = a["emails"] & b["emails"]
    for e in sorted(shared):
        ind.append({"type": "matching_email", "weight": 3, "detail": f"Same public email {mask_email(e)}"})
        score += 3
    for plat, handle in a["declared"]:
        if plat == b["platform"] and handle == b["username"]:
            ind.append({"type": "declared_link", "weight": 3,
                        "detail": f"{a['platform']} profile links to this {b['platform']} account"})
            score += 3
    for plat, handle in b["declared"]:
        if plat == a["platform"] and handle == a["username"]:
            ind.append({"type": "declared_link", "weight": 3,
                        "detail": f"{b['platform']} profile links to this {a['platform']} account"})
            score += 3
    for site in sorted(a["sites"] & b["sites"]):
        ind.append({"type": "matching_website", "weight": 2, "detail": f"Both list the website {site}"})
        score += 2
    ta, tb = _name_tokens(a["display_name"]), _name_tokens(b["display_name"])
    if len(ta) >= 2 and ta == tb:
        ind.append({"type": "matching_display_name", "weight": 1, "detail": "Same display name"})
        score += 1
    if a["username"] and b["username"]:
        if a["username"] == b["username"]:
            ind.append({"type": "username_match", "weight": 1, "detail": f"Identical username '{a['username']}'"})
            score += 1
        else:
            na, nb = re.sub(r"[-_.]", "", a["username"]), re.sub(r"[-_.]", "", b["username"])
            if na == nb or (min(len(na), len(nb)) >= 6 and SequenceMatcher(None, na, nb).ratio() >= 0.85):
                ind.append({"type": "username_similarity", "weight": 0.5,
                            "detail": f"Similar usernames '{a['username']}' / '{b['username']}'"})
                score += 0.5
    if a["location"] and a["location"] == b["location"]:
        ind.append({"type": "matching_location", "weight": 0.5, "detail": f"Same location '{a['location']}'"})
        score += 0.5
    return ind, score


STATEMENTS = {
    "high": "Strong exact identifiers link these profiles.",
    "medium": "Several supporting indicators suggest these profiles may belong to the same person (not confirmed).",
    "low": "Weak similarity only (e.g. matching username). This is NOT enough to conclude the same person.",
}


def _correlations(facts):
    out = []
    for i in range(len(facts)):
        for j in range(i + 1, len(facts)):
            a, b = facts[i], facts[j]
            ind, score = _compare(a, b)
            if score <= 0:
                continue
            conf = "high" if score >= 3 else "medium" if score >= 2 else "low"
            out.append({"type": "identity_link", "platforms": [a["platform"], b["platform"]],
                        "from": a["platform"], "to": b["platform"], "confidence": conf, "score": score,
                        "indicators": ind, "evidence_type": "inferred", "statement": STATEMENTS[conf],
                        "detail": "; ".join(x["detail"] for x in ind)})
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda c: (order[c["confidence"]], -c["score"]))


def _linkage_findings(F, cors, facts):
    pairs = [c for c in cors if {x["type"] for x in c["indicators"]} & {"username_match", "username_similarity"}]
    if pairs:
        order = {"high": 0, "medium": 1, "low": 2}
        best = min(pairs, key=lambda c: order[c["confidence"]])["confidence"]
        F.add(_finding("username_reuse", "account_linkage", "low", "low" if best == "low" else "medium",
                       "Same or similar username used on multiple platforms",
                       [p for c in pairs for p in c["platforms"]],
                       "; ".join(f"{' / '.join(c['platforms'])}: " + ", ".join(x["detail"] for x in c["indicators"]
                                 if x["type"].startswith("username")) for c in pairs[:4]),
                       "Makes accounts easier to find and link (identity is not confirmed by a username alone).", 5,
                       "Use distinct handles for accounts you want kept separate.", key="username"))
    for f in facts:
        if f["declared"]:
            links = ", ".join(f"{plat} @{handle}" for plat, handle in sorted(f["declared"]))
            F.add(_finding("linked_accounts", "account_linkage", "low", "high", "Profile explicitly links to other accounts",
                           [f["platform"]], f"{f['platform']} links to {links}",
                           "Self-declared links give attackers verified connections between accounts.", 4,
                           "Remove cross-links you don't need.", key=f["platform"]))


# ----------------------------------------------------------------- chains --
EMAIL_IDS = {"public_email", "commit_email_leak", "email_in_text"}
IDENTITY_IDS = {"employer", "location", "real_name", "institution_email", "self_disclosure"}


def _chains(findings, cors):
    by_id = {}
    for f in findings:
        by_id.setdefault(f["id"], []).append(f)
    emails = [f for i in EMAIL_IDS for f in by_id.get(i, [])]
    secrets = [f for f in findings if f["category"] == "credentials" or f["id"].startswith("sensitive_file_")]
    ident = [f for i in IDENTITY_IDS for f in by_id.get(i, [])]
    phones = by_id.get("phone", [])
    chains = []

    def obs(fs):
        return [f"[{f['platform']}] {f['title']}: {f['evidence']}" for f in fs]

    def inferred(platforms):
        return [f"{c['statement']} ({' ↔ '.join(c['platforms'])}, {c['confidence'].upper()}: {c['detail']})"
                for c in cors if set(c["platforms"]) & set(platforms)]

    def add(cid, title, severity, fs, hypo):
        plats = sorted({p for f in fs for p in f["platforms"]})
        chains.append({"id": cid, "title": title, "severity": severity, "platforms": plats,
                       "observed": obs(fs), "inferred": inferred(plats), "hypothetical": hypo,
                       "finding_ids": sorted({f["id"] for f in fs}), "evidence_type": "hypothetical",
                       "note": "Hypothetical scenario built from observed exposures. It is not evidence that any account is compromised."})

    if emails and secrets:
        add("email_plus_credentials", "Public email combined with potential credential exposure", "high",
            emails[:2] + secrets[:3],
            "Someone could use the exposed email as a login name or phishing target while testing whether the "
            "potential credential is live, raising account-takeover risk if it is valid.")
    if emails and ident:
        add("email_plus_identity", "Email plus identity details enables convincing phishing", "high",
            emails[:2] + ident[:3],
            "Knowing your email, organisation and location, someone could craft a believable message (recruiter, "
            "college or IT notice) designed to harvest credentials.")
    if phones and (ident or emails):
        add("phone_plus_identity", "Phone number plus identity details", "high", phones[:1] + ident[:2] + emails[:1],
            "A phone number with your name and location could support SIM-swap pretexts or OTP-fraud calls.")
    strong = [c for c in cors if c["confidence"] in ("high", "medium")]
    if strong:
        plats = sorted({p for c in strong for p in c["platforms"]})
        fs = [f for f in findings if set(f["platforms"]) & set(plats) and f["category"] in ("contact_info", "identity", "personal_info")]
        if len({p for f in fs for p in f["platforms"]}) >= 2:
            add("cross_platform_profile", "Linked profiles combine into a fuller personal profile", "medium", fs[:5],
                "Information spread across linked accounts could be merged into a single dossier that is more useful "
                "to an attacker than any one profile.")
    return chains


SCENARIOS = {
    "commit_email_leak": ("Targeted spear-phishing via harvested email", "high",
                          "A scraped commit email could be used for a fake 'GitHub security alert' or recruiter message referencing real repos."),
    "public_email": ("Credential stuffing & breach look-up", "medium",
                     "The email could be checked against breach dumps; reused passwords would unlock other accounts."),
    "phone": ("SIM-swap / OTP fraud", "high", "A phone number plus name and city could support impersonation of the owner to a telecom provider."),
    "employer": ("Pretext attack posing as an employer or college", "medium",
                 "A fake HR/IT message could mention a real organisation and projects to harvest credentials."),
    "username_reuse": ("Cross-platform profiling", "low",
                       "A reused handle could help an attacker look for other accounts (identity would still need confirming)."),
    "location": ("Physical-world targeting", "low", "Location plus institution and posts could be combined to infer routines."),
}


def _scenarios(findings, chains):
    ids = {f["id"] for f in findings}
    out = [{"title": c["title"], "likelihood": c["severity"], "narrative": c["hypothetical"], "enabled_by": c["id"],
            "evidence_type": "hypothetical"} for c in chains]
    if any(i.startswith("potential_") or i.startswith("sensitive_file_") for i in ids):
        out.append({"title": "Secret scraping from public repositories", "likelihood": "high", "enabled_by": "credentials",
                    "narrative": "Automated bots scan public repos for keys; if the flagged values are live they could be abused quickly.",
                    "evidence_type": "hypothetical"})
    covered = {i for c in chains for i in c["finding_ids"]}
    for k, (t, lik, narrative) in SCENARIOS.items():
        if k in ids and k not in covered:
            out.append({"title": t, "likelihood": lik, "narrative": narrative, "enabled_by": k,
                        "evidence_type": "hypothetical"})
    return out


# ------------------------------------------------------------------ score --
def _score(findings, cors, platforms_with_findings):
    components = []
    for f in findings:
        pts = round(f["points"] * CONF_WEIGHT[f["confidence"]], 1)
        components.append({"label": f["title"], "points": pts,
                           "explain": f"{f['points']} base x {CONF_WEIGHT[f['confidence']]} ({f['confidence']} confidence)"})
    corr = min(15, sum(CORR_BONUS[c["confidence"]] for c in cors))
    if corr:
        components.append({"label": "Cross-platform correlations", "points": corr,
                           "explain": "HIGH +8, MEDIUM +4, LOW +1 per linked pair (max 15)"})
    plat = min(9, 3 * max(0, platforms_with_findings - 1))
    if plat:
        components.append({"label": "Exposure across multiple platforms", "points": plat,
                           "explain": f"+3 per additional platform with findings ({platforms_with_findings} platforms, max 9)"})
    raw = sum(c["points"] for c in components)
    score = round(100 * (1 - math.exp(-raw / 70))) if raw else 0
    return score, raw, components


def analyze(results):
    facts = [_facts(r) for r in results if r["status"] in ("success", "unavailable", "authentication_required") and (r.get("identifier") or r["status"] == "success")]
    F = Findings()
    for r in results:
        if r["status"] != "success":
            continue
        {"github": _github_findings, "reddit": _reddit_findings, "x": _x_findings}.get(r["platform"], lambda *_: None)(F, r["data"])
    cors = _correlations(facts)
    _linkage_findings(F, cors, facts)
    findings = sorted(F.all(), key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["points"]))

    chains = _chains(findings, cors)
    platforms_with_findings = len({p for f in findings for p in f["platforms"] if p != "multiple"})
    score, raw, components = _score(findings, cors, platforms_with_findings)
    succeeded = any(r["status"] == "success" for r in results)
    level = "unknown" if not succeeded else "low" if score < 25 else "moderate" if score < 50 else "high" if score < 75 else "critical"

    # Recommendations: de-duplicated by action, ranked by weighted points.
    recs, seen = [], {}
    for f in sorted(findings, key=lambda f: -f["points"] * CONF_WEIGHT[f["confidence"]]):
        w = f["points"] * CONF_WEIGHT[f["confidence"]]
        if f["fix"] in seen:
            seen[f["fix"]]["score_reduction"] += round(score * w / raw) if raw else 0
            seen[f["fix"]]["fixes"] += f"; {f['title']}"
            continue
        seen[f["fix"]] = {"priority": len(recs) + 1, "action": f["fix"], "fixes": f["title"],
                          "score_reduction": round(score * w / raw) if raw else 0}
        recs.append(seen[f["fix"]])
    if any(f["category"] == "credentials" for f in findings):
        recs.insert(0, {"priority": 0, "action": "Treat every flagged secret as exposed: verify it, revoke/rotate it, and enable 2FA on the related accounts.",
                        "fixes": "Potential credential exposure", "score_reduction": 0})
    for i, r in enumerate(recs):
        r["priority"] = i + 1
    after = max(0, score - sum(r["score_reduction"] for r in recs[:3]))

    return {"exposure_score": score, "risk_level": level, "findings": findings, "correlations": cors,
            "exposure_chains": chains, "attack_scenarios": _scenarios(findings, chains), "recommendations": recs,
            "score_after_top3_fixes": after, "categories": CATEGORIES,
            "score_breakdown": {"raw_points": round(raw, 1), "components": components,
                                "formula": "score = 100 x (1 - e^(-raw_points / 70)); deterministic, no AI involved"}}
