"""Shared detection patterns. A match is a *potential* exposure, never proof
that a credential is valid. Secret previews are always redacted: raw values
are never stored or returned."""
import re
from urllib.parse import urlparse

# Not preceded by ':' or '/' so credentials inside URLs (user:pass@host) are not read as emails.
EMAIL_RE = re.compile(r"(?<![\w.%+\-:/])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
PHONE_CANDIDATE_RE = re.compile(r"(?<![\w.])\+?\d[\d\s().-]{8,17}\d(?![\w])")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
NOREPLY_HINTS = ("noreply", "no-reply", "users.noreply.github.com")
SELF_DISCLOSURE_RE = re.compile(
    r"\b(?:i live in|i'm from|i am from|i work at|i work for|i study at|i go to|my name is|i'm studying at)\s+([^.\n,;]{3,60})",
    re.I)


def extract_emails(text):
    found = {e.lower().rstrip(".") for e in EMAIL_RE.findall(text or "")}
    return sorted(e for e in found if not any(h in e for h in NOREPLY_HINTS))


def extract_phones(text):
    out = []
    for m in PHONE_CANDIDATE_RE.findall(text or ""):
        s = m.strip()
        digits = re.sub(r"\D", "", s)
        if not 10 <= len(digits) <= 13:
            continue
        if re.match(r"^\d{4}-\d{2}-\d{2}", s) or (s.count(".") >= 2 and not s.startswith("+")):
            continue  # dates, IPs, versions
        if not s.startswith("+") and s == digits:  # bare digit run: accept only plausible mobiles
            if not re.fullmatch(r"(?:91)?[6-9]\d{9}", digits):
                continue
        out.append(s)
    return sorted(set(out))


def extract_urls(text):
    return [u.rstrip(".,;") for u in URL_RE.findall(text or "")]


def extract_self_disclosures(text, limit=5):
    seen, out = set(), []
    for m in SELF_DISCLOSURE_RE.finditer(text or ""):
        snippet = m.group(0).strip()[:80]
        if snippet.lower() not in seen:
            seen.add(snippet.lower())
            out.append(snippet)
        if len(out) >= limit:
            break
    return out


def mask_email(email):
    user, _, domain = email.partition("@")
    return f"{user[:2]}***@{domain}"


def host_of(url):
    try:
        return (urlparse(url if "://" in url else "https://" + url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


# ---- secret detection -------------------------------------------------------
# (type, label, regex, confidence). Structured formats => "medium"; generic => "low".
SECRET_PATTERNS = [
    ("private_key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), "medium", "critical"),
    ("aws_access_key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "medium", "high"),
    ("aws_secret_key", "AWS secret access key", re.compile(r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), "medium", "high"),
    ("github_token", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"), "medium", "high"),
    ("google_api_key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium", "high"),
    ("slack_token", "Slack token", re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{10,}\b"), "medium", "high"),
    ("stripe_key", "Stripe live key", re.compile(r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b"), "medium", "high"),
    ("db_connection_string", "Database connection string with credentials",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/'\"]+:[^\s@/'\"]+@[^\s/'\"]+"), "medium", "high"),
    ("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "low", "medium"),
    ("hardcoded_credential", "Hardcoded credential assignment",
     re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]"), "low", "medium"),
]
PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|changeme|change_me|your[_-]|<[^>]*>|\$\{|\{\{|x{4,}|\*{3,}|dummy|placeholder|"
    r"^(password|secret|test\w*|todo|none|null|true|false|admin|root)$|os\.environ|getenv|process\.env)")


def _redact(kind, match):
    raw = match.group(0)
    if kind == "private_key":
        return raw  # header only; the key body is never captured
    if kind == "db_connection_string":
        scheme = raw.split("://", 1)[0]
        host = raw.rsplit("@", 1)[-1]
        return f"{scheme}://***:***@{host}"
    if kind == "hardcoded_credential":
        return f"{match.group(1)} = <redacted {len(match.group(2))} chars>"
    secret = match.group(1) if match.groups() else raw
    return f"{secret[:4]}…<redacted {len(secret)} chars>"


def scan_secrets(text, max_hits=10):
    """Return redacted potential-secret hits. Never includes the raw value."""
    hits, seen = [], set()
    for kind, label, rx, confidence, severity in SECRET_PATTERNS:
        for m in rx.finditer(text or ""):
            value = m.group(m.lastindex) if m.lastindex else m.group(0)
            if kind == "db_connection_string":  # judge placeholders on the credentials, not the hostname
                value = m.group(0).split("://", 1)[1].rsplit("@", 1)[0].split(":", 1)[1]
            if kind != "private_key" and (PLACEHOLDER_RE.search(value) or "EXAMPLE" in value):
                continue
            line = (text.count("\n", 0, m.start()) + 1)
            if (kind, line) in seen:
                continue
            seen.add((kind, line))
            hits.append({"type": kind, "label": label, "confidence": confidence, "severity": severity,
                         "line": line, "preview": _redact(kind, m)})
            if len(hits) >= max_hits:
                return hits
    return hits
