"""Repository security scan for GitHub profiles (public repos only).

Budgeted so it fits GitHub's rate limits: for the N most recently updated
non-fork repos it lists the file tree (1 call each), flags sensitive
filenames, then fetches a few high-risk text files and scans them with
patterns.scan_secrets. Only redacted previews are kept."""
import os
import re

import requests

from backend.patterns import scan_secrets

API_BASE = "https://api.github.com"
MAX_REPOS = int(os.getenv("TRACEGUARD_SCAN_REPOS", "6"))
MAX_FILES = int(os.getenv("TRACEGUARD_SCAN_FILES", "10"))
MAX_BYTES = 100_000
SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".tpl")

# kind -> (regex on lowercase basename, flag_by_name)
PATH_KINDS = [
    ("env_file", re.compile(r"^\.env(\..+)?$"), True),
    ("private_key", re.compile(r"^(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx|ppk|jks)$"), True),
    ("credentials_file", re.compile(r"^(credentials(\.\w+)?|secrets?\.\w+|\.git-credentials|\.netrc|\.npmrc|\.pypirc|"
                                    r"service[-_]?account.*\.json|firebase.*adminsdk.*\.json|serviceaccountkey\.json)$"), True),
    ("database_dump", re.compile(r"\.(sql|sqlite3?|db|dump|bak)$"), True),
    ("config_file", re.compile(r"^(config\.(py|js|json|ya?ml|php|ini)|settings\.py|application\.(properties|ya?ml)|"
                               r"wp-config\.php|appsettings(\..+)?\.json|database\.ya?ml|docker-compose\.ya?ml|"
                               r"\.htpasswd|local_settings\.py)$"), False),
    ("readme", re.compile(r"^readme(\.\w+)?$"), False),
]
SKIP_DIRS = ("node_modules/", "vendor/", ".git/", "dist/", "build/", "site-packages/")


def classify_path(path):
    low = path.lower()
    if any(d in low for d in SKIP_DIRS):
        return None
    base = low.rsplit("/", 1)[-1]
    if base.endswith(SAFE_SUFFIXES):
        return None
    for kind, rx, flag in PATH_KINDS:
        if rx.search(base):
            return kind, flag
    return None


def _limited(resp):
    return resp.status_code in (403, 429) and (
        resp.headers.get("X-RateLimit-Remaining") == "0" or "rate limit" in resp.text.lower())


def scan_repositories(username, repos, headers):
    out = {"scanned_repos": [], "sensitive_files": [], "secret_hits": [], "rate_limited": False, "notes": []}
    candidates = [r for r in repos if not r.get("fork") and not r.get("archived") and r.get("size", 1) != 0][:MAX_REPOS]
    queue = []  # (repo, path, kind, size)

    for repo in candidates:
        name, branch = repo.get("name"), repo.get("default_branch") or "HEAD"
        try:
            r = requests.get(f"{API_BASE}/repos/{username}/{name}/git/trees/{branch}", headers=headers,
                             params={"recursive": "1"}, timeout=10)
        except requests.RequestException as e:
            out["notes"].append(f"{name}: {e}")
            continue
        if _limited(r):
            out["rate_limited"] = True
            out["notes"].append("GitHub rate limit reached; repository scan is partial. Set GITHUB_TOKEN for more.")
            break
        if r.status_code != 200:
            continue
        out["scanned_repos"].append(name)
        tree = r.json()
        if tree.get("truncated"):
            out["notes"].append(f"{name}: file tree truncated")
        for node in tree.get("tree", []):
            if node.get("type") != "blob":
                continue
            hit = classify_path(node["path"])
            if not hit:
                continue
            kind, flag = hit
            if flag:
                out["sensitive_files"].append({"repo": name, "path": node["path"], "kind": kind})
            queue.append((name, node["path"], kind, node.get("size", 0)))

    # fetch highest-risk files first
    order = {"env_file": 0, "credentials_file": 1, "private_key": 2, "config_file": 3, "readme": 4, "database_dump": 9}
    queue.sort(key=lambda q: order.get(q[2], 5))
    fetched = 0
    for repo, path, kind, size in queue:
        if kind == "database_dump" or size > MAX_BYTES or fetched >= MAX_FILES or out["rate_limited"]:
            continue
        try:
            r = requests.get(f"{API_BASE}/repos/{username}/{repo}/contents/{path}",
                             headers={**headers, "Accept": "application/vnd.github.raw"}, timeout=10)
        except requests.RequestException:
            continue
        if _limited(r):
            out["rate_limited"] = True
            out["notes"].append("GitHub rate limit reached; file contents only partly scanned.")
            break
        if r.status_code != 200:
            continue
        fetched += 1
        for hit in scan_secrets(r.text):
            out["secret_hits"].append({"repo": repo, "path": path, **hit})  # redacted preview only
    out["files_content_scanned"] = fetched
    return out
