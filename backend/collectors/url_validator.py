from urllib.parse import urlparse
import ipaddress
import re


SUPPORTED_HOSTS = {
    "github.com": "github",
    "linkedin.com": "linkedin",
    "www.linkedin.com": "linkedin",
    "instagram.com": "instagram",
    "www.instagram.com": "instagram",
    "reddit.com": "reddit",
    "www.reddit.com": "reddit",
    "x.com": "x",
    "www.x.com": "x",
    "twitter.com": "x",
    "www.twitter.com": "x",
}


def validate_profile_url(profile_url):
    if not isinstance(profile_url, str) or not profile_url.strip():
        return {
            "valid": False,
            "error": "A profile URL is required",
        }

    url = profile_url.strip()

    try:
        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        return {
            "valid": False,
            "error": "Malformed URL",
        }

    if parsed.scheme not in ("http", "https"):
        return {
            "valid": False,
            "error": "Only HTTP and HTTPS URLs are supported",
        }

    if not hostname or not parsed.netloc:
        return {
            "valid": False,
            "error": "Malformed URL",
        }

    if parsed.username or parsed.password:
        return {
            "valid": False,
            "error": "URLs containing credentials are not allowed",
        }

    try:
        port = parsed.port
    except ValueError:
        return {
            "valid": False,
            "error": "Invalid port",
        }

    if port not in (None, 80, 443):
        return {
            "valid": False,
            "error": "Non-standard ports are not allowed",
        }

    # Reject localhost and local-only hostnames.
    if hostname == "localhost" or hostname.endswith(".localhost"):
        return {
            "valid": False,
            "error": "Localhost URLs are not allowed",
        }

    if hostname.endswith(".local"):
        return {
            "valid": False,
            "error": "Local network URLs are not allowed",
        }

    # Reject private, loopback, link-local, and other non-public IPs.
    try:
        ip = ipaddress.ip_address(hostname)
        if not ip.is_global:
            return {
                "valid": False,
                "error": "Private or non-public IP addresses are not allowed",
            }
    except ValueError:
        pass

    if hostname in ("169.254.169.254", "metadata.google.internal"):
        return {
            "valid": False,
            "error": "Cloud metadata URLs are not allowed",
        }

    platform = "personal_website"

    for supported_host, platform_name in SUPPORTED_HOSTS.items():
        if hostname == supported_host or hostname.endswith("." + supported_host):
            platform = platform_name
            break

    # Extract a profile identifier for supported social platforms.
    path_parts = [part for part in parsed.path.split("/") if part]

    if platform == "github":
        identifier = path_parts[0] if path_parts else None
        if identifier and not re.fullmatch(r"[A-Za-z0-9-]{1,39}", identifier):
            return {
                "valid": False,
                "error": "Invalid GitHub username format",
            }

    elif platform == "linkedin":
        identifier = path_parts[1] if len(path_parts) >= 2 and path_parts[0] == "in" else None

    elif platform == "instagram":
        identifier = path_parts[0] if path_parts else None

    elif platform == "reddit":
        identifier = path_parts[1] if len(path_parts) >= 2 and path_parts[0] == "user" else None

    elif platform == "x":
        identifier = path_parts[0] if path_parts else None

    else:
        identifier = None

    return {
        "valid": True,
        "platform": platform,
        "identifier": identifier,
        "profile_url": url,
        "error": None,
    }