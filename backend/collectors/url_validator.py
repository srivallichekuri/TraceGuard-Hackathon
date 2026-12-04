import ipaddress
import socket
from urllib.parse import urlparse


SUPPORTED_PLATFORMS = {
    "github.com": "github",
    "linkedin.com": "linkedin",
    "instagram.com": "instagram",
    "reddit.com": "reddit",
    "x.com": "twitter",
    "twitter.com": "twitter",
}

METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
}


def _is_supported_host(hostname, domain):
    return hostname == domain or hostname.endswith("." + domain)


def _is_public_hostname(hostname, port):
    """Return True only when DNS resolves exclusively to public IPs."""
    try:
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )

        resolved_ips = {
            ipaddress.ip_address(address[4][0])
            for address in addresses
        }

        return bool(resolved_ips) and all(
            ip.is_global for ip in resolved_ips
        )

    except (socket.gaierror, OSError, ValueError):
        return False


def _get_platform(hostname):
    for domain, platform in SUPPORTED_PLATFORMS.items():
        if _is_supported_host(hostname, domain):
            return platform

    return "personal_website"


def _get_identifier(platform, path):
    """Extract the profile identifier from a supported profile URL."""
    parts = [part for part in path.split("/") if part]

    if platform == "github" and parts:
        return parts[0]

    if platform == "linkedin" and len(parts) >= 2:
        if parts[0].lower() in {"in", "company"}:
            return parts[1]

    if platform == "instagram" and parts:
        return parts[0]

    if platform == "reddit" and len(parts) >= 2:
        if parts[0].lower() in {"user", "u"}:
            return parts[1]

    if platform == "twitter" and parts:
        return parts[0]

    return None


def _result(
    valid,
    profile_url=None,
    platform="unknown",
    identifier=None,
    error=None,
):
    return {
        "valid": valid,
        "profile_url": profile_url,
        "platform": platform,
        "identifier": identifier,
        "error": error,
    }


def validate_profile_url(profile_url):
    """Validate a profile URL and return the dictionary expected by app.py."""
    if not isinstance(profile_url, str) or not profile_url.strip():
        return _result(False, error="URL is required")

    original_url = profile_url.strip()

    try:
        parsed = urlparse(original_url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return _result(False, error="Invalid URL")

    if scheme not in {"http", "https"}:
        return _result(
            False,
            error="Only HTTP and HTTPS URLs are supported",
        )

    if not hostname:
        return _result(False, error="URL must include a hostname")

    if parsed.username or parsed.password:
        return _result(
            False,
            error="URLs containing username or password are not allowed",
        )

    hostname = hostname.lower().rstrip(".")

    if port is not None and not (1 <= port <= 65535):
        return _result(False, error="Invalid port")

    if hostname in METADATA_HOSTS:
        return _result(
            False,
            error="Metadata hostnames are not allowed",
        )

    # Reject literal IP addresses that are not globally routable.
    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        ip_address = None

    if ip_address is not None:
        if not ip_address.is_global:
            return _result(
                False,
                error="Private or non-public IP addresses are not allowed",
            )
    else:
        # Reject hostnames resolving to private or non-public IP addresses.
        effective_port = port or (443 if scheme == "https" else 80)

        if not _is_public_hostname(hostname, effective_port):
            return _result(
                False,
                error="Could not safely resolve hostname to a public IP address",
            )

    platform = _get_platform(hostname)
    identifier = _get_identifier(platform, parsed.path)

    # Normalize scheme and hostname; remove trailing path slashes,
    # query parameters, and fragments from the profile URL.
    normalized_path = parsed.path.rstrip("/")
    normalized_url = f"{scheme}://{hostname}"

    if port is not None:
        default_port = 443 if scheme == "https" else 80
        if port != default_port:
            normalized_url += f":{port}"

    normalized_url += normalized_path

    return _result(
        True,
        profile_url=normalized_url,
        platform=platform,
        identifier=identifier,
    )


# Compatibility for code that may still import the older function name.
def validate_github_url(profile_url):
    return validate_profile_url(profile_url)