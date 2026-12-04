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
    """Return True if hostname is the domain or one of its subdomains."""
    return hostname == domain or hostname.endswith("." + domain)


def _is_public_hostname(hostname, port):
    """
    Resolve a hostname and reject it if any resolved IP is not globally
    routable. This is a validation check, not a complete DNS-rebinding defense.
    """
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

        if not resolved_ips:
            return False

        return all(ip.is_global for ip in resolved_ips)

    except (socket.gaierror, OSError, ValueError):
        return False


def validate_profile_url(profile_url):
    """
    Validate a profile URL and identify its platform.

    Returns:
        (is_valid, message, profile_info)
    """
    if not isinstance(profile_url, str) or not profile_url.strip():
        return False, "URL is required", None

    profile_url = profile_url.strip()

    try:
        parsed = urlparse(profile_url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return False, "Invalid URL", None

    if scheme not in {"http", "https"}:
        return False, "Only HTTP and HTTPS URLs are allowed", None

    if not hostname:
        return False, "URL must include a hostname", None

    if parsed.username or parsed.password:
        return False, "URLs containing username or password are not allowed", None

    hostname = hostname.lower().rstrip(".")

    if port is not None and not (1 <= port <= 65535):
        return False, "Invalid port", None

    if hostname in METADATA_HOSTS:
        return False, "Metadata hostnames are not allowed", None

    # Reject non-public literal IP addresses.
    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        ip_address = None

    if ip_address is not None:
        if not ip_address.is_global:
            return False, "Private or non-public IP addresses are not allowed", None
    else:
        # Resolve hostnames and reject private, loopback, link-local,
        # or otherwise non-public IP addresses.
        effective_port = port or (443 if scheme == "https" else 80)

        if not _is_public_hostname(hostname, effective_port):
            return False, "Could not safely resolve hostname to a public IP address", None

    platform = "personal_website"

    for domain, platform_name in SUPPORTED_PLATFORMS.items():
        if _is_supported_host(hostname, domain):
            platform = platform_name
            break

    path_parts = [part for part in parsed.path.split("/") if part]

    username = None
    if platform == "github" and path_parts:
        username = path_parts[0]
    elif platform == "linkedin" and len(path_parts) >= 2 and path_parts[0] == "in":
        username = path_parts[1]
    elif platform == "instagram" and path_parts:
        username = path_parts[0]
    elif platform == "reddit" and len(path_parts) >= 2 and path_parts[0] == "user":
        username = path_parts[1]
    elif platform == "twitter" and path_parts:
        username = path_parts[0]

    profile_info = {
        "url": profile_url,
        "platform": platform,
        "username": username,
        "hostname": hostname,
    }

    return True, "Valid URL", profile_info


# Keep the old function name working if other files import it.
def validate_github_url(profile_url):
    return validate_profile_url(profile_url)