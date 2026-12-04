import requests

BASE_URL = "http://127.0.0.1:5000"

# Test 1: Health endpoint
health_response = requests.get(f"{BASE_URL}/api/health", timeout=10)
print("Health status:", health_response.status_code)
print("Health response:", health_response.json())
assert health_response.status_code == 200

# Test 2: Scan endpoint accepts multiple profile URLs
payload = {
    "profile_urls": [
        "https://github.com/octocat",
        "https://www.linkedin.com/in/example"
    ],
    "additional_information": ""
}

scan_response = requests.post(
    f"{BASE_URL}/api/scan",
    json=payload,
    timeout=60
)

print("\nScan status:", scan_response.status_code)
result = scan_response.json()
print("Scan response:", result)

# Check the agreed response structure
assert "success" in result
assert "scan_summary" in result
assert "profile_results" in result
assert "exposure_score" in result
assert "risk_level" in result
assert "findings" in result
assert "correlations" in result
assert "attack_scenarios" in result
assert "recommendations" in result

# Check that both submitted URLs have results
assert len(result["profile_results"]) == 2

print("\nBasic API tests passed.")
# Test 3: Missing profile_urls
invalid_response = requests.post(
    f"{BASE_URL}/api/scan",
    json={},
    timeout=10
)

print("\nMissing profile_urls status:", invalid_response.status_code)
print("Missing profile_urls response:", invalid_response.json())

# Test 4: Invalid URL
bad_url_response = requests.post(
    f"{BASE_URL}/api/scan",
    json={"profile_urls": ["not-a-url"]},
    timeout=10
)

print("\nInvalid URL status:", bad_url_response.status_code)
print("Invalid URL response:", bad_url_response.json())
# Test that local/private IP addresses are blocked
local_ip_response = requests.post(
    f"{BASE_URL}/api/scan",
    json={"profile_urls": ["http://127.0.0.1"]},
    timeout=10
)

assert local_ip_response.status_code == 200

local_ip_result = local_ip_response.json()["profile_results"][0]

assert local_ip_result["status"] == "error"
assert "Private or non-public IP addresses are not allowed" in local_ip_result["errors"]

print("Local IP blocking test passed.")
# Test 5: Block hostnames that resolve to private IP addresses
# Test 5: Block hostnames that resolve to private IP addresses
import socket
from unittest.mock import patch

from collectors.url_validator import validate_profile_url

private_dns_result = [
    (
        socket.AF_INET,
        socket.SOCK_STREAM,
        6,
        "",
        ("10.0.0.5", 80),
    )
]

with patch(
    "collectors.url_validator.socket.getaddrinfo",
    return_value=private_dns_result,
):
    validation = validate_profile_url("http://private.test")

assert validation["valid"] is False
assert "Could not safely resolve hostname" in validation["error"]

print("Private IP hostname blocking test passed.")