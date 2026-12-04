import json
from backend.response_formatter import format_scan_response

from backend.analyzers.analysis_pipeline import run_analysis_pipeline

profiles = [
    {
        "platform": "github",
        "status": "success",
        "profile_url": "https://github.com/testuser",
        "data": {
            "username": "testuser",
            "name": "Test User",
            "public_email": "testuser@example.com",
            "location": "Bengaluru"
        },
        "errors": []
    },
    {
        "platform": "reddit",
        "status": "success",
        "profile_url": "https://reddit.com/user/testuser",
        "data": {
            "username": "testuser",
            "name": "Test User",
            "email": "testuser@example.com",
            "location": "Bengaluru"
        },
        "errors": []
    }
]
response = run_analysis_pipeline(profiles)

formatted_response = format_scan_response(response)

print(json.dumps(formatted_response, indent=4))