from backend.analyzers.exposure_detector import analyze_exposures

sample_profiles = [
    {
        "platform": "github",
        "data": {
            "bio": "Developer contact: testuser@gmail.com",
            "description": "Working on Python projects"
        }
    },
    {
        "platform": "reddit",
        "data": {
            "description": "Contact: testuser@gmail.com"
        }
    }
]

results = analyze_exposures(sample_profiles)

for finding in results:
    print(finding)