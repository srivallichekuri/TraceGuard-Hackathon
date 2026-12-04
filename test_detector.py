from backend.analyzers.exposure_detector import analyze_exposures

sample_profiles = [
    {
        "platform": "github",
        "data": {
            "bio": "Contact: testuser@gmail.com",
            "description": "Email me at testuser@gmail.com"
        }
    },
    {
        "platform": "reddit",
        "data": {
            "description": "Contact: testuser@gmail.com"
        }
    },
    {
        "platform": "linkedin",
        "data": {
            "description": "Reach me: testuser@gmail.com"
        }
    }
]

results = analyze_exposures(sample_profiles)

print("\n========== TRACEGUARD EXPOSURE TEST ==========\n")
print("Total unique findings:", len(results))

for finding in results:
    print("\nFinding:", finding["title"])
    print("Severity:", finding["severity"])
    print("Platforms:", finding["platforms"])
    print("Evidence:", finding["evidence"])

assert len(results) == 1, "Duplicate findings detected!"
assert set(results[0]["platforms"]) == {
    "github", "reddit", "linkedin"
}, "Some platforms were lost!"

print("\nTEST PASSED: Cross-platform deduplication works!")