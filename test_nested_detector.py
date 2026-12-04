from backend.analyzers.exposure_detector import analyze_exposures

sample_profiles = [
    {
        "platform": "github",
        "data": {
            "username": "alex_dev",
            "repositories": [
                {
                    "name": "TraceGuard",
                    "description": "Contact me at nestedtest@gmail.com",
                    "language": "Python"
                }
            ]
        }
    }
]

results = analyze_exposures(sample_profiles)

print("\n========== NESTED EXPOSURE TEST ==========\n")

for finding in results:
    print("Finding:", finding["title"])
    print("Evidence:", finding["evidence"])
    print("Platforms:", finding["platforms"])

assert len(results) == 1
assert results[0]["title"] == "Public Email Address"
assert results[0]["platforms"] == ["github"]

print("\nTEST PASSED: Nested repository exposure detected!")