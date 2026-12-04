from backend.analyzers.profile_normalizer import normalize_profiles

sample_profiles = [
    {
        "platform": "github",
        "status": "success",
        "data": {
            "username": "alex_dev",
            "name": "Alex Kumar",
            "public_email": "alex@gmail.com",
            "location": "Bangalore",
            "bio": "Python developer",
            "repositories": [
                               {
                                   "name": "TraceGuard",
                                   "description": "A security analysis project",
                                   "language": "Python"
                    }
                           ]
                },
        "errors": []
    },
    {
        "platform": "linkedin",
        "status": "unavailable",
        "data": {},
        "errors": ["Automated collection unavailable"]
    },
    {
        "platform": "reddit",
        "status": "error",
        "data": {},
        "errors": ["Collection failed"]
    }
]

results = normalize_profiles(sample_profiles)

print("\n========== NORMALIZER INTEGRATION TEST ==========\n")

for profile in results:
    print(profile)

assert len(results) == 1
assert results[0]["platform"] == "github"
assert results[0]["email"] == "alex@gmail.com"
assert results[0]["username"] == "alex_dev"
assert results[0]["location"] == "Bangalore"
assert results[0]["data"]["repositories"][0]["description"] == \
    "A security analysis project"

print("\nTEST PASSED: Only successful profiles were normalized!")