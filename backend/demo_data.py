"""Fictional persona for offline demos. Not a real person. All values are made up;
secret previews are pre-redacted exactly as the real scanner would emit them."""
DEMO_RESULTS = [
    {"platform": "github", "identifier": "aarav-codes", "profile_url": "https://github.com/aarav-codes",
     "status": "success", "errors": [], "data": {
         "username": "aarav-codes", "name": "Aarav Mehta", "bio": "CSE student | open source | call me 98450 12345",
         "location": "Bengaluru, India", "public_email": None, "website": "https://instagram.com/aarav-codes",
         "company": "@DSCE-Bengaluru", "twitter_username": "aaravcodes", "followers": 42, "following": 61,
         "public_repos": 5, "profile_url": "https://github.com/aarav-codes",
         "commit_emails": [{"email": "aarav.mehta@dsce.edu.in", "name": "Aarav Mehta", "repo": "aarav-codes/hackathon-app"}],
         "repositories": [
             {"name": "hackathon-app", "description": "12hr hackathon project", "language": "Python", "stars": 3},
             {"name": "env-backup", "description": "my old .env files", "language": None, "stars": 0},
             {"name": "dsa-practice", "description": "Contact: aarav.m@gmail.com", "language": "Java", "stars": 1}],
         "repo_security": {
             "scanned_repos": ["hackathon-app", "env-backup", "dsa-practice"], "files_content_scanned": 3,
             "rate_limited": False, "notes": [],
             "sensitive_files": [{"repo": "env-backup", "path": ".env", "kind": "env_file"}],
             "secret_hits": [
                 {"repo": "env-backup", "path": ".env", "type": "aws_access_key", "label": "AWS access key ID",
                  "confidence": "medium", "severity": "high", "line": 2, "preview": "AKIA…<redacted 20 chars>"},
                 {"repo": "hackathon-app", "path": "config.py", "type": "db_connection_string",
                  "label": "Database connection string with credentials", "confidence": "medium", "severity": "high",
                  "line": 11, "preview": "postgres://***:***@db.example-demo.net:5432"}]}}},
    {"platform": "reddit", "identifier": "aarav_codes", "profile_url": "https://www.reddit.com/user/aarav_codes",
     "status": "success", "errors": [], "data": {
         "username": "aarav_codes", "display_name": "Aarav Mehta", "bio": "student, bengaluru. mail: aarav.m@gmail.com",
         "created_at": "2022-03-14T09:12:00+00:00", "account_age_days": 1360, "link_karma": 310, "comment_karma": 1840,
         "profile_url": "https://www.reddit.com/user/aarav_codes", "collection_mode": "oauth", "activity_sample_size": 87,
         "top_subreddits": [{"name": "bangalore", "count": 21}, {"name": "developersIndia", "count": 17}, {"name": "cybersecurity", "count": 9}],
         "emails_found": ["aarav.m@gmail.com"], "phones_found": [], "links_found": [],
         "self_disclosures": ["I study at DSCE", "I live in Bengaluru"], "secret_hits": [], "notes": []}},
    {"platform": "x", "identifier": "aaravcodes", "profile_url": "https://x.com/aaravcodes",
     "status": "authentication_required", "data": {},
     "errors": ["X API access requires a paid developer bearer token. Set X_BEARER_TOKEN to enable collection."]},
    {"platform": "instagram", "identifier": "aarav-codes", "profile_url": "https://instagram.com/aarav-codes",
     "status": "unavailable", "data": {},
     "errors": ["Instagram has no public API for arbitrary profiles. Only the handle from the URL was recorded."]},
    {"platform": "linkedin", "identifier": "aarav-mehta-123", "profile_url": "https://www.linkedin.com/in/aarav-mehta-123",
     "status": "unavailable", "data": {},
     "errors": ["LinkedIn does not allow automated profile retrieval without partner approval or member consent."]},
]
