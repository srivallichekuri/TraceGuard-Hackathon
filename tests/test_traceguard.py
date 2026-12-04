import json
import os
import unittest
from unittest import mock

from backend.app import app
from backend import analysis, ai_report
from backend.collectors import (reddit_collector, x_collector, instagram_collector, linkedin_collector,
                                github_repo_scanner, collector_manager)
from backend.patterns import scan_secrets, extract_emails

FAKE_KEY = "AKIAABCDEFGHIJKLMNOP"
FAKE_DB = "postgres://admin:S3cretPass@prod.db.org:5432/app"


def resp(status=200, body=None, text=None, headers=None):
    m = mock.Mock(status_code=status, headers=headers or {})
    m.json.return_value = body if body is not None else {}
    m.text = text if text is not None else json.dumps(body or {})
    m.raise_for_status.side_effect = None if status < 400 else Exception("http error")
    return m


class Patterns(unittest.TestCase):
    def test_secret_redacted_and_placeholders_ignored(self):
        hits = scan_secrets(f"K={FAKE_KEY}\nDB={FAKE_DB}\nAKIAIOSFODNN7EXAMPLE\nDB2=postgres://u:password@localhost/x")
        self.assertEqual({h["type"] for h in hits}, {"aws_access_key", "db_connection_string"})
        self.assertNotIn(FAKE_KEY, json.dumps(hits))
        self.assertNotIn("S3cretPass", json.dumps(hits))

    def test_url_credentials_not_emails(self):
        self.assertEqual(extract_emails(f"{FAKE_DB} real@me.com"), ["real@me.com"])


class Reddit(unittest.TestCase):
    def setUp(self):
        for k in ("REDDIT_CLIENT_ID", "REDDIT_CLIENT_SECRET"):
            os.environ.pop(k, None)

    def _router(self, about_status=200):
        def get(url, **kw):
            if url.endswith("about.json"):
                return resp(about_status, {"data": {"name": "aarav_codes", "created_utc": 1647249120, "link_karma": 5,
                            "comment_karma": 9, "subreddit": {"title": "Aarav Mehta", "public_description": "mail aarav.m@gmail.com"}}})
            if "comments.json" in url:
                return resp(200, {"data": {"children": [{"data": {"body": f"I live in Pune. key {FAKE_KEY} call 98450 12345", "subreddit": "pune"}}]}})
            return resp(200, {"data": {"children": []}})
        return get

    def test_success(self):
        with mock.patch.object(reddit_collector.requests, "get", side_effect=self._router()):
            r = reddit_collector.collect_reddit_profile("aarav_codes", "https://reddit.com/user/aarav_codes")
        d = r["data"]
        self.assertEqual(r["status"], "success")
        self.assertEqual(d["emails_found"], ["aarav.m@gmail.com"])
        self.assertTrue(d["phones_found"] and d["self_disclosures"])
        self.assertEqual(d["secret_hits"][0]["type"], "aws_access_key")
        self.assertNotIn(FAKE_KEY, json.dumps(r))

    def test_blocked_is_authentication_required(self):
        with mock.patch.object(reddit_collector.requests, "get", return_value=resp(403)):
            r = reddit_collector.collect_reddit_profile("x_user", "u")
        self.assertEqual(r["status"], "authentication_required")

    def test_not_found_and_rate_limit(self):
        with mock.patch.object(reddit_collector.requests, "get", return_value=resp(404)):
            self.assertEqual(reddit_collector.collect_reddit_profile("nope", "u")["status"], "error")
        with mock.patch.object(reddit_collector.requests, "get", return_value=resp(429, headers={"Retry-After": "30"})):
            r = reddit_collector.collect_reddit_profile("nope", "u")
        self.assertIn("30", r["errors"][0])


class OtherPlatforms(unittest.TestCase):
    def test_x_without_token(self):
        os.environ.pop("X_BEARER_TOKEN", None)
        self.assertEqual(x_collector.collect_x_profile("a", "u")["status"], "authentication_required")

    def test_x_with_token(self):
        body = {"data": {"username": "aaravcodes", "name": "Aarav Mehta", "description": "hi aarav.m@gmail.com", "location": "Pune",
                         "public_metrics": {"followers_count": 3}}}
        with mock.patch.dict(os.environ, {"X_BEARER_TOKEN": "t"}), mock.patch.object(x_collector.requests, "get", return_value=resp(200, body)):
            r = x_collector.collect_x_profile("aaravcodes", "u")
        self.assertEqual((r["status"], r["data"]["emails_found"]), ("success", ["aarav.m@gmail.com"]))
        with mock.patch.dict(os.environ, {"X_BEARER_TOKEN": "t"}), mock.patch.object(x_collector.requests, "get", return_value=resp(403)):
            self.assertEqual(x_collector.collect_x_profile("a", "u")["status"], "authentication_required")

    def test_unsupported_are_honest(self):
        for fn in (instagram_collector.collect_instagram_profile, linkedin_collector.collect_linkedin_profile):
            r = fn("a", "u")
            self.assertEqual((r["status"], r["data"]), ("unavailable", {}))


class RepoScanner(unittest.TestCase):
    def test_scan(self):
        tree = {"tree": [{"type": "blob", "path": ".env", "size": 50}, {"type": "blob", "path": ".env.example", "size": 10},
                         {"type": "blob", "path": "app/config.py", "size": 80}, {"type": "blob", "path": "node_modules/x/config.js", "size": 5},
                         {"type": "blob", "path": "id_rsa", "size": 20}]}
        def get(url, **kw):
            if "/git/trees/" in url:
                return resp(200, tree)
            return resp(200, text={"/.env": f"AWS={FAKE_KEY}\n", "/config.py": f'DB="{FAKE_DB}"\n', "/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}[url[url.rindex("/"):]])
        with mock.patch.object(github_repo_scanner.requests, "get", side_effect=get):
            out = github_repo_scanner.scan_repositories("u", [{"name": "r", "default_branch": "main", "size": 5}], {})
        kinds = {f["kind"] for f in out["sensitive_files"]}
        self.assertEqual(kinds, {"env_file", "private_key"})
        self.assertEqual({h["type"] for h in out["secret_hits"]}, {"aws_access_key", "db_connection_string", "private_key"})
        self.assertNotIn(FAKE_KEY, json.dumps(out))

    def test_rate_limit_is_partial_not_fatal(self):
        with mock.patch.object(github_repo_scanner.requests, "get", return_value=resp(403, text="API rate limit exceeded", headers={"X-RateLimit-Remaining": "0"})):
            out = github_repo_scanner.scan_repositories("u", [{"name": "r", "size": 5}], {})
        self.assertTrue(out["rate_limited"])


class Manager(unittest.TestCase):
    def test_one_failure_preserves_others(self):
        ok = lambda i, u: {"status": "success", "data": {"username": i}, "errors": []}
        boom = mock.Mock(side_effect=RuntimeError("kaboom"))
        with mock.patch.dict(collector_manager.COLLECTORS, {"github": ok, "reddit": boom}):
            results, dup = collector_manager.collect_profiles(
                ["https://github.com/a", "https://www.reddit.com/user/bbb", "https://github.com/a", "ftp://x", "https://instagram.com/q"])
        self.assertEqual(dup, 1)
        self.assertEqual([r["platform"] for r in results], ["github", "reddit", "unknown", "instagram"])
        self.assertEqual([r["status"] for r in results], ["success", "error", "error", "unavailable"])
        self.assertIn("kaboom", results[1]["errors"][0])


def prof(platform, ident, **data):
    return {"platform": platform, "identifier": ident, "profile_url": f"https://{platform}.com/{ident}", "status": "success", "errors": [], "data": data}


class Analysis(unittest.TestCase):
    def corr(self, a, b):
        return analysis.analyze([a, b])["correlations"]

    def test_username_alone_is_low(self):
        c = self.corr(prof("github", "samename", username="samename"), prof("reddit", "samename", username="samename"))
        self.assertEqual(c[0]["confidence"], "low")
        self.assertIn("NOT enough", c[0]["statement"])

    def test_username_plus_name_is_medium(self):
        c = self.corr(prof("github", "samename", username="samename", name="Aarav Mehta"),
                      prof("reddit", "samename", username="samename", display_name="Aarav Mehta", bio=None))
        self.assertEqual(c[0]["confidence"], "medium")

    def test_matching_email_is_high(self):
        c = self.corr(prof("github", "abc", username="abc", public_email="a@b.com"),
                      prof("reddit", "xyz", username="xyz", emails_found=["a@b.com"]))
        self.assertEqual(c[0]["confidence"], "high")

    def test_dedup_email_across_platforms_and_no_raw_secret(self):
        gh = prof("github", "abc", username="abc", bio="mail me real@me.com", repositories=[],
                  repo_security={"secret_hits": [{"repo": "r", "path": ".env", "type": "aws_access_key", "label": "AWS access key ID",
                                                  "confidence": "medium", "severity": "high", "line": 1, "preview": "AKIA…<redacted 20 chars>"}],
                                 "sensitive_files": []})
        rd = prof("reddit", "xyz", username="xyz", emails_found=["real@me.com"])
        out = analysis.analyze([gh, rd])
        emails = [f for f in out["findings"] if f["id"] == "email_in_text"]
        self.assertEqual(len(emails), 1)
        self.assertEqual(emails[0]["platforms"], ["github", "reddit"])
        self.assertNotIn("real@me.com", json.dumps(out["findings"]))  # masked
        self.assertTrue(any(f["category"] == "credentials" for f in out["findings"]))
        self.assertTrue(any(c["id"] == "email_plus_credentials" for c in out["exposure_chains"]))
        for c in out["exposure_chains"]:
            self.assertIn("not evidence", c["note"])

    def test_score_deterministic_and_no_success_unknown(self):
        a = analysis.analyze([prof("github", "abc", username="abc", location="Pune")])
        b = analysis.analyze([prof("github", "abc", username="abc", location="Pune")])
        self.assertEqual(a["exposure_score"], b["exposure_score"])
        bad = {"platform": "github", "identifier": "a", "profile_url": "u", "status": "error", "data": {}, "errors": ["x"]}
        self.assertEqual(analysis.analyze([bad])["risk_level"], "unknown")


class AI(unittest.TestCase):
    def report(self):
        from backend.demo_data import DEMO_RESULTS
        r = analysis.analyze(DEMO_RESULTS); r["profile_results"] = DEMO_RESULTS; return r

    def test_fallback_without_key(self):
        os.environ.pop("GEMINI_API_KEY", None); os.environ.pop("GOOGLE_API_KEY", None)
        self.assertEqual(ai_report.generate_ai_report(self.report())["source"], "deterministic")

    def test_gemini_success_and_evidence_is_redacted(self):
        rep = self.report()
        payload = {"summary": "S", "important_findings": ["a"], "cross_platform_exposure": [], "hypothetical_attack_scenarios": ["Hypothetically, x"], "recommendations": ["r"]}
        body = {"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]}
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "k"}), mock.patch.object(ai_report.requests, "post", return_value=resp(200, body)) as post:
            out = ai_report.generate_ai_report(rep)
        self.assertEqual(out["source"], "gemini")
        sent = json.dumps(post.call_args.kwargs["json"])
        self.assertNotIn("S3cretPass", sent); self.assertNotIn("AKIAABC", sent)
        self.assertNotIn("score", {k for k in out})

    def test_bad_gemini_response_falls_back(self):
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "k"}), mock.patch.object(ai_report.requests, "post", return_value=resp(200, {"candidates": []})):
            out = ai_report.generate_ai_report(self.report())
        self.assertEqual(out["source"], "deterministic"); self.assertIn("Gemini unavailable", out["note"])


class Pipeline(unittest.TestCase):
    """Full multi-platform run through the HTTP API with all outbound HTTP mocked."""
    def test_full_scan(self):
        os.environ.pop("GEMINI_API_KEY", None)
        def gh_get(url, **kw):
            if url.endswith("/users/aarav-codes"):
                return resp(200, {"login": "aarav-codes", "name": "Aarav Mehta", "bio": "student", "location": "Pune", "email": None,
                                  "blog": "https://www.reddit.com/user/aarav_codes", "public_repos": 1})
            if url.endswith("/repos"):
                return resp(200, [{"name": "app", "description": "contact aarav.m@gmail.com", "default_branch": "main", "size": 3}])
            if "/events/public" in url:
                return resp(200, [])
            if "/git/trees/" in url:
                return resp(200, {"tree": [{"type": "blob", "path": ".env", "size": 20}]})
            return resp(200, text=f"AWS={FAKE_KEY}")
        def rd_get(url, **kw):
            if url.endswith("about.json"):
                return resp(200, {"data": {"name": "aarav_codes", "subreddit": {"title": "Aarav Mehta", "public_description": "mail aarav.m@gmail.com"}}})
            return resp(200, {"data": {"children": []}})
        route = lambda url, **kw: rd_get(url, **kw) if "reddit.com" in url else gh_get(url, **kw)
        with mock.patch("requests.get", side_effect=route):
            os.environ.pop("X_BEARER_TOKEN", None)
            r = app.test_client().post("/api/scan", json={"profile_urls": [
                "https://github.com/aarav-codes", "https://www.reddit.com/user/aarav_codes", "https://x.com/aaravcodes",
                "https://www.instagram.com/aarav/", "https://www.linkedin.com/in/aarav-mehta"]})
        j = r.get_json()
        self.assertEqual(r.status_code, 200)
        statuses = {p["platform"]: p["status"] for p in j["scan_summary"]["platforms"]}
        self.assertEqual(statuses, {"github": "success", "reddit": "success", "x": "authentication_required",
                                    "instagram": "unavailable", "linkedin": "unavailable"})
        self.assertEqual(j["correlations"][0]["confidence"], "high")  # declared link + matching email
        ids = {f["id"] for f in j["findings"]}
        self.assertTrue({"sensitive_file_env_file", "potential_aws_access_key", "email_in_text"} <= ids)
        self.assertNotIn(FAKE_KEY, json.dumps(j))
        self.assertIn("ai_report", j)

    def test_demo_and_validation(self):
        c = app.test_client()
        self.assertEqual(c.post("/api/scan", json={"demo": True}).status_code, 200)
        self.assertEqual(c.post("/api/scan", json={"profile_urls": []}).status_code, 400)
        self.assertEqual(c.post("/api/scan", json={"profile_urls": ["https://github.com/a"] * 11 + ["https://github.com/b"]}).status_code, 400)
        self.assertEqual(c.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
