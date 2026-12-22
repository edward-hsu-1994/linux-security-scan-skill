"""100% offline mocked unit tests for scripts/skill_repos.py.

Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import datetime
import importlib.util
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
REPOS_PATH = ROOT / "scripts" / "skill_repos.py"
spec = importlib.util.spec_from_file_location("skill_repos", REPOS_PATH)
skill_repos = importlib.util.module_from_spec(spec)
sys.modules["skill_repos"] = skill_repos
spec.loader.exec_module(skill_repos)

NOW = datetime.datetime(2026, 1, 15, tzinfo=datetime.timezone.utc)


def make_finding(
    severity,
    category,
    code,
    title,
    path="",
    detail="",
    ts=None,
    evidence=None,
):
    item = {
        "severity": severity,
        "category": category,
        "code": code,
        "title": title,
    }
    if path:
        item["path"] = path
    if detail:
        item["detail"] = detail
    if evidence:
        item["evidence"] = evidence
    return item


def make_skill(name, slug="", static_count=0):
    return {
        "name": name,
        "path": f"/tmp/skills/{name}",
        "realpath": f"/tmp/skills/{name}",
        "github_repo": slug,
        "source": "git_remote" if slug else "local_only",
        "static_finding_count": static_count,
    }


def make_payload(
    full_name="owner/repo",
    stars=100,
    archived=False,
    disabled=False,
    created_at="2020-01-01T00:00:00Z",
):
    return {
        "full_name": full_name,
        "stargazers_count": stars,
        "archived": archived,
        "disabled": disabled,
        "created_at": created_at,
    }


def http_error(code):
    return urllib.error.HTTPError(
        "https://api.github.com/repos/owner/repo", code, "err", {}, None
    )


class TestGitHubGateway(unittest.TestCase):
    def test_url_allowlist_rejects_non_https_hosts_ports_and_userinfo(self):
        self.assertEqual(
            skill_repos._validate_https_url("https://api.github.com/repos/owner/repo"),
            "https://api.github.com/repos/owner/repo",
        )
        for bad in (
            "http://api.github.com/repos/owner/repo",
            "https://evil.example/repos/owner/repo",
            "https://user:pass@api.github.com/repos/owner/repo",
            "https://token@api.github.com/repos/owner/repo",
            "https://api.github.com:8443/repos/owner/repo",
            "https://api.osv.dev/v1/query",
            "",
        ):
            with self.assertRaises(ValueError, msg=bad):
                skill_repos._validate_https_url(bad)

    def test_redirect_handler_allows_api_github_only(self):
        handler = skill_repos._AllowlistRedirectHandler()
        req = mock.Mock(full_url="https://api.github.com/repos/owner/repo")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/x")
        with self.assertRaises(ValueError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://api.github.com/x")

    def test_https_request_sends_unauthenticated_public_headers_only(self):
        captured = {}
        fake_opener = mock.Mock()
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.geturl.return_value = "https://api.github.com/repos/owner/repo"
        fake_resp.read.return_value = b'{"stargazers_count": 12}'
        fake_opener.open.return_value = fake_resp

        with mock.patch("urllib.request.build_opener", return_value=fake_opener) as build:
            raw = skill_repos._https_request(
                "https://api.github.com/repos/owner/repo", version="1.2.0"
            )

        self.assertEqual(raw, b'{"stargazers_count": 12}')
        self.assertIsInstance(build.call_args[0][0], skill_repos._AllowlistRedirectHandler)
        req = fake_opener.open.call_args[0][0]
        captured = {k.lower(): v for k, v in req.headers.items()}
        self.assertEqual(req.get_method(), "GET")
        self.assertIsNone(req.data)
        self.assertEqual(captured["user-agent"], "linux-security-scan/1.2.0")
        self.assertEqual(captured["accept"], "application/vnd.github+json")
        self.assertEqual(captured["x-github-api-version"], "2022-11-28")
        self.assertNotIn("authorization", captured)
        self.assertNotIn("cookie", captured)

    def test_https_request_enforces_response_size_and_final_url_checks(self):
        fake_opener = mock.Mock()
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.geturl.return_value = "https://api.github.com/repos/owner/repo"
        fake_resp.read.return_value = b"x" * 2048
        fake_opener.open.return_value = fake_resp
        with mock.patch("urllib.request.build_opener", return_value=fake_opener):
            with self.assertRaises(ValueError):
                skill_repos._https_request(
                    "https://api.github.com/repos/owner/repo", version="1.2.0", max_bytes=1024
                )

        fake_resp.geturl.return_value = "https://evil.example/repos/owner/repo"
        fake_resp.read.return_value = b"{}"
        with mock.patch("urllib.request.build_opener", return_value=fake_opener):
            with self.assertRaises(ValueError):
                skill_repos._https_request(
                    "https://api.github.com/repos/owner/repo", version="1.2.0"
                )

    def test_owner_repo_validation_and_api_url_construction(self):
        self.assertTrue(skill_repos.validate_owner_repo("a", "b"))
        self.assertTrue(skill_repos.validate_owner_repo("Owner-1", "repo.name_1"))
        self.assertEqual(skill_repos.parse_owner_repo("owner/repo"), ("owner", "repo"))
        for owner, repo in (
            ("-bad", "repo"),
            ("bad-", "repo"),
            ("owner with space", "repo"),
            ("a" * 40, "repo"),
            ("owner", ".."),
            ("owner", "."),
            ("owner", "a/b"),
            ("owner", "r" * 101),
            ("owner", "bad?query"),
        ):
            self.assertFalse(skill_repos.validate_owner_repo(owner, repo), f"{owner}/{repo}")
        self.assertIsNone(skill_repos.parse_owner_repo("owner"))
        self.assertIsNone(skill_repos.parse_owner_repo("owner/repo/extra"))

        with mock.patch.object(skill_repos, "_https_json", return_value={}) as mocked:
            skill_repos._fetch_repo_payload("owner", "repo", "1.2.0")
        mocked.assert_called_once_with(
            "https://api.github.com/repos/owner/repo",
            version="1.2.0",
            timeout=skill_repos.API_TIMEOUT,
            max_bytes=skill_repos.API_MAX_BYTES,
        )
        with mock.patch.object(skill_repos, "_https_json") as mocked:
            with self.assertRaises(ValueError):
                skill_repos._fetch_repo_payload("owner", "bad?x=1", "1.2.0")
            mocked.assert_not_called()


class TestTrustTiersAndEvaluation(unittest.TestCase):
    def test_star_tiers_and_age_days(self):
        self.assertEqual(skill_repos.star_trust_tier(500), "high")
        self.assertEqual(skill_repos.star_trust_tier(499), "moderate")
        self.assertEqual(skill_repos.star_trust_tier(50), "moderate")
        self.assertEqual(skill_repos.star_trust_tier(49), "low")
        self.assertEqual(skill_repos.star_trust_tier(10), "low")
        self.assertEqual(skill_repos.star_trust_tier(9), "very_low")
        self.assertEqual(skill_repos.star_trust_tier(0), "very_low")
        self.assertEqual(
            skill_repos.compute_age_days("2025-01-01T00:00:00Z", NOW),
            379,
        )
        self.assertEqual(
            skill_repos.compute_age_days("2026-01-01T00:00:00Z", NOW),
            14,
        )
        self.assertIsNone(skill_repos.compute_age_days("", NOW))

    def test_evaluate_payload_flags_new_repo(self):
        res = skill_repos._evaluate_repo_payload(
            "owner/repo",
            make_payload(stars=5, created_at="2026-01-01T00:00:00Z"),
            NOW,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["trust_tier"], "very_low")
        self.assertTrue(res["new_repo"])
        self.assertEqual(res["age_days"], 14)


class TestCheckSkillRepos(unittest.TestCase):
    def _run(self, skills, fetch, offline=False, strict_privacy=False):
        skipped = []
        with mock.patch.object(skill_repos, "_fetch_repo_payload", side_effect=fetch):
            report, findings = skill_repos.check_skill_repos(
                skills,
                version="1.2.0",
                offline=offline,
                strict_privacy=strict_privacy,
                make_finding=make_finding,
                record_skipped_tier2=skipped.append,
                now=NOW,
            )
        return report, findings, skipped

    def test_archived_disabled_transferred_and_404_findings(self):
        skills = [
            make_skill("archived-skill", "owner/archived"),
            make_skill("disabled-skill", "owner/disabled"),
            make_skill("moved-skill", "owner/moved"),
            make_skill("missing-skill", "owner/missing"),
        ]

        def fetch(owner, repo, version):
            if repo == "archived":
                return make_payload(full_name="owner/archived", stars=100, archived=True)
            if repo == "disabled":
                return make_payload(full_name="owner/disabled", stars=100, disabled=True)
            if repo == "moved":
                return make_payload(full_name="newowner/newrepo", stars=100)
            if repo == "missing":
                raise http_error(404)
            raise AssertionError("unexpected repo")

        report, findings, _ = self._run(skills, fetch)
        self.assertEqual(report["mode"], "online")
        self.assertEqual(report["checked"], 4)
        self.assertFalse(report["rate_limited"])
        by_code = {f["code"]: f for f in findings}
        self.assertEqual(by_code["skill_repo_archived"]["severity"], skill_repos.LOW)
        self.assertEqual(by_code["skill_repo_disabled"]["severity"], skill_repos.HIGH)
        self.assertEqual(by_code["skill_repo_transferred"]["severity"], skill_repos.LOW)
        self.assertEqual(by_code["skill_repo_not_found"]["severity"], skill_repos.MEDIUM)
        self.assertIn(
            "private GitHub repositories also return 404",
            by_code["skill_repo_not_found"]["detail"],
        )
        self.assertTrue(all(f["category"] == "agent" for f in findings))
        self.assertEqual(skills[0]["trust"]["status"], "ok")
        self.assertTrue(skills[0]["trust"]["archived"])
        self.assertTrue(skills[1]["trust"]["disabled"])
        self.assertEqual(skills[3]["trust"]["status"], "not_found")
        self.assertIsNone(skills[3]["trust"]["stars"])

    def test_low_trust_combined_with_static_findings_escalates(self):
        skills = [
            make_skill("low-stars-static", "owner/low1", static_count=2),
            make_skill("low-stars-clean", "owner/low2", static_count=0),
            make_skill("new-static", "owner/new1", static_count=1),
            make_skill("high-static", "owner/high1", static_count=3),
        ]

        def fetch(owner, repo, version):
            if repo == "low1":
                return make_payload(full_name="owner/low1", stars=9)
            if repo == "low2":
                return make_payload(full_name="owner/low2", stars=2)
            if repo == "new1":
                return make_payload(
                    full_name="owner/new1", stars=500, created_at="2026-01-01T00:00:00Z"
                )
            if repo == "high1":
                return make_payload(full_name="owner/high1", stars=1000)
            raise AssertionError("unexpected repo")

        _, findings, _ = self._run(skills, fetch)
        escalations = [f for f in findings if f["code"] == "skill_repo_low_trust_with_findings"]
        paths = {f["path"] for f in escalations}
        self.assertIn("/tmp/skills/low-stars-static", paths)
        self.assertIn("/tmp/skills/new-static", paths)
        self.assertNotIn("/tmp/skills/low-stars-clean", paths)
        self.assertNotIn("/tmp/skills/high-static", paths)
        self.assertTrue(all(f["severity"] == skill_repos.MEDIUM for f in escalations))

    def test_rate_limit_403_and_429_halts_remaining_queries(self):
        for code in (403, 429):
            with self.subTest(code=code):
                skills = [
                    make_skill("s1", "a/one"),
                    make_skill("s2", "b/two"),
                    make_skill("s3", "c/three"),
                ]
                calls = []

                def fetch(owner, repo, version):
                    calls.append(repo)
                    raise http_error(code)

                report, findings, _ = self._run(skills, fetch)
                self.assertEqual(len(calls), 1)
                self.assertTrue(report["rate_limited"])
                self.assertEqual(report["checked"], 1)
                self.assertTrue(any("rate limit" in n.lower() for n in report["coverage_notes"]))
                self.assertTrue(all(s["repo_status"] == "rate_limited" for s in skills))
                self.assertEqual(findings, [])

    def test_shared_repo_dedup_case_insensitive(self):
        skills = [
            make_skill("one", "Owner/Repo"),
            make_skill("two", "owner/repo"),
        ]
        calls = []

        def fetch(owner, repo, version):
            calls.append(f"{owner}/{repo}")
            return make_payload(full_name="Owner/Repo", stars=75)

        report, _, _ = self._run(skills, fetch)
        self.assertEqual(report["unique_repos"], 1)
        self.assertEqual(report["checked"], 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(skills[0]["trust"]["trust_tier"], "moderate")
        self.assertEqual(skills[1]["trust"]["trust_tier"], "moderate")

    def test_max_repo_checks_cap_marks_remaining_as_skipped(self):
        self.assertEqual(skill_repos.DEFAULT_MAX_REPOS, 40)
        self.assertEqual(skill_repos.MAX_REPO_CHECKS, 40)
        skills = [
            make_skill("s1", "a/one"),
            make_skill("s2", "b/two"),
            make_skill("s3", "c/three"),
        ]

        def fetch(owner, repo, version):
            return make_payload(full_name=f"{owner}/{repo}", stars=100)

        with mock.patch.object(skill_repos, "DEFAULT_MAX_REPOS", 2):
            report, _, _ = self._run(skills, fetch)
        self.assertEqual(report["checked"], 2)
        self.assertEqual(skills[2]["repo_status"], "skipped_cap")
        self.assertTrue(any("capped" in n.lower() for n in report["coverage_notes"]))

    def test_very_low_stars_emitted_and_skipped_for_self_scanner_and_builtin(self):
        normal = make_skill("low-normal", "owner/low")
        self_skill = make_skill("low-self", "owner/self")
        builtin_skill = make_skill("low-builtin", "owner/builtin")
        self_skill["self_scanner"] = True
        builtin_skill["source"] = "builtin"
        skills = [normal, self_skill, builtin_skill]

        def fetch(owner, repo, version):
            return make_payload(full_name=f"{owner}/{repo}", stars=9)

        _, findings, _ = self._run(skills, fetch)
        very_low = [f for f in findings if f["code"] == "skill_repo_very_low_stars"]
        self.assertEqual(len(very_low), 1)
        self.assertEqual(very_low[0]["severity"], skill_repos.LOW)
        self.assertEqual(very_low[0]["path"], "/tmp/skills/low-normal")
        self.assertEqual(very_low[0]["evidence"]["stars"], 9)
        self.assertTrue(all(f["category"] == "agent" for f in very_low))

    def test_offline_and_strict_privacy_make_zero_network_requests(self):
        with mock.patch.object(skill_repos, "_fetch_repo_payload", side_effect=AssertionError("network")):
            skills = [make_skill("off", "owner/repo")]
            skipped = []
            report, findings = skill_repos.check_skill_repos(
                skills,
                version="1.2.0",
                offline=True,
                strict_privacy=False,
                make_finding=make_finding,
                record_skipped_tier2=skipped.append,
                now=NOW,
            )
            self.assertEqual(report["mode"], "offline")
            self.assertEqual(report["checked"], 0)
            self.assertEqual(skipped, [])
            self.assertEqual(skills[0]["repo_status"], "skipped_offline")
            self.assertEqual(findings, [])

        with mock.patch.object(skill_repos, "_fetch_repo_payload", side_effect=AssertionError("network")):
            skills = [make_skill("strict", "owner/repo")]
            skipped = []
            report, findings = skill_repos.check_skill_repos(
                skills,
                version="1.2.0",
                offline=True,
                strict_privacy=True,
                make_finding=make_finding,
                record_skipped_tier2=skipped.append,
                now=NOW,
            )
            self.assertEqual(report["mode"], "strict-privacy-offline")
            self.assertEqual(report["checked"], 0)
            self.assertEqual(skipped, ["skill_repo_network_queries"])
            self.assertEqual(skills[0]["repo_status"], "skipped_strict_privacy")
            self.assertEqual(findings, [])

    def test_no_github_provenance_emits_no_queries_and_note(self):
        skills = [make_skill("local", "")]
        calls = []
        with mock.patch.object(skill_repos, "_fetch_repo_payload", side_effect=lambda *a, **k: calls.append(a)):
            report, findings = skill_repos.check_skill_repos(
                skills,
                version="1.2.0",
                offline=False,
                strict_privacy=False,
                make_finding=make_finding,
                record_skipped_tier2=lambda _p: None,
                now=NOW,
            )
        self.assertEqual(report["mode"], "online")
        self.assertEqual(report["unique_repos"], 0)
        self.assertEqual(calls, [])
        self.assertEqual(findings, [])
        self.assertTrue(any("no discovered" in n.lower() for n in report["coverage_notes"]))

    def test_error_status_does_not_emit_finding(self):
        def fetch(owner, repo, version):
            raise urllib.error.URLError("boom")

        skills = [make_skill("err", "owner/repo")]
        report, findings, _ = self._run(skills, fetch)
        self.assertEqual(report["checked"], 1)
        self.assertEqual(skills[0]["repo_status"], "error")
        self.assertEqual(findings, [])
        self.assertTrue(any("failed" in n.lower() for n in report["coverage_notes"]))

    def test_finding_evidence_contains_no_raw_urls(self):
        skills = [make_skill("disabled", "owner/repo")]

        def fetch(owner, repo, version):
            return make_payload(full_name="owner/repo", stars=100, disabled=True)

        _, findings, _ = self._run(skills, fetch)
        blob = json.dumps(findings)
        self.assertNotIn("https://", blob)
        self.assertEqual(findings[0]["evidence"]["repo"], "owner/repo")


if __name__ == "__main__":
    unittest.main()
