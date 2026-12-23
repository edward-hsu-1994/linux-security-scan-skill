"""Unit, integration, privacy-boundary, and determinism tests for scripts/render_report.py."""

from __future__ import annotations

import ast
import contextlib
import copy
import getpass
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
RENDER_PATH = SCRIPTS / "render_report.py"
FIXTURE_SCAN = ROOT / "tests" / "fixtures" / "report_example_scan.json"
FIXTURE_TRIAGE = ROOT / "tests" / "fixtures" / "report_example_triage.json"
EXAMPLE_HTML = ROOT / "report-example.html"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
import render_report as rr  # noqa: E402
import scan  # noqa: E402

SECRETS = [
    "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4",
    "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
]

SECTION_CONTROLS_EN = [
    "SELinux / AppArmor",
    "Firewall",
    "Kernel Hardening & Taint",
    "Accounts & PAM",
    "SSH Daemon",
    "Containers & Exposed Ports",
]


def minimal_scan(findings=None, **overrides):
    doc = {
        "meta": {
            "version": "1.4.0", "scan_time": "2026-12-20 10:15:00", "duration_sec": 1.0,
            "hostname": "prod-api-01", "user": "ubuntu", "uid": 0, "root": True, "os": "Linux",
            "strict_privacy": False, "deep": True, "packages": False,
            "skill_repos": False, "check_skill_repos": False, "since_days": 14,
            "credential_files_opened": 0, "blocked_reads": [], "skipped_tier2": [],
            "warnings": [], "verdict": "No Compromise Detected",
            "counts": {"high": 0, "medium": 0, "low": 0, "info": 0},
            "stats": {
                "processes_inspected": 10, "processes_unreadable_exe": 0,
                "staging_files_checked": 5, "staging_truncated": False,
                "webroot_files_checked": 4, "systemd_units": 2, "cron_files": 1,
                "listeners": 1, "containers": 0, "kernel_modules": 5, "agent_skills": 0,
                "deep_package_verify": {"ran": True, "tool": "dpkg -V", "modified_binaries": []},
            },
        },
        "baseline": {
            "distro": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-51-generic", "arch": "x86_64",
            "virtualization": "kvm", "in_container": False, "container_type": "none",
            "selinux": "not installed", "apparmor": "enabled", "firewall": "ufw (status: active)",
            "aslr": 2, "kptr_restrict": 1, "dmesg_restrict": 1, "ptrace_scope": 1,
            "ip_forward": 1, "kernel_tainted": 0,
            "sshd": {"permit_root_login": "no", "password_auth": "no", "ports": ["22"]},
            "uid0_users": ["root"], "shell_users_count": 2, "authorized_keys_count": 1,
        },
        "findings": findings or [],
        "recent": [],
        "timelines": [],
        "agent_skills": {"summary": {}, "skills": []},
        "diff": None,
    }
    doc.update(overrides)
    return doc


def minimal_triage(**overrides):
    doc = {"schema_version": 1, "language": "en"}
    doc.update(overrides)
    return doc


def finding_doc(severity="medium", title="Example finding", code="code_a", category="baseline",
                path="/tmp/example.txt", **extra):
    f = {"severity": severity, "category": category, "code": code, "title": title}
    if path is not None:
        f["path"] = path
    f.update(extra)
    f["finding_key"] = rr.finding_key(f)
    return f


def load_fixture():
    return (json.loads(FIXTURE_SCAN.read_text(encoding="utf-8")),
            json.loads(FIXTURE_TRIAGE.read_text(encoding="utf-8")))


class _ProcResult:
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeStdin:
    def __init__(self, data):
        self.buffer = io.BytesIO(data)


def run_subprocess(args, stdin_bytes=None, env=None):
    proc_env = dict(os.environ)
    if env:
        proc_env.update(env)
    return subprocess.run(
        [sys.executable, str(RENDER_PATH)] + list(args),
        input=stdin_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=proc_env, timeout=30,
    )


def run_inproc(args, stdin_bytes=None):
    raw_out = io.BytesIO()
    raw_err = io.BytesIO()
    out = io.TextIOWrapper(raw_out, encoding="utf-8", write_through=True)
    err = io.TextIOWrapper(raw_err, encoding="utf-8", write_through=True)
    old = sys.stdin, sys.stdout, sys.stderr, sys.argv
    sys.stdin = _FakeStdin(stdin_bytes or b"")
    sys.stdout = out
    sys.stderr = err
    sys.argv = [str(RENDER_PATH)] + list(args)
    code = 0
    try:
        code = rr.main(list(args))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
    finally:
        out.flush()
        err.flush()
        sys.stdin, sys.stdout, sys.stderr, sys.argv = old
    return _ProcResult(0 if code is None else int(code), raw_out.getvalue(), raw_err.getvalue())


def run_cli(args, stdin_bytes=None, env=None):
    if env is not None:
        return run_subprocess(args, stdin_bytes=stdin_bytes, env=env)
    return run_inproc(args, stdin_bytes=stdin_bytes)


def render_doc(scan_doc, triage=None, fmt="html", lang="en", title=None):
    args = ["--format", fmt, "--lang", lang]
    if title is not None:
        args += ["--title", title]
    with tempfile.TemporaryDirectory() as d:
        if triage is not None:
            tp = Path(d) / "triage.json"
            tp.write_text(json.dumps(triage), encoding="utf-8")
            args += ["--triage-json", str(tp)]
        proc = run_inproc(args, stdin_bytes=json.dumps(scan_doc).encode("utf-8"))
    if proc.returncode != 0:
        raise AssertionError(proc.stderr.decode("utf-8", "replace"))
    return proc.stdout.decode("utf-8")


def _walk_shuffle(value):
    if isinstance(value, dict):
        return {k: _walk_shuffle(value[k]) for k in reversed(list(value.keys()))}
    if isinstance(value, list):
        return [_walk_shuffle(v) for v in reversed(value)]
    return value


class _IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.tags = []
        self.scripts = []
        self.attrs = []
        self._script = None

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        self.tags.append(tag)
        self.attrs.append((tag, d))
        if "id" in d:
            self.ids.append(d["id"])
        if tag == "script":
            self._script = []

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._script is not None:
            self.scripts.append("".join(self._script))
            self._script = None


def html_section(html_doc, sid):
    marker = '<section id="%s"' % sid
    start = html_doc.index(marker)
    nxt = re.search(r'<section id=|</main>', html_doc[start + 1:])
    end = start + 1 + (nxt.start() if nxt else len(html_doc))
    return html_doc[start:end]


def baseline_row(view, control):
    return next(r for r in view["baseline_rows"] if r["control"] == control)


class TestLocalization(unittest.TestCase):
    def test_dictionary_key_sets_match_and_required_labels(self):
        en = rr.LABELS["en"]
        zh = rr.LABELS["zh-TW"]
        self.assertEqual(set(en), set(zh))
        for key in en:
            self.assertTrue(en[key].strip(), key)
            self.assertTrue(zh[key].strip(), key)
        required = {
            "report_title", "verdict_label", "verdict_clean", "verdict_review", "verdict_compromised",
            "confidence", "high", "medium", "low", "secrets_opened", "kpi_vulns_updates",
            "kpi_runtime", "coverage", "baseline_diff", "section_1", "section_2", "section_3",
            "section_4", "section_5", "section_6", "section_7", "immediate_remediation",
            "credential_rotation", "optional_hardening", "agent_skill_review", "read_only_boundary",
            "pkg_skipped", "pkg_verdict_isolation_caveat", "skills_empty", "skills_skipped",
            "ir_caution", "ir_step1_title", "ir_step1_body", "ir_step2_title", "ir_step2_body",
            "ir_step3_title", "ir_step3_sub1", "ir_step3_sub2", "ir_step3_sub3",
            "ir_step4_title", "ir_step4_body", "search_placeholder", "copy", "copied",
            "copy_failed", "evidence", "triage_assessment", "recommended_action",
        }
        self.assertTrue(required <= set(en), sorted(required - set(en)))
        exact = {
            "report_title": ("Linux Server Security Scan Report", "Linux 伺服器資安掃描報告"),
            "verdict_label": ("Verdict", "判定"),
            "verdict_clean": ("No Compromise Detected", "未偵測到入侵跡象"),
            "verdict_review": ("Needs Manual Review", "需要人工複核"),
            "verdict_compromised": ("Likely Compromised", "疑似已遭入侵"),
            "secrets_opened": ("Secrets Opened", "已開啟機密檔案"),
            "kpi_vulns_updates": ("Vulns / OS Sec Updates", "弱點／系統安全更新"),
            "kpi_runtime": ("Scan Runtime", "掃描耗時"),
            "coverage": ("Scan Coverage", "掃描涵蓋範圍"),
            "baseline_diff": ("Baseline Diff", "系統基線差異"),
            "section_1": ("1. Host & Security Baseline", "1. 主機與系統安全基線"),
            "section_2": ("2. Findings", "2. 異常與注意事項"),
            "section_3": ("3. Timeline & Recent Context", "3. 時間軸與近期脈絡"),
            "section_4": ("4. Package Inventory, CVEs & Pending Updates", "4. 套件盤點、CVE 與待安裝更新"),
            "section_5": ("5. Agent Skills & GitHub Provenance", "5. Agent Skills 與 GitHub 來源"),
            "section_6": ("6. Recommended Next Steps", "6. 建議後續步驟"),
            "section_7": ("7. Incident Response & Containment Guide", "7. 事件應變與遏制指南"),
            "immediate_remediation": ("Immediate Remediation", "立即處置與修復"),
            "credential_rotation": ("Credential & Key Rotation", "憑證與金鑰輪換"),
            "optional_hardening": ("Optional Hardening", "選擇性系統強化"),
            "agent_skill_review": ("Agent Skill Review", "AI Agent Skill 審查"),
        }
        for key, (en_val, zh_val) in exact.items():
            self.assertEqual(en[key], en_val, key)
            self.assertEqual(zh[key], zh_val, key)
        self.assertIn("--no-packages", en["pkg_skipped"])
        self.assertIn("--no-packages", zh["pkg_skipped"])
        self.assertIn("Likely Compromised", en["pkg_verdict_isolation_caveat"])
        self.assertIn("疑似已遭入侵", zh["pkg_verdict_isolation_caveat"])
        self.assertIn("HIGH", en["kpi_high_sub_zero"])
        self.assertIn("HIGH", zh["kpi_high_sub_zero"])
        self.assertIn("先遏制再清理", zh["ir_caution"])

    def test_zh_tw_report_translates_labels_but_keeps_tokens(self):
        scan_doc = minimal_scan([finding_doc(severity="high")])
        md = render_doc(scan_doc, fmt="markdown", lang="zh-TW")
        self.assertIn("Linux 伺服器資安掃描報告", md)
        self.assertIn("需要人工複核", md)
        self.assertIn("HIGH: 1 | MEDIUM: 0 | LOW: 0", md)
        self.assertIn("2. 異常與注意事項", md)
        self.assertNotIn("2. Findings", md)
        self.assertIn("[!WARNING]", md)
        self.assertIn("## 6. 建議後續步驟", md)
        for marker in ("[!WARNING]", "[!IMPORTANT]", "[!TIP]"):
            self.assertIn(marker, md)
        html_doc = render_doc(scan_doc, fmt="html", lang="zh-TW")
        self.assertIn("全部 (1)", html_doc)
        self.assertIn("HIGH (1)", html_doc)
        self.assertIn(">HIGH</div>", html_doc)
        self.assertIn(">MEDIUM</div>", html_doc)
        self.assertIn(">LOW</div>", html_doc)

    def test_triage_language_mismatch_rejected(self):
        scan_doc = minimal_scan()
        triage = minimal_triage(language="zh-TW")
        with self.assertRaises(rr.ReportError) as ctx:
            rr.validate_triage_document(triage, "en")
        self.assertEqual(ctx.exception.code, 4)
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                     "--lang", "zh-TW"])
        self.assertEqual(p.returncode, 4)


class TestStrictJsonAndValidation(unittest.TestCase):
    def test_reject_duplicate_keys_and_constants(self):
        with self.assertRaises(rr.JsonContractError) as ctx:
            json.loads('{"a":1,"a":2}', object_pairs_hook=rr.reject_duplicate_object_keys)
        self.assertEqual(str(ctx.exception), "duplicate object key")
        with self.assertRaises(rr.JsonContractError):
            json.loads('{"a":{"b":1,"b":2}}', object_pairs_hook=rr.reject_duplicate_object_keys)
        for raw in ('{"a":NaN}', '{"a":Infinity}', '{"a":-Infinity}'):
            with self.assertRaises(rr.JsonContractError):
                json.loads(raw, parse_constant=rr.reject_json_constant)

    def test_validate_scan_required_shapes_and_severity(self):
        bad_docs = [
            [],
            {"meta": {}, "baseline": {}, "findings": "nope"},
            {"meta": {}, "findings": []},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "info", "code": "b", "title": "c"}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "critical", "category": "a", "code": "b", "title": "c"}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "low", "category": 1, "code": "b", "title": "c"}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "low", "category": "a", "code": "b", "title": "c", "detail": {"x": 1}}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "low", "category": "a", "code": "b", "title": "c", "evidence": "x"}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "low", "category": "a", "code": "b", "title": "c", "ts": True}]},
            {"meta": {}, "baseline": {}, "findings": [{"severity": "low", "category": "a", "code": "b", "title": "c", "ts_str": 5}]},
            {"meta": {"credential_files_opened": 1}, "baseline": {}, "findings": []},
            {"meta": {}, "baseline": {}, "findings": [], "diff": "nope"},
            {"meta": {}, "baseline": {}, "findings": [], "packages": []},
            {"meta": {}, "baseline": {}, "findings": [], "agent_skills": []},
            {"meta": {}, "baseline": {}, "findings": [], "recent": {}},
            {"meta": {}, "baseline": {}, "findings": [], "timelines": {}},
        ]
        for doc in bad_docs:
            with self.assertRaises(rr.ReportError, msg=repr(doc)) as ctx:
                rr.validate_scan_document(doc)
            self.assertEqual(ctx.exception.code, 4)

    def test_case_insensitive_severity_and_info_filtering(self):
        info = finding_doc(severity="Info", code="sshd_directive_overridden", title="Override")
        scan_doc = minimal_scan([finding_doc(severity="MeDiUm"), info])
        rr.validate_scan_document(scan_doc)
        triage = minimal_triage(finding_assessments=[{
            "finding_key": info["finding_key"], "assessment": "Informational override.",
        }])
        view = rr.normalize_report(scan_doc, triage, "en", None)
        self.assertEqual(view["counts"], {"HIGH": 0, "MEDIUM": 1, "LOW": 0})
        self.assertEqual(view["findings_total"], 1)
        self.assertEqual([f["severity"] for f in view["findings"]], ["MEDIUM"])
        self.assertEqual(view["warnings"], [])
        html_doc = rr.render_html(view)
        self.assertIn("All (1)", html_doc)
        self.assertIn("MEDIUM (1)", html_doc)
        self.assertNotIn("All (2)", html_doc)

    def test_mismatched_null_and_nonstring_finding_keys_rejected(self):
        f = finding_doc()
        for bad in ("f_" + "0" * 64, None, 123, ""):
            doc = minimal_scan([dict(f, finding_key=bad)])
            with self.assertRaises(rr.ReportError, msg=repr(bad)) as ctx:
                rr.validate_scan_document(doc)
            self.assertEqual(ctx.exception.code, 4)

    def test_legacy_scan_without_keys_accepted(self):
        f = finding_doc()
        f.pop("finding_key")
        rr.validate_scan_document(minimal_scan([f]))
        view = rr.normalize_report(minimal_scan([f]), None, "en", None)
        self.assertEqual(view["findings"][0]["finding_key"], rr.finding_key(f))
        self.assertEqual(view["counts"]["MEDIUM"], 1)

    def test_triage_schema_strictness_and_linux_next_steps(self):
        good = {
            "schema_version": 1, "language": "en", "verdict": "Needs Manual Review",
            "confidence": "Medium", "verdict_summary": "Summary.",
            "confidence_reason": "Reason.", "suspected_compromise_time": "None identified",
            "finding_assessments": [{
                "finding_key": "f_" + "a" * 64, "disposition": "needs_review",
                "assessment": "Assessed.", "recommended_action": "Review.",
            }],
            "recommended_next_steps": {
                "immediate_remediation": ["Do this."],
                "credential_rotation": ["Rotate."],
                "optional_hardening": ["Harden."],
                "agent_skill_review": ["Review skills."],
            },
        }
        rr.validate_triage_document(good, "en")
        mutations = [
            {"schema_version": True}, {"schema_version": 2}, {"schema_version": "1"},
            {"language": "fr"}, {"verdict": "Compromised"}, {"confidence": "Very High"},
            {"verdict_summary": ""}, {"verdict_summary": "x" * 1201},
            {"confidence_reason": None}, {"suspected_compromise_time": ""},
            {"unknown": 1},
            {"finding_assessments": [{"finding_key": "abc", "assessment": "x"}]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64, "assessment": "x", "disposition": "bad"}]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64, "assessment": "x", "extra": 1}]},
            {"finding_assessments": [
                {"finding_key": "f_" + "a" * 64, "assessment": "x"},
                {"finding_key": "f_" + "a" * 64, "assessment": "y"},
            ]},
            {"finding_assessments": [{"finding_key": "f_" + "a" * 64}]},
            {"finding_assessments": "nope"},
            {"recommended_next_steps": []},
            {"recommended_next_steps": {"immediate_remediation": ["x"], "extra": []}},
            {"recommended_next_steps": {"agent_skill_review": "nope"}},
            {"recommended_next_steps": {"agent_skill_review": [""]}},
            {"recommended_next_steps": {"immediate_remediation": ["x" * 1001]}},
            {"recommended_next_steps": {"agent_skill_review": ["x"] * 21}},
        ]
        for mut in mutations:
            doc = copy.deepcopy(good)
            doc.update(mut)
            with self.assertRaises(rr.ReportError, msg=repr(mut)) as ctx:
                rr.validate_triage_document(doc, "en")
            self.assertEqual(ctx.exception.code, 4)

    def test_duplicate_and_unknown_json_keys_never_leak_to_stderr(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            token = SECRETS[0]
            dup = d / "dup.json"
            dup.write_text(
                '{"%s": 1, "%s": 2, "meta": {}, "baseline": {}, "findings": []}' % (token, token),
                encoding="utf-8",
            )
            p = run_cli(["--scan-json", str(dup)])
            self.assertEqual(p.returncode, 4)
            self.assertIn("duplicate object key", p.stderr.decode("utf-8"))
            self.assertNotIn(token, p.stderr.decode("utf-8"))
            self.assertNotIn(token, p.stdout.decode("utf-8"))
            triage_cases = [
                ({"schema_version": 1, "language": "en", token: True}, "triage unknown property"),
                ({"schema_version": 1, "language": "en", "finding_assessments": [
                    {"finding_key": "f_" + "a" * 64, "assessment": "x", token: 1},
                ]}, "triage.finding_assessments[0] unknown property"),
                ({"schema_version": 1, "language": "en", "recommended_next_steps": {token: []}},
                 "triage.recommended_next_steps unknown property"),
            ]
            for idx, (doc, expected) in enumerate(triage_cases):
                tp = d / ("triage-%d.json" % idx)
                tp.write_text(json.dumps(doc), encoding="utf-8")
                p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(tp)])
                self.assertEqual(p.returncode, 4, expected)
                err = p.stderr.decode("utf-8")
                self.assertIn(expected, err)
                self.assertNotIn(token, err)
                self.assertNotIn(token, p.stdout.decode("utf-8"))


class TestFindingKeysAndNormalization(unittest.TestCase):
    def test_finding_key_invariance_and_sensitivity(self):
        base = {"category": "ssh", "code": "x", "path": "/a", "title": "T",
                "severity": "low", "ts": 1, "detail": "d", "evidence": {"a": 1}}
        key = rr.finding_key(base)
        self.assertRegex(key, r"^f_[0-9a-f]{64}$")
        self.assertEqual(key, rr.finding_key(dict(base)))
        self.assertEqual(key, rr.finding_key(dict(
            base, severity="high", ts=99, detail="other", evidence={"z": 1})))
        for field, val in (("category", "other"), ("code", "y"), ("path", "/b"), ("title", "U")):
            changed = dict(base)
            changed[field] = val
            self.assertNotEqual(key, rr.finding_key(changed), field)
        if hasattr(scan, "finding_key"):
            self.assertEqual(key, scan.finding_key(base))

    def test_ordering_independent_of_input_order_and_meta_counts(self):
        f1 = finding_doc(severity="low", code="low_a")
        f2 = finding_doc(severity="high", code="high_b")
        f3 = finding_doc(severity="medium", code="med_c")
        doc_a = minimal_scan([f1, f2, f3])
        doc_b = minimal_scan([f3, f1, f2])
        doc_b["meta"]["counts"] = {"high": 99, "medium": 99, "low": 99, "info": 0}
        doc_b["meta"]["verdict"] = "Likely Compromised"
        view_a = rr.normalize_report(doc_a, None, "en", None)
        view_b = rr.normalize_report(doc_b, None, "en", None)
        self.assertEqual([f["code"] for f in view_a["findings"]], ["high_b", "med_c", "low_a"])
        self.assertEqual([f["code"] for f in view_b["findings"]], ["high_b", "med_c", "low_a"])
        self.assertEqual(view_a["counts"], {"HIGH": 1, "MEDIUM": 1, "LOW": 1})
        self.assertEqual(view_b["verdict_key"], "review")
        html_doc = rr.render_html(rr.normalize_report(
            minimal_scan([finding_doc(severity="high")]), None, "en", None))
        self.assertIn('<div class="kpi-label">HIGH</div><div class="kpi-value">1</div>', html_doc)
        self.assertIn("HIGH (1)", html_doc)
        self.assertIn("MEDIUM (0)", html_doc)

    def test_verdict_and_confidence_defaults(self):
        clean = rr.normalize_report(minimal_scan([]), None, "en", None)
        self.assertEqual(clean["verdict_key"], "clean")
        self.assertEqual(clean["confidence"], "Medium")
        low_only = rr.normalize_report(minimal_scan([finding_doc(severity="low")]), None, "en", None)
        self.assertEqual(low_only["verdict_key"], "clean")
        medium = rr.normalize_report(minimal_scan([finding_doc(severity="medium")]), None, "en", None)
        self.assertEqual(medium["verdict_key"], "review")
        self.assertNotEqual(medium["verdict_key"], "compromised")
        self.assertNotEqual(medium["confidence"], "High")

        cases = []
        strict = minimal_scan([])
        strict["meta"]["strict_privacy"] = True
        cases.append(("strict", strict))
        for label, val in (("root_false", False), ("root_none", None)):
            d = minimal_scan([])
            d["meta"]["root"] = val
            cases.append((label, d))
        d = minimal_scan([])
        d["meta"].pop("root")
        cases.append(("root_missing", d))
        d = minimal_scan([])
        d["meta"]["skipped_tier2"] = ["shell history"]
        cases.append(("skipped", d))
        d = minimal_scan([])
        d["meta"]["warnings"] = ["Host OS is not Linux"]
        cases.append(("warnings", d))
        d = minimal_scan([])
        d["meta"]["stats"]["staging_truncated"] = True
        cases.append(("staging_truncated", d))
        d = minimal_scan([])
        d["packages"] = {"mode": "offline", "errors": [{"source": "dpkg", "error": "boom"}]}
        cases.append(("pkg_error", d))
        d = minimal_scan([])
        d["agent_skills"] = {"summary": {}, "skills": [], "repo_check": {
            "mode": "online", "rate_limited": False, "repos": [{"repo": "a/b", "status": "error"}]}}
        cases.append(("repo_error", d))
        d = minimal_scan([])
        d["agent_skills"] = {"summary": {}, "skills": [], "repo_check": {
            "mode": "online", "rate_limited": True, "repos": []}}
        cases.append(("rate_limited", d))
        d = minimal_scan([])
        d["timelines"] = [{"error": "Could not resolve target timestamp", "events": []}]
        cases.append(("timeline_error", d))
        d = minimal_scan([])
        d["diff"] = {"error": "Could not load baseline"}
        cases.append(("diff_error", d))
        for name, doc in cases:
            view = rr.normalize_report(doc, None, "en", None)
            self.assertEqual(view["confidence"], "Low", name)
            self.assertGreaterEqual(view["errors_count"], 1 if name not in (
                "strict", "root_false", "root_none", "root_missing", "skipped", "staging_truncated") else 0)

    def test_triage_overrides_judgment_only(self):
        f = finding_doc(severity="high")
        triage = minimal_triage(
            verdict="Likely Compromised", confidence="High",
            verdict_summary="Custom summary.", confidence_reason="Custom reason.",
            finding_assessments=[{
                "finding_key": f["finding_key"], "disposition": "malicious",
                "assessment": "Custom assessment.", "recommended_action": "Custom action.",
            }],
        )
        view = rr.normalize_report(minimal_scan([f]), triage, "en", None)
        self.assertEqual(view["verdict_key"], "compromised")
        self.assertEqual(view["confidence"], "High")
        self.assertEqual(view["summary"], "Custom summary.")
        self.assertEqual(view["reason"], "Custom reason.")
        self.assertEqual(view["counts"], {"HIGH": 1, "MEDIUM": 0, "LOW": 0})
        rendered = view["findings"][0]
        self.assertEqual(rendered["assessment"], "Custom assessment.")
        self.assertEqual(rendered["recommended_action"], "Custom action.")
        self.assertEqual(rendered["disposition_label"], "Malicious")

    def test_stale_triage_warning_and_duplicate_identity(self):
        f = finding_doc(severity="medium", title="Dup", code="dup", path="/same")
        f_dup = dict(f)
        stale_key = "f_" + "b" * 64
        triage = minimal_triage(finding_assessments=[
            {"finding_key": stale_key, "assessment": "Stale."},
            {"finding_key": f["finding_key"], "assessment": "Shared assessment."},
        ])
        scan_doc = minimal_scan([f, f_dup])
        view = rr.normalize_report(scan_doc, triage, "en", None)
        self.assertEqual(view["counts"]["MEDIUM"], 2)
        self.assertEqual(len(view["findings"]), 2)
        self.assertTrue(all(x["assessment"] == "Shared assessment." for x in view["findings"]))
        self.assertTrue(any("1 triage assessments did not match this scan" in w for w in view["warnings"]))
        md = rr.render_markdown(view)
        self.assertIn("1 triage assessments did not match this scan", md)
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d) / "scan.json"
            tp = Path(d) / "triage.json"
            sp.write_text(json.dumps(scan_doc), encoding="utf-8")
            tp.write_text(json.dumps(triage), encoding="utf-8")
            p = run_cli(["--scan-json", str(sp), "--triage-json", str(tp), "--format", "html"])
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertIn("warning: 1 triage assessment(s) did not match this scan",
                          p.stderr.decode("utf-8"))
            self.assertIn("1 triage assessments did not match this scan", p.stdout.decode("utf-8"))

    def test_evidence_combination_and_timestamps(self):
        f1 = finding_doc(severity="low", detail="detail only")
        f2 = finding_doc(severity="low", detail="", evidence={"b": 2, "a": {"x": 1}})
        f3 = finding_doc(severity="low", path=None)
        f4 = finding_doc(severity="low", ts=1700000000.0)
        view = rr.normalize_report(minimal_scan([f1, f2, f3, f4]), None, "en", None)
        by_code = {f["code"]: f for f in view["findings"]}
        self.assertEqual(by_code["code_a"]["evidence"], "detail only")
        # two findings share code_a; locate by evidence
        evidences = [f["evidence"] for f in view["findings"]]
        self.assertIn("detail only", evidences)
        self.assertIn('a: {"x":1}; b: 2', evidences)
        self.assertIn("N/A", evidences)
        self.assertTrue(any(f["time"] == "2023-11-14 22:13:20 UTC" for f in view["findings"]))
        # detail + evidence combined
        f5 = finding_doc(severity="low", code="combo", detail="raw detail",
                         evidence={"z": "last", "a": "first"})
        v5 = rr.normalize_report(minimal_scan([f5]), None, "en", None)
        self.assertEqual(v5["findings"][0]["evidence"], "raw detail | a: first; z: last")

    def test_diff_null_error_and_changes(self):
        doc = minimal_scan([])
        self.assertIsNone(rr.normalize_report(doc, None, "en", None)["diff"])
        html_doc = rr.render_html(rr.normalize_report(doc, None, "en", None))
        self.assertNotIn('id="baseline-diff"', html_doc)
        md = rr.render_markdown(rr.normalize_report(doc, None, "en", None))
        self.assertNotIn("## Baseline Diff", md)
        doc["diff"] = {"error": "Could not load baseline"}
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(view["diff"]["error"], "Could not load baseline")
        html_doc = rr.render_html(view)
        self.assertEqual(html_doc.index('id="baseline-diff"') > html_doc.index('id="coverage"'), True)
        self.assertIn("Baseline diff could not be computed", html_doc)
        md = rr.render_markdown(view)
        self.assertIn("Baseline diff could not be computed", md)
        doc = minimal_scan([])
        doc["diff"] = {"total_added": 1, "total_removed": 1, "notes": ["note"],
                       "changes": {"agent_skills": {"added": ["/b", "/a"], "removed": ["/c"]}}}
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(view["diff"]["entries"][0]["added"], ["/a", "/b"])
        self.assertEqual(view["diff"]["item_total"], 3)
        html_doc = rr.render_html(view)
        self.assertIn("Added: 1 | Removed: 1", html_doc)
        self.assertIn("note", html_doc)
        md = rr.render_markdown(view)
        self.assertIn("## Baseline Diff", md)
        self.assertLess(md.index("## Baseline Diff"), md.index("## 1. Host & Security Baseline"))

    def test_baseline_rows_fixed_order_and_assessments(self):
        view = rr.normalize_report(minimal_scan([]), None, "en", None)
        self.assertEqual([r["control"] for r in view["baseline_rows"]], SECTION_CONTROLS_EN)

        def assess(overrides, control="Firewall", meta_overrides=None, findings=None, remove=None):
            doc = minimal_scan(findings or [])
            doc["baseline"].update(overrides)
            if meta_overrides:
                doc["meta"].update(meta_overrides)
            for key in (remove or []):
                doc["baseline"].pop(key, None)
            v = rr.normalize_report(doc, None, "en", None)
            return baseline_row(v, control)

        self.assertEqual(assess({"firewall": "ufw (status: inactive)"})["assessment"], "Review")
        self.assertEqual(assess({"firewall": "ufw (status: active)"})["assessment"], "OK")
        self.assertEqual(assess({"firewall": "unknown (non-root)"})["assessment"], "Unknown")
        self.assertEqual(assess({"firewall": "ufw (requires root to query)"})["assessment"], "Unknown")
        self.assertEqual(assess({"firewall": "nftables (no tables)"})["assessment"], "Review")
        self.assertEqual(assess({"firewall": "nftables (2 tables)"})["assessment"], "OK")
        self.assertEqual(assess({"firewall": "iptables (4 rules)"})["assessment"], "OK")
        self.assertEqual(assess({"firewall": "iptables (0 rules)"})["assessment"], "Review")
        self.assertIn("inactive", assess({"firewall": "ufw (status: inactive)"})["status"])

        self.assertEqual(assess({"selinux": "enforcing"}, "SELinux / AppArmor")["assessment"], "OK")
        self.assertEqual(assess({"selinux": "not installed", "apparmor": "not installed"},
                                "SELinux / AppArmor")["assessment"], "Review")
        self.assertEqual(assess({"selinux": "permissive", "apparmor": "not installed"},
                                "SELinux / AppArmor")["assessment"], "Review")
        self.assertEqual(assess({"selinux": "disabled", "apparmor": "disabled"},
                                "SELinux / AppArmor")["assessment"], "Risk")
        self.assertEqual(assess({"selinux": "disabled", "apparmor": "disabled", "in_container": True},
                                "SELinux / AppArmor")["assessment"], "Review")
        self.assertEqual(assess({"selinux": None, "apparmor": None}, "SELinux / AppArmor")["assessment"], "Unknown")

        self.assertEqual(assess({"aslr": 0}, "Kernel Hardening & Taint")["assessment"], "Risk")
        self.assertEqual(assess({"kernel_tainted": 2}, "Kernel Hardening & Taint")["assessment"], "Risk")
        self.assertEqual(assess({"kptr_restrict": 0}, "Kernel Hardening & Taint")["assessment"], "Review")
        self.assertEqual(assess({"aslr": 1}, "Kernel Hardening & Taint")["assessment"], "Review")
        self.assertEqual(assess({"aslr": 2, "kptr_restrict": 1, "dmesg_restrict": 1, "kernel_tainted": 0},
                                "Kernel Hardening & Taint")["assessment"], "OK")
        self.assertEqual(assess({"dmesg_restrict": 2}, "Kernel Hardening & Taint")["assessment"], "Hygiene")
        self.assertEqual(assess({"aslr": None, "kptr_restrict": None, "dmesg_restrict": None,
                                 "ptrace_scope": None, "kernel_tainted": None},
                                "Kernel Hardening & Taint")["assessment"], "Unknown")
        taint = assess({"kernel_tainted": 4, "kernel_taint_flags": ["PROPRIETARY_MODULE"]},
                       "Kernel Hardening & Taint")
        self.assertIn("(PROPRIETARY_MODULE)", taint["status"])
        self.assertEqual(taint["assessment"], "Review")

        self.assertEqual(assess({"uid0_users": ["root", "toor"]}, "Accounts & PAM")["assessment"], "Risk")
        self.assertEqual(assess({}, "Accounts & PAM",
                                findings=[finding_doc(severity="medium", category="auth")])["assessment"], "Review")
        self.assertEqual(assess({}, "Accounts & PAM",
                                findings=[finding_doc(severity="low", category="auth")])["assessment"], "Hygiene")
        self.assertEqual(assess({}, "Accounts & PAM", remove=["uid0_users"])["assessment"], "Unknown")
        self.assertEqual(assess({}, "Accounts & PAM",
                                findings=[finding_doc(severity="high", code="ld_so_preload_entry")])["assessment"], "Risk")

        self.assertEqual(assess({"sshd": {"permit_root_login": "yes", "password_auth": "no"}},
                                "SSH Daemon")["assessment"], "Review")
        self.assertEqual(assess({"sshd": {"permit_root_login": "no", "permit_empty_passwords": "yes"}},
                                "SSH Daemon")["assessment"], "Risk")
        self.assertEqual(assess({"sshd": {"permit_root_login": "no", "password_auth": "yes"}},
                                "SSH Daemon")["assessment"], "Hygiene")
        self.assertEqual(assess({"sshd": {}}, "SSH Daemon",
                                meta_overrides={"strict_privacy": True})["assessment"], "Unknown")
        self.assertEqual(assess({"sshd": {}}, "SSH Daemon")["status"], "default · authorized_keys=1")
        self.assertEqual(assess({}, "SSH Daemon", remove=["sshd"])["assessment"], "Unknown")

        self.assertEqual(assess({}, "Containers & Exposed Ports",
                                findings=[finding_doc(severity="medium", category="network")])["assessment"], "Review")
        self.assertEqual(assess({}, "Containers & Exposed Ports",
                                findings=[finding_doc(severity="high", category="container")])["assessment"], "Risk")
        self.assertIn("host · 0 running · 1 listeners", assess({}, "Containers & Exposed Ports")["status"])


class TestCliAndIo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_version_and_usage_errors(self):
        p = run_subprocess(["--version"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.decode().strip(), "1.4.0")
        p = run_cli(["--version"])
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.decode().strip(), "1.4.0")
        self.assertEqual(run_cli(["--format", "pdf"]).returncode, 2)
        self.assertEqual(run_cli(["--lang", "fr"]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", "-"]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--title", ""]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--title", "   "]).returncode, 2)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--title", "x" * 121]).returncode, 2)
        p = run_cli(["--format", SECRETS[0]])
        self.assertEqual(p.returncode, 2)
        err = p.stderr.decode("utf-8")
        self.assertNotIn(SECRETS[0], err)
        self.assertIn("[REDACTED]", err)

    def test_stdin_stdout_both_formats_and_languages(self):
        data = FIXTURE_SCAN.read_bytes()
        smoke = run_subprocess(["--format", "html"], stdin_bytes=data)
        self.assertEqual(smoke.returncode, 0, smoke.stderr.decode())
        self.assertTrue(smoke.stdout.endswith(b"\n"))
        for fmt in ("html", "markdown"):
            for lang in ("en", "zh-TW"):
                p = run_cli(["--format", fmt, "--lang", lang], stdin_bytes=data)
                self.assertEqual(p.returncode, 0, p.stderr.decode())
                self.assertTrue(p.stdout.endswith(b"\n"))
                self.assertFalse(p.stdout.endswith(b"\n\n"))
                self.assertNotIn(b"\xef\xbb\xbf", p.stdout)
                p.stdout.decode("utf-8")
        # zh-TW triage matches when language is zh-TW
        triage = minimal_triage(language="zh-TW", verdict="Needs Manual Review")
        with tempfile.TemporaryDirectory() as d:
            tp = Path(d) / "triage.json"
            tp.write_text(json.dumps(triage), encoding="utf-8")
            p = run_cli(["--lang", "zh-TW", "--format", "markdown", "--triage-json", str(tp)],
                        stdin_bytes=data)
            self.assertEqual(p.returncode, 0, p.stderr.decode())

    def test_file_inputs_and_output_roundtrip(self):
        out = self.dir / "report.html"
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                     "--format", "html", "--output", str(out)])
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(p.stdout, b"")
        data = out.read_bytes()
        self.assertTrue(data.endswith(b"\n"))
        self.assertEqual(data.count(b"\n"), data.rstrip(b"\n").count(b"\n") + 1)
        out_md = self.dir / "report.md"
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--format", "markdown", "--output", str(out_md)])
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertTrue(out_md.read_text(encoding="utf-8").startswith("# "))
        # Existing target file mode is preserved on atomic overwrite.
        os.chmod(str(out), 0o600)
        p = run_cli(["--scan-json", str(FIXTURE_SCAN), "--format", "html", "--output", str(out)])
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertEqual(os.stat(str(out)).st_mode & 0o777, 0o600)
        leftovers = [x.name for x in self.dir.iterdir() if x.name.startswith(".render-tmp-")]
        self.assertEqual(leftovers, [])

    def test_input_errors_exit_codes_and_no_partial_output(self):
        out = self.dir / "out.html"
        self.assertEqual(run_cli(["--scan-json", str(self.dir / "missing.json"),
                                  "--output", str(out)]).returncode, 3)
        self.assertFalse(out.exists())
        bad = self.dir / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(bad), "--output", str(out)]).returncode, 4)
        dup = self.dir / "dup.json"
        dup.write_text('{"meta": {}, "meta": {}, "baseline": {}, "findings": []}', encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(dup)]).returncode, 4)
        nan = self.dir / "nan.json"
        nan.write_text('{"meta": {}, "baseline": {}, "findings": [], "x": NaN}', encoding="utf-8")
        self.assertEqual(run_cli(["--scan-json", str(nan)]).returncode, 4)
        binary = self.dir / "bin.json"
        binary.write_bytes(b"\xff\xfe\x00")
        self.assertEqual(run_cli(["--scan-json", str(binary)]).returncode, 4)
        self.assertEqual(run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(bad)]).returncode, 4)
        self.assertFalse(out.exists())

    def test_oversized_input_and_fifo_rejected(self):
        with self.assertRaises(rr.ReportError) as ctx:
            rr.read_json_document(str(FIXTURE_SCAN), kind="scan", max_bytes=10)
        self.assertEqual(ctx.exception.code, 3)
        fifo = self.dir / "scan.fifo"
        os.mkfifo(str(fifo))
        p = run_cli(["--scan-json", str(fifo)])
        self.assertEqual(p.returncode, 3)
        self.assertFalse(any(x.name.startswith(".render-tmp-") for x in self.dir.iterdir()))

    def test_output_errors_exit_5_and_no_partial_files(self):
        data = FIXTURE_SCAN.read_bytes()
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "bad.txt")],
                                 stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "markdown", "--output", str(self.dir / "bad.html")],
                                 stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "markdown", "--output", str(self.dir / "ok.markdown")],
                                 stdin_bytes=data).returncode, 0)
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "nope" / "x.html")],
                                 stdin_bytes=data).returncode, 5)
        self.assertEqual(run_cli(["--format", "html", "--output", str(self.dir / "secret-out.html")],
                                 stdin_bytes=data).returncode, 5)
        self.assertFalse((self.dir / "secret-out.html").exists())
        out_dir = self.dir / "adir.html"
        out_dir.mkdir()
        self.assertEqual(run_cli(["--format", "html", "--output", str(out_dir)],
                                 stdin_bytes=data).returncode, 5)
        leftovers = [x.name for x in self.dir.iterdir() if x.name.startswith(".render-tmp-")]
        self.assertEqual(leftovers, [])

    def test_sensitive_paths_direct_symlink_and_case_refused(self):
        scan_copy = self.dir / "scan-ok.json"
        scan_copy.write_bytes(FIXTURE_SCAN.read_bytes())
        secret_input = self.dir / "secret-scan.json"
        secret_input.write_bytes(FIXTURE_SCAN.read_bytes())
        self.assertEqual(run_cli(["--scan-json", str(secret_input)]).returncode, 3)
        upper = self.dir / "SECRET-scan.json"
        upper.write_bytes(FIXTURE_SCAN.read_bytes())
        self.assertEqual(run_cli(["--scan-json", str(upper)]).returncode, 3)
        link = self.dir / "innocent-link.json"
        os.symlink(str(secret_input), str(link))
        self.assertEqual(run_cli(["--scan-json", str(link)]).returncode, 3)
        triage_link = self.dir / "innocent-triage.json"
        secret_triage = self.dir / "secret-triage.json"
        secret_triage.write_bytes(FIXTURE_TRIAGE.read_bytes())
        os.symlink(str(secret_triage), str(triage_link))
        self.assertEqual(run_cli(["--scan-json", str(scan_copy),
                                  "--triage-json", str(triage_link)]).returncode, 3)
        target = self.dir / "target.html"
        target.write_text("ORIGINAL", encoding="utf-8")
        out_link = self.dir / "innocent-out.html"
        os.symlink(str(target), str(out_link))
        self.assertEqual(run_cli(["--scan-json", str(scan_copy),
                                  "--output", str(out_link)]).returncode, 5)
        self.assertEqual(target.read_text(encoding="utf-8"), "ORIGINAL")
        secret_target = self.dir / "secret-target.html"
        out_link2 = self.dir / "out-secret-link.html"
        os.symlink(str(secret_target), str(out_link2))
        self.assertEqual(run_cli(["--scan-json", str(scan_copy),
                                  "--output", str(out_link2)]).returncode, 5)
        self.assertFalse(secret_target.exists())

    def test_input_output_alias_and_hardlinks_refused(self):
        same = self.dir / "report.html"
        same.write_bytes(FIXTURE_SCAN.read_bytes())
        p = run_cli(["--scan-json", str(same), "--output", str(same)])
        self.assertEqual(p.returncode, 5)
        self.assertEqual(same.read_bytes(), FIXTURE_SCAN.read_bytes())
        scan_path = self.dir / "scan.json"
        original = FIXTURE_SCAN.read_bytes()
        scan_path.write_bytes(original)
        hard_out = self.dir / "hard-report.html"
        os.link(str(scan_path), str(hard_out))
        p = run_cli(["--scan-json", str(scan_path), "--output", str(hard_out)])
        self.assertEqual(p.returncode, 5, p.stderr.decode())
        self.assertEqual(scan_path.read_bytes(), original)
        self.assertEqual(hard_out.read_bytes(), original)
        other = self.dir / "other.html"
        other.write_text("KEEP", encoding="utf-8")
        hard_target = self.dir / "hard-target.html"
        os.link(str(other), str(hard_target))
        p = run_cli(["--format", "html", "--output", str(hard_target)], stdin_bytes=original)
        self.assertEqual(p.returncode, 5)
        self.assertEqual(other.read_text(encoding="utf-8"), "KEEP")

    def test_bom_accepted_and_title_trimmed(self):
        data = b"\xef\xbb\xbf" + FIXTURE_SCAN.read_bytes()
        p = run_cli(["--format", "html", "--title", "  Custom title  "], stdin_bytes=data)
        self.assertEqual(p.returncode, 0, p.stderr.decode())
        self.assertIn("<title>Custom title</title>", p.stdout.decode())

    def test_main_redacts_stderr_error_messages(self):
        secret = SECRETS[0]
        original = rr.run

        def boom(argv=None):
            raise rr.ReportError(4, "leaked token " + secret)

        rr.run = boom
        try:
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                code = rr.main([])
        finally:
            rr.run = original
        self.assertEqual(code, 4)
        stderr = buf.getvalue()
        self.assertNotIn(secret, stderr)
        self.assertIn("[REDACTED]", stderr)


class TestHtmlContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scan_doc, triage = load_fixture()
        cls.view = rr.normalize_report(
            scan_doc, triage, "en", "Linux Server Security Scan Report (Anonymized Example)")
        cls.html = rr.render_html(cls.view)

    def test_section_order_and_required_ids(self):
        p = _IdCollector()
        p.feed(self.html)
        ordered = [i for i in p.ids if i in {
            "security-report", "report-header", "kpis", "coverage", "baseline-diff",
            "section-1-baseline", "section-2-findings", "finding-search", "triage-warnings",
            "priority-findings", "low-details", "finding-empty", "finding-truncation",
            "section-3-timeline", "section-4-packages", "section-5-skills",
            "section-6-next-steps", "section-7-incident-response",
        }]
        expected_core = [
            "security-report", "report-header", "kpis", "coverage", "baseline-diff",
            "section-1-baseline", "section-2-findings", "finding-search", "triage-warnings",
            "priority-findings", "low-details", "finding-empty", "finding-truncation",
            "section-3-timeline", "section-4-packages", "section-5-skills", "section-6-next-steps",
        ]
        self.assertEqual(ordered[:len(expected_core)], expected_core)
        self.assertNotIn("section-7-incident-response", ordered)

    def test_six_linux_kpi_cards(self):
        p = _IdCollector()
        p.feed(self.html)
        kpi_cards = [d for tag, d in p.attrs if tag == "div" and d.get("class", "").startswith("kpi ")]
        self.assertEqual(len(kpi_cards), 6)
        sec = html_section(self.html, "kpis")
        self.assertIn('<div class="kpi-label">HIGH</div><div class="kpi-value">0</div>', sec)
        self.assertIn('<div class="kpi-label">MEDIUM</div><div class="kpi-value">2</div>', sec)
        self.assertIn('<div class="kpi-label">LOW</div><div class="kpi-value">3</div>', sec)
        self.assertIn("No HIGH findings", sec)
        self.assertIn('<div class="kpi-label">Vulns / OS Sec Updates</div><div class="kpi-value">0 / 2</div>', sec)
        self.assertIn("648 installed · online", sec)
        self.assertIn('<div class="kpi-label">Secrets Opened</div><div class="kpi-value">0</div>', sec)
        self.assertIn('<div class="kpi-label">Scan Runtime</div><div class="kpi-value">1.8s</div>', sec)
        self.assertIn("142 procs · 3 listeners · 0 containers", sec)
        self.assertIn('data-report-schema="1"', self.html)

    def test_zero_data_keeps_sections_and_standard_messages(self):
        html_doc = render_doc(minimal_scan([]))
        p = _IdCollector()
        p.feed(html_doc)
        for sid in ("kpis", "coverage", "section-1-baseline", "section-2-findings",
                    "section-3-timeline", "section-4-packages", "section-5-skills",
                    "section-6-next-steps"):
            self.assertIn(sid, p.ids)
        self.assertNotIn("baseline-diff", p.ids)
        self.assertNotIn("section-7-incident-response", p.ids)
        self.assertIn("No suspicious or notable findings were reported.", html_doc)
        self.assertIn("No installed Agent Skills were discovered.", html_doc)
        self.assertIn("Skipped: --no-packages disabled package inventory, CVE, OS update, reboot, and distro EOL auditing.", html_doc)
        self.assertIn("Skipped: --no-skill-repos disabled GitHub provenance checks.", html_doc)
        self.assertIn("No recent context items were reported.", html_doc)
        self.assertIn("No ±30m timeline was triggered; recent context is summarized above.", html_doc)
        self.assertIn("HIGH (0)", html_doc)
        self.assertIn("All (0)", html_doc)
        self.assertIn("N/A", html_doc)

    def test_opt_out_and_diff_slots(self):
        doc = minimal_scan([])
        doc["meta"]["packages"] = True
        doc["meta"]["packages_mode"] = "offline"
        doc["packages"] = {
            "mode": "offline", "os_health": {}, "stats": {}, "coverage_notes": [],
            "updates": [], "errors": [],
        }
        doc["meta"]["skill_repos"] = True
        doc["meta"]["skill_repos_mode"] = "offline"
        doc["agent_skills"] = {"summary": {}, "skills": [], "repo_check": {
            "mode": "offline", "rate_limited": False, "repos": [], "coverage_notes": []}}
        doc["diff"] = {"previous_scan_time": "2026-01-01 00:00:00", "previous_version": "1.4.0",
                       "has_changes": False, "baseline_changes": {}, "new_findings": [],
                       "resolved_findings": [], "inventory_changes": {}}
        html_doc = render_doc(doc)
        p = _IdCollector()
        p.feed(html_doc)
        idx = p.ids.index("baseline-diff")
        self.assertEqual(p.ids[idx - 1], "coverage")
        self.assertEqual(p.ids[idx + 1], "section-1-baseline")
        self.assertIn("No changes detected since the previous baseline.", html_doc)
        self.assertIn('<div class="kpi-label">Vulns / OS Sec Updates</div><div class="kpi-value">0 / 0</div>', html_doc)
        self.assertIn("Mode:</strong> offline", html_doc)
        self.assertIn("No installed Agent Skills were discovered.", html_doc)
        self.assertNotIn("Skipped: --no-skill-repos disabled GitHub provenance checks.", html_doc)
        doc2 = minimal_scan([])
        doc2["diff"] = {"error": "Could not load baseline"}
        p2 = _IdCollector()
        p2.feed(render_doc(doc2))
        self.assertEqual(p2.ids[p2.ids.index("baseline-diff") + 1], "section-1-baseline")
        self.assertIn("Baseline diff could not be computed", render_doc(doc2))

    def test_compromised_section7_appears_last(self):
        triage = minimal_triage(verdict="Likely Compromised")
        html_doc = render_doc(minimal_scan([]), triage=triage)
        p = _IdCollector()
        p.feed(html_doc)
        self.assertIn("section-7-incident-response", p.ids)
        self.assertGreater(p.ids.index("section-7-incident-response"),
                           p.ids.index("section-6-next-steps"))
        self.assertIn("Contain before cleanup", html_doc)
        self.assertIn("Cloud Security Group", html_doc)
        self.assertIn("dpkg -V", html_doc)
        self.assertIn('class="section conditional"', html_doc)

    def test_escaping_xss_and_copy_roundtrip(self):
        payload = '</script><script>alert(1)</script><img src=x onerror=alert(1)>"\'<!--'
        title_payload = '<svg onload=alert(1)> & "quoted"'
        path_payload = '/tmp/x"><script>alert(2)</script>&copy=1'
        f = finding_doc(severity="high", title=payload, code="xss", path=path_payload,
                        detail=payload, evidence={"payload": payload, "quote": 'a"b\'c'})
        triage = minimal_triage(
            verdict="Needs Manual Review",
            verdict_summary=payload,
            confidence_reason=payload,
            finding_assessments=[{"finding_key": f["finding_key"], "assessment": payload,
                                  "recommended_action": payload}],
            recommended_next_steps={"immediate_remediation": [payload]},
        )
        scan_doc = minimal_scan([f])
        html_doc = render_doc(scan_doc, triage=triage, title=title_payload)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertNotIn("<svg onload", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        p = _IdCollector()
        p.feed(html_doc)
        self.assertEqual(len(p.scripts), 1)
        self.assertNotIn("alert(", p.scripts[0])
        for tag, attrs in p.attrs:
            for key in ("href", "src"):
                if key in attrs:
                    self.assertNotRegex(attrs[key], r"^(https?:|file:|javascript:)")
        copy_attrs = [d["data-copy"] for tag, d in p.attrs if "data-copy" in d]
        self.assertEqual(copy_attrs, [path_payload])
        self.assertIn(rr.html.escape(title_payload, quote=True), html_doc)

    def test_css_orca_compliance(self):
        style = re.search(r"<style>(.*?)</style>", self.html, re.S).group(1)
        self.assertNotIn("100vh", self.html)
        self.assertNotIn(":root", self.html)
        self.assertNotIn(".wrap", self.html)
        self.assertNotIn("max-width:960px", self.html)
        self.assertNotIn("@import", style)
        self.assertNotIn("url(", style)
        self.assertNotRegex(style, r"\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b")
        for m in re.finditer(r"var\(--([a-z0-9-]+)(,[^)]*)?\)", style):
            self.assertIsNotNone(m.group(2), "unpaired var(): %s" % m.group(0))
        allowed = {
            "background", "foreground", "card", "card-foreground", "popover", "popover-foreground",
            "primary", "primary-foreground", "secondary", "secondary-foreground", "muted",
            "muted-foreground", "accent", "accent-foreground", "destructive", "destructive-foreground",
            "border", "input", "ring", "radius", "font-sans", "font-mono",
            "chart-1", "chart-2", "chart-3", "chart-4", "chart-5",
        }
        for m in re.finditer(r"var\(--([a-z0-9-]+)", style):
            self.assertIn(m.group(1), allowed, m.group(0))
        self.assertIn("html,body{margin:0;padding:0", style)
        report_block = re.search(r"\.report\{([^}]*)\}", style).group(1)
        for forbidden in ("max-width", "margin", "padding", "border", "background",
                          "justify-content", "align-items"):
            self.assertNotIn(forbidden, report_block)
        self.assertIn("background:var(--accent,#f3f4f6);color:var(--accent-foreground,#171717)", style)
        self.assertIn("padding:16px", style)
        self.assertIn("var(--radius,8px)", style)
        self.assertIn("Content-Security-Policy", self.html)
        self.assertIn("default-src 'none'", self.html)
        self.assertNotIn("http://", re.sub(r"<td>.*?</td>", "", self.html))
        self.assertNotRegex(self.html, r'(?:href|src)="(?:https?:|file:|javascript:)')

    def test_static_script_has_no_dynamic_data(self):
        script = re.search(r"<script>(.*?)</script>", self.html, re.S).group(1)
        for forbidden in ("innerHTML", "fetch(", "XMLHttpRequest", "WebSocket", "EventSource",
                          "sendBeacon", "localStorage", "sessionStorage", "eval(", "new Function"):
            self.assertNotIn(forbidden, script)
        self.assertIn("navigator.clipboard", script)
        self.assertIn("execCommand", script)
        self.assertIn("aria-pressed", script)
        self.assertIn("data-label-copied", script)
        self.assertIn('aria-live="polite"', self.html)

    def test_packages_and_skills_tables(self):
        pkg = html_section(self.html, "section-4-packages")
        for label in ("Distro Lifecycle", "Kernel Reboot Required", "Pending OS Security Updates",
                      "Package Cache Age"):
            self.assertIn(label, pkg)
        self.assertIn("ubuntu 24.04 · supported · EOL 2029-05-31", pkg)
        self.assertIn("Verdict Isolation", pkg)
        self.assertIn("<th>Security</th>", pkg)
        self.assertLess(pkg.index("curl"), pkg.index("openssl"))
        self.assertLess(pkg.index("openssl"), pkg.index("requests"))
        self.assertLess(pkg.index("curl"), pkg.index("requests"))
        self.assertIn("<td>Yes</td>", pkg)
        skills = html_section(self.html, "section-5-skills")
        for name in ("ops-runbook", "deploy-helper", "linux-security-scan"):
            self.assertIn(name, skills)
        self.assertIn("340 stars", skills)
        self.assertIn("620 stars", skills)
        self.assertIn("not found (404)", skills)
        self.assertIn("skill_repo_not_found", skills)

    def test_baseline_rows_and_timeline_sections(self):
        s1 = html_section(self.html, "section-1-baseline")
        for label in SECTION_CONTROLS_EN:
            self.assertIn(rr.html.escape(label, quote=True), s1)
        self.assertIn("<td>ufw (status: active)</td><td>OK</td>", s1)
        self.assertIn("<td>PermitRootLogin=yes · PasswordAuth=yes · authorized_keys=2</td><td>Review</td>", s1)
        inactive = minimal_scan([])
        inactive["baseline"]["firewall"] = "ufw (status: inactive)"
        doc = render_doc(inactive)
        self.assertIn("<td>ufw (status: inactive)</td><td>Review</td>", doc)
        s3 = html_section(self.html, "section-3-timeline")
        self.assertIn("/etc/systemd/system/app-worker.service", s3)
        self.assertIn("/etc/cron.d/db-backup", s3)
        self.assertIn("±30m Timeline: 2026-12-18 09:30:00", s3)
        self.assertIn("2026-12-18 09:15:00", s3)

    def test_missing_root_renders_unknown(self):
        doc = minimal_scan([])
        doc["meta"].pop("root")
        html_doc = render_doc(doc)
        self.assertIn("(root: Unknown)", html_doc)
        self.assertIn('<span class="coverage-label">Root</span><span class="coverage-value">Unknown</span>', html_doc)
        self.assertNotIn('<span class="coverage-label">Root</span><span class="coverage-value">No</span>', html_doc)
        md = render_doc(doc, fmt="markdown")
        self.assertIn("(root: Unknown)", md)
        self.assertIn("- **Root:** Unknown", md)


class TestMarkdownContract(unittest.TestCase):
    def test_alert_counts_markers_and_order(self):
        clean = render_doc(minimal_scan([]), fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", clean, re.M), ["NOTE", "IMPORTANT", "TIP"])
        review = render_doc(minimal_scan([finding_doc(severity="medium")]), fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", review, re.M), ["WARNING", "IMPORTANT", "TIP"])
        comp = render_doc(minimal_scan([]), triage=minimal_triage(verdict="Likely Compromised"),
                          fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", comp, re.M),
                         ["CAUTION", "IMPORTANT", "TIP", "CAUTION"])
        self.assertIn("## 7. Incident Response & Containment Guide", comp)
        self.assertIn("Contain before cleanup", comp)
        zh = render_doc(minimal_scan([]),
                        triage=minimal_triage(verdict="Likely Compromised", language="zh-TW"),
                        fmt="markdown", lang="zh-TW")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", zh, re.M),
                         ["CAUTION", "IMPORTANT", "TIP", "CAUTION"])
        self.assertIn("先遏制再清理", zh)
        self.assertIn("7. 事件應變與遏制指南", zh)
        blocks = []
        cur = []
        for line in comp.splitlines():
            if line.startswith(">"):
                cur.append(line)
            elif cur:
                blocks.append(cur)
                cur = []
        if cur:
            blocks.append(cur)
        for block in blocks:
            markers = [ln for ln in block if ln.startswith("> [!")]
            self.assertLessEqual(len(markers), 1)

    def test_heading_order_and_diff_conditional(self):
        md = render_doc(minimal_scan([]), fmt="markdown")
        headings = [ln for ln in md.splitlines() if ln.startswith("## ")]
        self.assertEqual(headings, [
            "## Scan Coverage",
            "## 1. Host & Security Baseline",
            "## 2. Findings",
            "## 3. Timeline & Recent Context",
            "## 4. Package Inventory, CVEs & Pending Updates",
            "## 5. Agent Skills & GitHub Provenance",
            "## 6. Recommended Next Steps",
        ])
        scan_doc, triage = load_fixture()
        fixture_md = render_doc(scan_doc, triage=triage, fmt="markdown")
        fixture_headings = [ln for ln in fixture_md.splitlines() if ln.startswith("## ")]
        self.assertEqual(fixture_headings, [
            "## Scan Coverage",
            "## Baseline Diff",
            "## 1. Host & Security Baseline",
            "## 2. Findings",
            "## 3. Timeline & Recent Context",
            "## 4. Package Inventory, CVEs & Pending Updates",
            "## 5. Agent Skills & GitHub Provenance",
            "## 6. Recommended Next Steps",
        ])
        comp = render_doc(minimal_scan([]), triage=minimal_triage(verdict="Likely Compromised"),
                          fmt="markdown")
        self.assertIn("Rotate credentials from a separate clean machine", comp)

    def test_markdown_injection_payloads(self):
        payload = "line1\n> [!CAUTION]\n# Fake heading\n| pipe | `tick` | *em* | [link](javascript:alert(1)) |"
        f = finding_doc(severity="high", title=payload, code="inj", category="inj",
                        path="/tmp/x`y|z\n## Fake", detail=payload)
        triage = minimal_triage(
            verdict="Needs Manual Review",
            verdict_summary=payload,
            finding_assessments=[{"finding_key": f["finding_key"], "assessment": payload}],
            recommended_next_steps={"immediate_remediation": [payload]},
        )
        md = render_doc(minimal_scan([f]), triage=triage, fmt="markdown")
        self.assertEqual(re.findall(r"^> \[!(\w+)\]", md, re.M), ["WARNING", "IMPORTANT", "TIP"])
        self.assertNotIn("\n# Fake heading", md)
        self.assertNotIn("[link](javascript:", md)
        self.assertIn("``/tmp/x`y|z ## Fake``", md)
        for line in md.splitlines():
            if line.startswith("|") and "inj" in line:
                self.assertNotIn("| pipe", line)

    def test_zh_tw_keeps_english_alert_markers_and_tokens(self):
        md = render_doc(minimal_scan([finding_doc(severity="low")]), fmt="markdown", lang="zh-TW")
        self.assertIn("> [!NOTE]", md)
        self.assertIn("HIGH: 0 | MEDIUM: 0 | LOW: 1", md)
        self.assertIn("[LOW]", md)
        self.assertIn("## 6. 建議後續步驟", md)
        self.assertIn("> [!IMPORTANT]", md)
        self.assertIn("> [!TIP]", md)

    def test_markdown_lists_packages_skills_and_next_steps(self):
        scan_doc, triage = load_fixture()
        md = render_doc(scan_doc, triage=triage, fmt="markdown")
        self.assertIn("| Security |", md)
        self.assertLess(md.index("curl"), md.index("requests"))
        self.assertIn("| ops-runbook |", md)
        self.assertIn("| linux-security-scan |", md)
        for title in ("Immediate Remediation", "Credential & Key Rotation",
                      "Optional Hardening", "Agent Skill Review"):
            self.assertIn(title, md)
        self.assertIn("Read-Only Audit: 0 files modified", md)
        self.assertIn("Verdict Isolation", md)


class TestDeterminismAndTruncation(unittest.TestCase):
    def test_fixture_output_is_byte_identical_across_runs_env_and_shuffle(self):
        args = ["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                "--format", "html", "--title", "Linux Server Security Scan Report (Anonymized Example)"]
        base = run_cli(args)
        self.assertEqual(base.returncode, 0, base.stderr.decode())
        again = run_cli(args)
        self.assertEqual(base.stdout, again.stdout)
        for env in ({"PYTHONHASHSEED": "1", "TZ": "UTC"},
                    {"PYTHONHASHSEED": "2", "TZ": "America/Los_Angeles", "LC_ALL": "C"},
                    {"TZ": "Asia/Taipei"}):
            p = run_cli(args, env=env)
            self.assertEqual(p.stdout, base.stdout, env)
        scan_doc, triage = load_fixture()
        shuffled_scan = _walk_shuffle(scan_doc)
        shuffled_scan["findings"] = list(reversed(shuffled_scan["findings"]))
        shuffled_triage = {k: _walk_shuffle(v) for k, v in reversed(list(triage.items()))}
        with tempfile.TemporaryDirectory() as d:
            sp = Path(d) / "scan.json"
            tp = Path(d) / "triage.json"
            sp.write_text(json.dumps(shuffled_scan), encoding="utf-8")
            tp.write_text(json.dumps(shuffled_triage), encoding="utf-8")
            p = run_cli(["--scan-json", str(sp), "--triage-json", str(tp), "--format", "html",
                         "--title", "Linux Server Security Scan Report (Anonymized Example)"])
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(p.stdout, base.stdout)
            for fmt in ("html", "markdown"):
                a = run_cli(["--scan-json", str(sp), "--triage-json", str(tp), "--format", fmt])
                b = run_cli(["--scan-json", str(FIXTURE_SCAN), "--triage-json", str(FIXTURE_TRIAGE),
                             "--format", fmt])
                self.assertEqual(a.stdout, b.stdout, fmt)

    def test_tz_invariant_numeric_ts_only(self):
        f = finding_doc(severity="medium", code="ts_only", ts=1700000000.0)
        f.pop("finding_key")
        doc = minimal_scan([f])
        outputs = []
        for tz in ("UTC", "America/Los_Angeles", "Asia/Taipei"):
            p = run_cli(["--format", "html"], stdin_bytes=json.dumps(doc).encode("utf-8"),
                        env={"TZ": tz})
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            outputs.append(p.stdout)
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])
        self.assertIn(b"2023-11-14 22:13:20 UTC", outputs[0])

    def test_stress_truncation_budgets_and_global_counts(self):
        findings = []
        for i in range(600):
            findings.append(finding_doc(
                severity=("high", "medium", "low")[i % 3],
                title="壓力測試 <script>alert(1)</script> " + ("漢字" * 60) + str(i),
                code="stress_%d" % i, category="stress",
                path="/tmp/stress/" + ("路徑/" * 40) + str(i),
                detail=("值" * 300) + str(i),
                evidence={"k%d" % j: ("值" * 120) + str(j) for j in range(3)},
            ))
        skills = [{
            "name": "skill-%d" % i, "path": "/tmp/skills/skill-%d" % i,
            "realpath": "/tmp/skills/skill-%d" % i,
            "github_repo": "example-org/repo-%d" % i, "source": "frontmatter",
            "script_count": 2, "static_finding_count": 1,
            "repo_status": "checked",
            "trust": {"status": "ok", "stars": i, "trust_tier": "low"},
        } for i in range(700)]
        updates = [{"ecosystem": "npm", "name": "pkg-%d" % i, "version": "1.0.%d" % i,
                    "latest_version": "2.0.%d" % i, "source": "npm:global",
                    "security": i < 100} for i in range(900)]
        anchors = [{
            "center": "2026-01-01 00:%02d:00" % a, "window_min": 30,
            "events": [{"ts": 1767225600 + e, "ts_str": "2026-01-01 00:00:%02d" % (e % 60),
                        "kind": "file_mtime",
                        "path": "/tmp/event-%d-%d/" % (a, e) + ("路" * 120)}
                       for e in range(30)],
        } for a in range(25)]
        diff = {
            "total_added": 490, "total_removed": 10,
            "changes": {
                "packages": {"added": ["npm:pkg-%d==1.0.%d" % (i, i) for i in range(390)],
                             "removed": ["npm:old-%d==0.1" % i for i in range(10)]},
                "agent_skills": {"added": ["/tmp/skills/skill-%d" % i for i in range(100)],
                                 "removed": []},
            },
        }
        doc = minimal_scan(findings)
        doc["meta"]["packages"] = True
        doc["meta"]["skill_repos"] = True
        doc["meta"]["stats"]["agent_skills"] = 700
        doc["agent_skills"] = {
            "summary": {"total": 700},
            "skills": skills,
            "repo_check": {"mode": "online", "rate_limited": False, "repos": [],
                           "coverage_notes": []},
        }
        doc["packages"] = {
            "mode": "online",
            "os_health": {"distro": "ubuntu", "version_id": "24.04", "eol_status": "supported",
                          "eol_date": "2029-05-31", "reboot_required": False,
                          "pkg_cache_age_days": 1},
            "stats": {"total_installed": 4000, "total_vulns": 3, "total_outdated": 900,
                      "total_os_security_updates": 10, "total_deprecated": 0,
                      "total_disabled": 0, "osv_detail_truncated": 0,
                      "by_ecosystem": {"npm": {"installed": 4000, "outdated": 900,
                                               "vulns": 3, "deprecated": 0, "disabled": 0,
                                               "truncated": 0}}},
            "coverage_notes": [], "updates": updates, "errors": [],
        }
        doc["timelines"] = anchors
        doc["diff"] = diff
        html_doc = render_doc(doc)
        raw = html_doc.encode("utf-8")
        self.assertLess(len(raw), 500 * 1024)
        txt = raw.decode("utf-8")
        self.assertEqual(txt.count("<section"), txt.count("</section>"))
        self.assertIn("Filters apply to the", txt)
        self.assertIn("total findings were reported.", txt)
        self.assertIn(">HIGH</div><div class=\"kpi-value\">200</div>", txt)
        self.assertIn(">MEDIUM</div><div class=\"kpi-value\">200</div>", txt)
        self.assertIn(">LOW</div><div class=\"kpi-value\">200</div>", txt)
        self.assertIn("All (600)", txt)
        self.assertIn("HIGH (200)", txt)
        self.assertIn("MEDIUM (200)", txt)
        self.assertIn("LOW (200)", txt)
        self.assertIn("Showing ", txt)
        self.assertIn(" of 700.", txt)
        self.assertIn(" of 900.", txt)
        self.assertIn(" of 25.", txt)
        self.assertIn(" of 500.", txt)
        budgets = {
            "section-2-findings": 168 * 1024,
            "section-3-timeline": 52 * 1024,
            "section-4-packages": 44 * 1024,
            "section-5-skills": 48 * 1024,
            "section-6-next-steps": 24 * 1024,
            "baseline-diff": 36 * 1024,
        }
        for sid, budget in budgets.items():
            size = len(html_section(txt, sid).encode("utf-8"))
            self.assertLessEqual(size, budget, sid)
        self.assertEqual(html_doc, render_doc(doc))
        md = render_doc(doc, fmt="markdown")
        self.assertEqual(md.count("## 1. Host & Security Baseline"), 1)
        self.assertIn("## 6. Recommended Next Steps", md)

    def test_all_pill_uses_global_total_when_findings_exceed_cap(self):
        findings = [finding_doc(severity="high", code="h", path="/tmp/h")]
        findings.append(finding_doc(severity="medium", code="m", path="/tmp/m"))
        findings.extend(finding_doc(severity="low", code="l%d" % i, path="/tmp/l%d" % i)
                        for i in range(2003))
        doc = minimal_scan(findings)
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(len(view["findings"]), 2000)
        self.assertEqual(view["findings_total"], 2005)
        self.assertEqual(view["counts"], {"HIGH": 1, "MEDIUM": 1, "LOW": 2003})
        html_doc = rr.render_html(view)
        self.assertIn(">All (2005)</button>", html_doc)
        self.assertIn(">HIGH (1)</button>", html_doc)
        self.assertIn(">MEDIUM (1)</button>", html_doc)
        self.assertIn(">LOW (2003)</button>", html_doc)
        self.assertIn("Filters apply to the", html_doc)
        self.assertIn("2005 total findings were reported.", html_doc)

    def test_low_only_priority_note_and_hidden_details_disclosure(self):
        low_doc = render_doc(minimal_scan([finding_doc(severity="low", title="Low only")]))
        self.assertIn('<div id="priority-findings" class="finding-list"><p class="note">No HIGH or MEDIUM findings.</p></div>', low_doc)
        self.assertIn('<details id="low-details">', low_doc)
        self.assertIn('class="low-item"', low_doc)
        md = render_doc(minimal_scan([finding_doc(severity="low", title="Low only")]), fmt="markdown")
        self.assertIn("No HIGH or MEDIUM findings.", md)
        high_doc = render_doc(minimal_scan([finding_doc(severity="high", title="High only")]))
        self.assertIn('<details id="low-details" hidden>', high_doc)
        self.assertNotIn("No HIGH or MEDIUM findings.", high_doc)
        zero_doc = render_doc(minimal_scan([]))
        self.assertIn('<details id="low-details" hidden>', zero_doc)

    def test_cjk_next_steps_byte_budget_truncation(self):
        item = "旋轉憑證並檢查所有登入工作階段與 API 金鑰。" * 40
        self.assertGreater(len(item), 600)
        self.assertLessEqual(len(item), 1000)
        steps = {key: [item[:1000] for _ in range(20)] for key in rr.NEXT_STEP_KEYS}
        triage = minimal_triage(language="zh-TW", verdict="Needs Manual Review",
                                recommended_next_steps=steps)
        scan_doc = minimal_scan([finding_doc(severity="medium")])
        html_doc = render_doc(scan_doc, triage=triage, lang="zh-TW")
        sec = html_section(html_doc, "section-6-next-steps")
        self.assertLessEqual(len(sec.encode("utf-8")), 24 * 1024)
        self.assertRegex(sec, r"顯示 \d+ 筆，共 20 筆。")
        self.assertIn("</section>", sec)
        self.assertLess(len(html_doc.encode("utf-8")), 500 * 1024)

    def test_large_diff_budget_truncation(self):
        diff = {
            "total_added": 500, "total_removed": 20,
            "changes": {
                "packages": {"added": ["npm:pkg-%d" % i for i in range(500)],
                             "removed": ["npm:old-%d" % i for i in range(20)]},
            },
        }
        doc = minimal_scan([])
        doc["diff"] = diff
        html_doc = render_doc(doc)
        sec = html_section(html_doc, "baseline-diff")
        self.assertLessEqual(len(sec.encode("utf-8")), 36 * 1024)
        self.assertRegex(sec, r"Showing \d+ of 520\.")
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(view["diff"]["item_total"], 520)
        self.assertEqual(len(view["diff"]["entries"][0]["added"]), 200)
        md = render_doc(doc, fmt="markdown")
        self.assertRegex(md, r"Showing \d+ of 520\.")

    def test_large_timeline_budget_and_truncation_totals(self):
        anchors = [{
            "center": "2026-01-01 00:%02d:00" % a, "window_min": 30,
            "events": [{"ts": 1767225600 + e, "ts_str": "2026-01-01 00:00:%02d" % (e % 60),
                        "kind": "file_mtime",
                        "path": "/tmp/e%d-%d/" % (a, e) + ("路" * 300)}
                       for e in range(250)],
        } for a in range(25)]
        doc = minimal_scan([])
        doc["recent"] = [{"kind": "cron", "path": "/etc/cron.d/x%d" % i + ("路" * 100),
                          "ts": 1767225600 + i, "ts_str": "2026-01-01 00:00:00"}
                         for i in range(150)]
        doc["timelines"] = anchors
        view = rr.normalize_report(doc, None, "en", None)
        self.assertEqual(view["timeline"]["recent_total"], 150)
        self.assertEqual(len(view["timeline"]["recent"]), 100)
        self.assertEqual(view["timeline"]["anchors_total"], 25)
        self.assertEqual(len(view["timeline"]["anchors"]), 20)
        html_doc = rr.render_html(view)
        sec = html_section(html_doc, "section-3-timeline")
        self.assertLessEqual(len(sec.encode("utf-8")), 52 * 1024)
        self.assertRegex(sec, r"Showing \d+ of 150\.")
        self.assertRegex(sec, r"Showing \d+ of 25\.")
        self.assertIn("</section>", sec)
        md = rr.render_markdown(view)
        self.assertEqual(md.count("## 3. Timeline & Recent Context"), 1)

    def test_shared_parser_builder(self):
        parser = rr.build_parser()
        args = parser.parse_args(["--format", "markdown", "--lang", "zh-TW"])
        self.assertEqual(args.format, "markdown")
        self.assertEqual(args.lang, "zh-TW")
        self.assertIsInstance(rr.parse_args([]), type(args))


class TestPrivacySecretsAndPy38Ast(unittest.TestCase):
    def test_known_secrets_redacted_everywhere(self):
        f = finding_doc(
            severity="high", title="Leaked " + SECRETS[0], code="sec",
            path="/tmp/leak/" + SECRETS[1] + ".txt",
            detail="Detail " + SECRETS[0],
            evidence={"token": SECRETS[2], "jwt": SECRETS[3]},
        )
        triage = minimal_triage(
            verdict="Needs Manual Review", verdict_summary="Summary " + SECRETS[0],
            confidence_reason="Reason " + SECRETS[1],
            finding_assessments=[{"finding_key": f["finding_key"],
                                  "assessment": "Assessment " + SECRETS[2],
                                  "recommended_action": "Action " + SECRETS[3]}],
            recommended_next_steps={"immediate_remediation": ["Rotate " + SECRETS[0]]},
        )
        scan_doc = minimal_scan([f])
        for fmt in ("html", "markdown"):
            out = render_doc(scan_doc, triage=triage, fmt=fmt, title="Title " + SECRETS[0])
            for secret in SECRETS:
                self.assertNotIn(secret, out, (fmt, secret))
            self.assertIn("[REDACTED]", out)
        f2 = finding_doc(severity="low", path="/home/alice/.config/example/config.json",
                         detail="hash=" + ("a" * 64))
        html_doc = render_doc(minimal_scan([f2]))
        self.assertIn("/home/alice/.config/example/config.json", html_doc)
        self.assertIn("a" * 64, html_doc)

    def test_ast_privacy_network_and_io_boundaries(self):
        src = RENDER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src)
        self.assertEqual(rr.VERSION, "1.4.0")
        forbidden_roots = {"http", "socket", "ssl", "subprocess", "requests", "httpx",
                           "aiohttp", "packages", "skill_repos"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_roots, alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                self.assertNotIn(mod.split(".")[0], forbidden_roots, mod)
                if mod == "urllib":
                    for alias in node.names:
                        self.assertNotIn(alias.name, ("request", "error"))
        for bad in ("os.system", "subprocess.", "urlopen", "requests.", "httpx.",
                    "aiohttp.", "eval(", "exec(", "os.environ", "getenv(",
                    "datetime.now(", "time.time(", "utcnow("):
            self.assertNotIn(bad, src)

        def visit(node, stack):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack = stack + [node.name]
            if isinstance(node, ast.Call):
                name = None
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id in ("open", "eval", "exec"):
                    name = fn.id
                elif isinstance(fn, ast.Attribute) and fn.attr in (
                        "read_text", "read_bytes", "write_text", "write_bytes", "open"):
                    name = "." + fn.attr
                if name:
                    self.assertTrue(set(stack) & {"read_json_document", "write_output"},
                                    "unguarded %s in %s" % (name, stack))
            for child in ast.iter_child_nodes(node):
                visit(child, stack)

        visit(tree, [])

    def test_guarded_functions_check_sensitive_path_before_open(self):
        src = RENDER_PATH.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for fname in ("read_json_document", "write_output"):
            fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == fname)
            names = []
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        names.append(node.func.id)
                    elif isinstance(node.func, ast.Attribute):
                        names.append(node.func.attr)
            self.assertIn("is_sensitive_path", names, fname)
            self.assertIn("open", names, fname)
            body_src = src.split("def %s(" % fname, 1)[1]
            next_def = re.search(r"\ndef ", body_src)
            body_src = body_src[:next_def.start()] if next_def else body_src
            self.assertLess(body_src.index("is_sensitive_path"), body_src.index("with open("), fname)

    def test_all_python_files_parse_as_python_38(self):
        files = sorted(list((ROOT / "scripts").glob("*.py")) + list((ROOT / "tests").glob("*.py")))
        self.assertIn(RENDER_PATH, files)
        for path in files:
            ast.parse(path.read_text(encoding="utf-8"), feature_version=(3, 8))


class TestReportExampleArtifact(unittest.TestCase):
    def test_fixtures_are_anonymized_and_complete(self):
        scan_text = FIXTURE_SCAN.read_text(encoding="utf-8")
        triage_text = FIXTURE_TRIAGE.read_text(encoding="utf-8")
        local_user = getpass.getuser()
        for text in (scan_text, triage_text):
            if local_user and local_user not in ("root", "ubuntu", "nobody"):
                self.assertNotIn(local_user, text)
            for secret in SECRETS:
                self.assertNotIn(secret, text)
        doc = json.loads(scan_text)
        triage = json.loads(triage_text)
        self.assertEqual(doc["meta"]["version"], "1.4.0")
        self.assertEqual(doc["meta"]["hostname"], "prod-api-01")
        self.assertEqual(doc["meta"]["user"], "ubuntu")
        self.assertTrue(doc["meta"]["root"])
        self.assertEqual(len(doc["findings"]), 5)
        expected_keys = {
            "f_e2a1564d93afe245fc2e16a436d0d7b0103a178d25079e1cd4d131e8757795b0",
            "f_429484be386fa7783040cc6c790ec5402bc950ee3362602fb37b2fdb6164c3e0",
            "f_c91fd2b40f43026103342ccd07e818cb0b917d74188d1d7dd3009ddc5dad47a7",
            "f_5ca64653e85aff70c0e742e3bfec4a7db9b4b58e9635bdff3af0b3744bc5d54f",
            "f_ebbd5b65a746c006d437ecc3f5271ff470193fff9e762fda0333d8aea22820e6",
        }
        seen_keys = set()
        sev_counts = {"high": 0, "medium": 0, "low": 0}
        for f in doc["findings"]:
            self.assertEqual(f["finding_key"], rr.finding_key(f))
            seen_keys.add(f["finding_key"])
            sev_counts[f["severity"]] += 1
        self.assertEqual(seen_keys, expected_keys)
        self.assertEqual(sev_counts, {"high": 0, "medium": 2, "low": 3})
        self.assertIn("recent", doc)
        self.assertEqual(len(doc["recent"]), 2)
        self.assertIn("timelines", doc)
        self.assertEqual(len(doc["timelines"]), 1)
        self.assertIn("packages", doc)
        self.assertEqual(doc["packages"]["stats"]["total_installed"], 648)
        self.assertEqual(doc["packages"]["stats"]["total_os_security_updates"], 2)
        self.assertEqual(set(doc["packages"]["stats"]["by_ecosystem"]), {"Ubuntu", "PyPI", "Go", "npm"})
        self.assertIn("agent_skills", doc)
        self.assertEqual(len(doc["agent_skills"]["skills"]), 3)
        self.assertIn("repo_check", doc["agent_skills"])
        self.assertIn("diff", doc)
        self.assertIsNotNone(doc["diff"])
        self.assertEqual(triage["verdict"], "Needs Manual Review")
        self.assertEqual(triage["confidence"], "High")
        assessed = {a["finding_key"] for a in triage["finding_assessments"]}
        self.assertEqual(assessed, expected_keys)
        self.assertEqual(set(triage["recommended_next_steps"]), set(rr.NEXT_STEP_KEYS))
        for key in rr.NEXT_STEP_KEYS:
            self.assertTrue(triage["recommended_next_steps"][key], key)

    def test_example_is_current_generated_artifact(self):
        self.assertTrue(EXAMPLE_HTML.is_file())
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "check-example.html"
            p = run_cli([
                "--scan-json", str(FIXTURE_SCAN),
                "--triage-json", str(FIXTURE_TRIAGE),
                "--format", "html", "--lang", "en",
                "--title", "Linux Server Security Scan Report (Anonymized Example)",
                "--output", str(out),
            ])
            self.assertEqual(p.returncode, 0, p.stderr.decode())
            self.assertEqual(out.read_bytes(), EXAMPLE_HTML.read_bytes())

    def test_example_passes_compliance(self):
        doc = EXAMPLE_HTML.read_text(encoding="utf-8")
        self.assertLess(len(doc.encode("utf-8")), 500 * 1024)
        self.assertNotIn(".wrap", doc)
        self.assertNotIn("max-width:960px", doc)
        self.assertNotIn("100vh", doc)
        self.assertNotIn(":root", doc)
        self.assertIn('id="security-report"', doc)
        self.assertIn('id="kpis"', doc)
        self.assertIn('id="section-1-baseline"', doc)
        self.assertIn('id="section-2-findings"', doc)
        self.assertIn('id="section-3-timeline"', doc)
        self.assertIn('id="section-4-packages"', doc)
        self.assertIn('id="section-5-skills"', doc)
        self.assertIn('id="section-6-next-steps"', doc)
        self.assertNotIn('id="section-7-incident-response"', doc)
        self.assertIn("HIGH (0)", doc)
        self.assertIn("MEDIUM (2)", doc)
        self.assertIn("LOW (3)", doc)
        self.assertIn("All (5)", doc)
        self.assertIn("Linux Server Security Scan Report (Anonymized Example)", doc)


class TestScanIntegration(unittest.TestCase):
    def test_scan_finding_emits_deterministic_key_and_unified_text_summary(self):
        if not hasattr(scan, "finding_key"):
            self.skipTest("scan.py v1.4.0 finding_key has not landed yet (owned by Stream A)")
        self.assertEqual(scan.VERSION, rr.VERSION)
        self.assertEqual(rr.VERSION, "1.4.0")
        rep, _ = load_fixture()
        for f in rep["findings"]:
            self.assertEqual(scan.finding_key(f), rr.finding_key(f))
            self.assertEqual(scan.finding_key(f), f["finding_key"])
        f = scan.make_finding(scan.MEDIUM, "baseline", "unit", "Unit finding",
                              path="/tmp/x", detail="d", evidence={"a": 1})
        self.assertEqual(f["finding_key"], scan.finding_key(f))
        self.assertEqual(f["finding_key"], rr.finding_key(f))
        self.assertEqual(f["finding_key"], scan.finding_key(dict(
            f, severity="high", ts=5, detail="other", evidence={"b": 2})))
        out = scan.format_text(rep)
        self.assertIn("HIGH: 0 | MEDIUM: 2 | LOW: 3", out)
        self.assertNotIn("HIGH=0", out)


if __name__ == "__main__":
    unittest.main()
