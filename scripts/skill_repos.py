#!/usr/bin/env python3
"""
GitHub Repository Provenance Health & Star Evaluation for discovered AI Agent
Skills (`scripts/scan.py --check-skill-repos`, enabled by default;
`--no-skill-repos` / `--no-check-skill-repos` to opt out).

PRIVACY & SAFETY GUARANTEES (enforced by tests/test_scan.py AST audit)
  * Python 3.8+ standard library only.
  * Zero direct file opens: this module never reads or writes files.
  * Strictly read-only unauthenticated public GET requests.
  * Outbound network requests occur ONLY inside _https_request(), restricted
    to a single-host HTTPS allowlist (api.github.com) with redirect
    re-validation, HTTPS-only, port 443/None, and no URL userinfo.
  * Zero credentials or tokens are read or sent.
  * Zero network requests when --offline or --strict-privacy is enabled;
    --no-skill-repos / --no-check-skill-repos disables the module entirely.
"""

from __future__ import annotations

import datetime
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"

ALLOWED_HTTPS_HOSTS = frozenset(("api.github.com",))

DEFAULT_MAX_REPOS = 40
MAX_REPO_CHECKS = DEFAULT_MAX_REPOS
API_TIMEOUT = 8.0
API_MAX_BYTES = 1024 * 1024
DEFAULT_VERSION = "1.4.0"

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


# ===========================================================================
# Outbound HTTPS Allowlist Client (the ONLY function allowed to make HTTP calls)
# ===========================================================================
def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Blocked non-HTTPS scheme: {parsed.scheme or 'empty'}")
    if parsed.username or parsed.password:
        raise ValueError("Blocked URL containing userinfo credentials")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HTTPS_HOSTS:
        raise ValueError(f"Blocked non-allowlisted outbound host: {host or 'empty'}")
    if parsed.port not in (None, 443):
        raise ValueError(f"Blocked non-standard HTTPS port: {parsed.port}")
    return url


class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _https_request(
    url: str,
    *,
    version: str = DEFAULT_VERSION,
    timeout: float = API_TIMEOUT,
    max_bytes: int = API_MAX_BYTES,
) -> bytes:
    """Perform an unauthenticated HTTPS GET strictly confined to ALLOWED_HTTPS_HOSTS."""
    _validate_https_url(url)
    req_headers = {
        "User-Agent": f"linux-security-scan/{version}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    opener = urllib.request.build_opener(_AllowlistRedirectHandler())
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        if final_url:
            _validate_https_url(final_url)
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Response exceeded {max_bytes} byte limit")
    return data


def _https_json(
    url: str,
    *,
    version: str = DEFAULT_VERSION,
    timeout: float = API_TIMEOUT,
    max_bytes: int = API_MAX_BYTES,
) -> Any:
    raw = _https_request(url, version=version, timeout=timeout, max_bytes=max_bytes)
    return json.loads(raw.decode("utf-8", errors="replace"))


# ===========================================================================
# Owner / Repo Validation, Star Tiers & Timestamp Helpers
# ===========================================================================
def validate_owner_repo(owner: str, repo: str) -> bool:
    if not isinstance(owner, str) or not isinstance(repo, str):
        return False
    if repo in (".", ".."):
        return False
    return bool(OWNER_RE.match(owner) and REPO_RE.match(repo))


def parse_owner_repo(slug: str) -> tuple | None:
    if not isinstance(slug, str) or slug.count("/") != 1:
        return None
    owner, repo = slug.split("/", 1)
    if not validate_owner_repo(owner, repo):
        return None
    return owner, repo


def star_trust_tier(stars: Any) -> str:
    try:
        n = int(stars or 0)
    except (TypeError, ValueError):
        n = 0
    if n >= 500:
        return "high"
    if n >= 50:
        return "moderate"
    if n >= 10:
        return "low"
    return "very_low"


def _parse_github_ts(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    s = value.strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    dt: datetime.datetime | None = None
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt = datetime.datetime.strptime(value.strip(), fmt)
                break
            except ValueError:
                continue
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def compute_age_days(created_at: Any, now: datetime.datetime | None = None) -> int | None:
    created = _parse_github_ts(created_at)
    if created is None:
        return None
    if now is None:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
    elif now.tzinfo is None:
        now_dt = now.replace(tzinfo=datetime.timezone.utc)
    else:
        now_dt = now.astimezone(datetime.timezone.utc)
    days = int((now_dt - created).total_seconds() // 86400)
    return max(0, days)


def _fetch_repo_payload(owner: str, repo: str, version: str) -> Any:
    if not validate_owner_repo(owner, repo):
        raise ValueError("Invalid GitHub owner/repo identifier")
    url = f"https://api.github.com/repos/{owner}/{repo}"
    _validate_https_url(url)
    return _https_json(url, version=version, timeout=API_TIMEOUT, max_bytes=API_MAX_BYTES)


def _evaluate_repo_payload(
    slug: str,
    payload: Any,
    now: datetime.datetime | None,
) -> dict[str, Any]:
    parsed = parse_owner_repo(slug)
    if parsed is None:
        raise ValueError("Invalid GitHub slug")
    owner, repo = parsed
    if not isinstance(payload, dict):
        raise ValueError("Unexpected GitHub API response type")
    try:
        stars = int(payload.get("stargazers_count", 0) or 0)
    except (TypeError, ValueError):
        stars = 0
    disabled = bool(payload.get("disabled"))
    archived = bool(payload.get("archived"))
    full_name = str(payload.get("full_name") or slug)
    created_at = str(payload.get("created_at") or "")
    age_days = compute_age_days(created_at, now)
    tier = star_trust_tier(stars)
    new_repo = age_days is not None and age_days < 30
    return {
        "repo": slug,
        "status": "ok",
        "stars": stars,
        "trust_tier": tier,
        "age_days": age_days,
        "new_repo": new_repo,
        "archived": archived,
        "disabled": disabled,
        "full_name": full_name,
        "created_at": created_at,
    }


def _set_skill_status(skill: dict[str, Any], status: str) -> None:
    skill["repo_status"] = status


def _apply_result(skill: dict[str, Any], result: dict[str, Any]) -> None:
    status = str(result.get("status") or "error")
    if status in ("ok", "not_found"):
        skill["repo_status"] = "checked"
    else:
        skill["repo_status"] = status
    skill["trust"] = {
        "status": status,
        "stars": result.get("stars"),
        "trust_tier": result.get("trust_tier", ""),
        "age_days": result.get("age_days"),
        "new_repo": bool(result.get("new_repo", False)),
        "archived": bool(result.get("archived", False)),
        "disabled": bool(result.get("disabled", False)),
    }


def _emit_repo_findings(
    skill: dict[str, Any],
    slug: str,
    result: dict[str, Any],
    make_finding: Callable[..., dict],
    emitted: set,
) -> list[dict]:
    out: list[dict] = []
    path = str(skill.get("realpath") or skill.get("path") or "")
    skill_name = str(skill.get("name") or "")

    def add(
        severity: str,
        code: str,
        title: str,
        detail: str,
        evidence: dict[str, Any] | None = None,
    ) -> None:
        key = (path, code, slug.lower())
        if key in emitted:
            return
        emitted.add(key)
        out.append(make_finding(
            severity, "agent", code, title,
            path=path, detail=detail, evidence=evidence,
        ))

    status = str(result.get("status") or "error")
    if status == "not_found":
        add(
            MEDIUM,
            "skill_repo_not_found",
            f"AI agent skill GitHub repository not found: {slug}",
            f"api.github.com returned 404 for {slug}; private GitHub repositories also return 404 to unauthenticated requests.",
            {"repo": slug, "http_status": 404, "skill": skill_name},
        )
        return out

    if status != "ok":
        return out

    stars = result.get("stars")
    tier = result.get("trust_tier", "")
    age_days = result.get("age_days")
    evidence = {
        "repo": slug,
        "stars": stars,
        "trust_tier": tier,
        "age_days": age_days,
        "new_repo": bool(result.get("new_repo")),
        "skill": skill_name,
    }

    if result.get("disabled"):
        add(
            HIGH,
            "skill_repo_disabled",
            f"AI agent skill GitHub repository is disabled: {slug}",
            f"Repository {slug} is disabled on GitHub (stars={stars}, age_days={age_days}).",
            evidence,
        )
    if result.get("archived"):
        add(
            LOW,
            "skill_repo_archived",
            f"AI agent skill GitHub repository is archived: {slug}",
            f"Repository {slug} is archived on GitHub (stars={stars}, age_days={age_days}).",
            evidence,
        )
    full_name = str(result.get("full_name") or slug)
    if full_name.lower() != slug.lower():
        add(
            LOW,
            "skill_repo_transferred",
            f"AI agent skill GitHub repository was transferred: {slug}",
            f"Repository {slug} now resolves to {full_name} (stars={stars}, trust_tier={tier}).",
            dict(evidence, resolved_repo=full_name),
        )

    if (
        isinstance(stars, int)
        and stars < 10
        and not skill.get("self_scanner")
        and skill.get("source") != "builtin"
    ):
        add(
            LOW,
            "skill_repo_very_low_stars",
            f"AI agent skill GitHub repository has very low stars: {slug}",
            f"stars={stars} age_days={age_days} trust_tier={tier}; low star count is a review-priority signal, not proof of malware.",
            evidence,
        )

    static_count = 0
    try:
        static_count = int(skill.get("static_finding_count", 0) or 0)
    except (TypeError, ValueError):
        static_count = 0
    is_low_trust = (isinstance(stars, int) and stars < 10) or bool(result.get("new_repo"))
    if is_low_trust and static_count > 0:
        add(
            MEDIUM,
            "skill_repo_low_trust_with_findings",
            f"Low-trust AI agent skill repository combined with static findings: {slug}",
            f"stars={stars} age_days={age_days} trust_tier={tier} static_findings={static_count}",
            dict(evidence, static_findings=static_count),
        )
    return out


# ===========================================================================
# Main Entry Point Called by scripts/scan.py
# ===========================================================================
def check_skill_repos(
    skills: list[dict[str, Any]],
    *,
    version: str,
    offline: bool,
    strict_privacy: bool,
    make_finding: Callable[..., dict],
    record_skipped_tier2: Callable[[str], None],
    verbose: bool = False,
    now: datetime.datetime | None = None,
) -> tuple[dict[str, Any], list[dict]]:
    """Evaluate discovered skills' GitHub repositories (unauthenticated GET only)."""
    if strict_privacy:
        mode = "strict-privacy-offline"
        record_skipped_tier2("skill_repo_network_queries")
    elif offline:
        mode = "offline"
    else:
        mode = "online"

    coverage_notes: list[str] = []
    findings: list[dict] = []
    emitted: set = set()

    if mode != "online":
        status = "skipped_strict_privacy" if mode == "strict-privacy-offline" else "skipped_offline"
        for s in skills:
            _set_skill_status(s, status)
        coverage_notes.append(
            "GitHub repository checks skipped (--strict-privacy)." if mode == "strict-privacy-offline"
            else "GitHub repository checks skipped (--offline)."
        )
        return {
            "mode": mode,
            "checked": 0,
            "unique_repos": 0,
            "max_repo_checks": DEFAULT_MAX_REPOS,
            "rate_limited": False,
            "coverage_notes": coverage_notes,
            "repos": [],
        }, findings

    skill_links: list[tuple[dict[str, Any], str, str]] = []
    unique: dict[str, str] = {}
    for s in skills:
        parsed = parse_owner_repo(str(s.get("github_repo") or ""))
        if parsed is None:
            continue
        owner, repo = parsed
        slug = f"{owner}/{repo}"
        key = slug.lower()
        unique.setdefault(key, slug)
        skill_links.append((s, key, slug))

    keys_sorted = sorted(unique.keys())
    to_check = keys_sorted[:DEFAULT_MAX_REPOS]
    capped_keys = set(keys_sorted[DEFAULT_MAX_REPOS:])
    if capped_keys:
        coverage_notes.append(
            f"GitHub repository checks capped at {DEFAULT_MAX_REPOS}; {len(capped_keys)} unique repository(ies) skipped."
        )
    if not unique:
        coverage_notes.append("No discovered AI agent skills had a GitHub repository slug to check.")

    results: dict[str, dict[str, Any]] = {}
    rate_limited = False
    checked = 0
    error_count = 0

    for idx, key in enumerate(to_check):
        slug = unique[key]
        if rate_limited:
            results[key] = {"repo": slug, "status": "rate_limited"}
            continue
        parsed = parse_owner_repo(slug)
        if parsed is None:
            results[key] = {"repo": slug, "status": "error"}
            continue
        owner, repo = parsed
        checked += 1
        try:
            payload = _fetch_repo_payload(owner, repo, version)
            results[key] = _evaluate_repo_payload(slug, payload, now)
        except urllib.error.HTTPError as exc:
            code = int(getattr(exc, "code", 0) or 0)
            try:
                exc.close()
            except Exception:
                pass
            if code in (403, 429):
                rate_limited = True
                results[key] = {"repo": slug, "status": "rate_limited", "http_status": code}
            elif code == 404:
                results[key] = {
                    "repo": slug,
                    "status": "not_found",
                    "http_status": 404,
                    "stars": None,
                    "trust_tier": "",
                    "age_days": None,
                    "new_repo": False,
                    "archived": False,
                    "disabled": False,
                }
            else:
                error_count += 1
                results[key] = {"repo": slug, "status": "error", "http_status": code}
        except (urllib.error.URLError, ValueError, OSError, TimeoutError):
            error_count += 1
            results[key] = {"repo": slug, "status": "error"}

    if rate_limited:
        coverage_notes.append(
            "GitHub API rate limit reached (HTTP 403/429); remaining repository checks were halted. "
            "Re-run later or rely on offline static findings."
        )
    if error_count:
        coverage_notes.append(
            f"{error_count} GitHub repository check(s) failed due to network or API errors."
        )

    for skill, key, slug in skill_links:
        if key in capped_keys:
            _set_skill_status(skill, "skipped_cap")
            skill.pop("trust", None)
            continue
        result = results.get(key)
        if result is None:
            _set_skill_status(skill, "skipped_cap")
            continue
        _apply_result(skill, result)
        findings.extend(_emit_repo_findings(skill, slug, result, make_finding, emitted))

    repos_out = [results[k] for k in sorted(results.keys())]
    report = {
        "mode": mode,
        "checked": checked,
        "unique_repos": len(unique),
        "max_repo_checks": DEFAULT_MAX_REPOS,
        "rate_limited": rate_limited,
        "coverage_notes": list(dict.fromkeys(coverage_notes)),
        "repos": repos_out,
    }
    return report, findings
