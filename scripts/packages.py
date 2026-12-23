#!/usr/bin/env python3
"""
Local Package Inventory, Vulnerability (CVE), OS Update & Lifecycle Audit
for linux-security-scan-skill (`scripts/scan.py --packages`, enabled by
default; `--no-packages` to opt out).

PRIVACY & SAFETY GUARANTEES (enforced by tests/test_scan.py AST audit)
  * Python 3.8+ standard library only.
  * Zero direct file opens: every file read passes through ctx.safe_read_text,
    ctx.safe_load_json, or ctx.safe_read_go_buildinfo (enforcing _guard()).
  * Strictly read-only: never runs apt update, dnf makecache, pacman -Sy,
    apk update, zypper refresh, or any package install/upgrade/remove command.
  * Outbound network requests occur ONLY inside _https_request(), restricted to
    an 8-host HTTPS allowlist with redirect re-validation, sending strictly
    (ecosystem, name, version).
  * Zero network requests when --offline or --strict-privacy is enabled;
    --no-packages disables the module entirely.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import datetime
import json
import math
import os
import re
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"

DEFAULT_USER_AGENT = "linux-security-scan/1.4.0"

ALLOWED_HTTPS_HOSTS = frozenset((
    "api.osv.dev",
    "pypi.org",
    "registry.npmjs.org",
    "crates.io",
    "rubygems.org",
    "proxy.golang.org",
    "repo.packagist.org",
    "formulae.brew.sh",
))

OSV_BATCH_SIZE = 500
MAX_OSV_DETAIL_FETCHES = 120
MAX_REGISTRY_CHECKS_PER_ECOSYSTEM = 200
MAX_CRATES_IO_CHECKS = 50
MAX_GO_BINARIES = 150

UBUNTU_LTS_VERSIONS = frozenset(("16.04", "18.04", "20.04", "22.04", "24.04", "26.04"))

# Built-in offline Linux distro End-of-Life (EOL) dates (YYYY-MM-DD).
# Uses free public security/LTS dates; Ubuntu also carries 10-year ESM dates when ESM is active.
DISTRO_EOL_TABLE: dict[tuple[str, str], str] = {
    # Debian (including free public Debian LTS)
    ("debian", "9"): "2022-06-30",
    ("debian", "10"): "2024-06-30",
    ("debian", "11"): "2026-08-31",
    ("debian", "12"): "2028-06-30",
    ("debian", "13"): "2030-06-30",
    # Ubuntu Standard Support
    ("ubuntu", "16.04"): "2021-04-30",
    ("ubuntu", "18.04"): "2023-05-31",
    ("ubuntu", "20.04"): "2025-05-31",
    ("ubuntu", "22.04"): "2027-04-30",
    ("ubuntu", "23.10"): "2024-07-11",
    ("ubuntu", "24.04"): "2029-05-31",
    ("ubuntu", "24.10"): "2025-07-10",
    ("ubuntu", "25.04"): "2026-01-15",
    ("ubuntu", "25.10"): "2026-07-15",
    ("ubuntu", "26.04"): "2031-05-31",
    # Alpine Linux
    ("alpine", "3.15"): "2023-11-01",
    ("alpine", "3.16"): "2024-05-23",
    ("alpine", "3.17"): "2024-11-22",
    ("alpine", "3.18"): "2025-05-09",
    ("alpine", "3.19"): "2025-11-01",
    ("alpine", "3.20"): "2026-05-01",
    ("alpine", "3.21"): "2026-11-01",
    ("alpine", "3.22"): "2027-05-01",
    ("alpine", "3.23"): "2027-11-01",
    # CentOS / RHEL / Rocky / Alma / Amazon / Fedora
    ("centos", "7"): "2024-06-30",
    ("centos", "8"): "2021-12-31",
    ("rocky", "8"): "2029-05-31",
    ("rocky", "9"): "2032-05-31",
    ("rocky", "10"): "2035-05-31",
    ("almalinux", "8"): "2029-05-31",
    ("almalinux", "9"): "2032-05-31",
    ("almalinux", "10"): "2035-05-31",
    ("rhel", "7"): "2024-06-30",
    ("rhel", "8"): "2029-05-31",
    ("rhel", "9"): "2032-05-31",
    ("rhel", "10"): "2035-05-31",
    ("amzn", "2"): "2026-06-30",
    ("amzn", "2023"): "2028-03-15",
    ("fedora", "38"): "2024-05-21",
    ("fedora", "39"): "2024-11-26",
    ("fedora", "40"): "2025-05-13",
    ("fedora", "41"): "2025-11-19",
    ("fedora", "42"): "2026-05-13",
    ("fedora", "43"): "2026-12-02",
    ("fedora", "44"): "2027-05-19",
}

UBUNTU_ESM_EOL_TABLE: dict[str, str] = {
    "16.04": "2026-04-30",
    "18.04": "2028-04-30",
    "20.04": "2030-04-30",
    "22.04": "2032-04-30",
    "24.04": "2034-05-31",
    "26.04": "2036-05-31",
}

GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"
GO_MODINFO_SENTINEL_START = b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6"
GO_MODINFO_SENTINEL_END = b"\xf9\x32\x43\x31\x86\x18\x20\x00\x82\x08\x10\x40\x16\xd8\xf2\x65"
GO_PSEUDO_VER_RE = re.compile(r"(?:^v?0\.0\.0-\d{14}-[0-9a-f]{12,}$|-\d+\.\d{14}-[0-9a-f]{12,}$|-0\.\d{14}-[0-9a-f]{12,}$)", re.I)
GIT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$", re.I)
CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
DISTRO_TRACKER_PREFIXES = ("DEBIAN-CVE-", "UBUNTU-CVE-", "ALPINE-CVE-")
TIER_A_ADVISORY_PREFIXES = ("GHSA-", "PYSEC-", "RUSTSEC-", "GO-", "DSA-", "DLA-", "USN-", "RLSA-", "ALSA-")


@dataclasses.dataclass
class ScanContext:
    home: Path
    target_uid: int
    target_gid: int
    target_user: str
    euid: int
    version: str
    is_linux: bool
    strict_privacy: bool
    offline: bool
    verbose: bool
    os_release: dict
    kernel_release: str
    run_cmd: Callable[..., tuple]
    run_user_cmd: Callable[..., tuple]
    safe_read_text: Callable[..., Any]
    safe_read_bytes: Callable[..., Any]
    safe_load_json: Callable[..., Any]
    safe_read_go_buildinfo: Callable[..., Any]
    redact: Callable[..., str]
    make_finding: Callable[..., dict]
    record_skipped_tier2: Callable[[str], None]


def make_record(
    *,
    ecosystem: str,
    name: str,
    version: str,
    raw_version: str = "",
    source: str,
    source_pkg: str = "",
    installed_path: str = "",
    tap: str = "",
    channel: str = "",
    osv_ecosystem: str = "",
    osv_name: str = "",
    osv_version: str = "",
    status: str = "ok",
) -> dict[str, Any]:
    raw_v = raw_version or version
    return {
        "ecosystem": ecosystem,
        "name": name,
        "source_pkg": source_pkg,
        "version": version,
        "raw_version": raw_v,
        "source": source,
        "sources": [source],
        "installed_path": installed_path,
        "tap": tap,
        "channel": channel,
        "osv_ecosystem": osv_ecosystem,
        "osv_name": osv_name or name,
        "osv_version": osv_version if osv_version else version,
        "latest_version": "",
        "update_available": False,
        "security_update": False,
        "lifecycle": "active",
        "lifecycle_reason": "",
        "vulns": [],
        "status": status,
    }


def is_valid_osv_ecosystem(eco: str) -> bool:
    if not eco:
        return False
    if eco in ("PyPI", "npm", "crates.io", "Go", "RubyGems", "Packagist"):
        return True
    if re.match(r"^Debian:\d+$", eco):
        return True
    if re.match(r"^Ubuntu:(?:Pro:)?\d+\.\d+(?::LTS)?$", eco):
        return True
    if re.match(r"^Alpine:v\d+\.\d+$", eco):
        return True
    if re.match(r"^(?:Rocky Linux|AlmaLinux):\d+$", eco):
        return True
    return False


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
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    max_bytes: int = 2 * 1024 * 1024,
    user_agent: str = DEFAULT_USER_AGENT,
) -> bytes:
    """Perform an HTTPS request strictly confined to ALLOWED_HTTPS_HOSTS."""
    _validate_https_url(url)
    req_headers = {
        "User-Agent": user_agent,
        "Accept": "application/json",
    }
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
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
    method: str = "GET",
    payload: Any = None,
    timeout: float = 8.0,
    max_bytes: int = 2 * 1024 * 1024,
    user_agent: str = DEFAULT_USER_AGENT,
) -> Any:
    body = None
    headers: dict[str, str] = {}
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    raw = _https_request(
        url,
        method=method,
        body=body,
        headers=headers,
        timeout=timeout,
        max_bytes=max_bytes,
        user_agent=user_agent,
    )
    return json.loads(raw.decode("utf-8", errors="replace"))


# ===========================================================================
# Pure-stdlib Version Comparison & CVSS v3.0 / v3.1 Base Score Calculator
# ===========================================================================
_PRERELEASE_RE = re.compile(r"^(.*?)(?:[-_.]?(alpha|a|beta|b|rc|pre|preview|dev|canary)(\d*))?$", re.I)
_PRE_RANK = {
    "dev": 0,
    "canary": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "pre": 3,
    "preview": 3,
    "rc": 4,
    "": 5,  # final release
}


def _split_version_key(ver: str) -> tuple | None:
    s = ver.strip()
    if not s:
        return None
    sl = s.lower()
    if sl in ("latest", "head", "(devel)", "devel", "unknown", "*"):
        return None
    if any(ch in s for ch in ("^", "~", ">", "<", "=", "|", " ")):
        return None
    if GO_PSEUDO_VER_RE.search(s):
        return None
    if s[0] in ("v", "V") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if GIT_HASH_RE.match(s) and not "." in s and len(s) >= 7 and not s.isdigit():
        return None
    # Strip build metadata (+...)
    s = s.split("+", 1)[0]
    m = _PRERELEASE_RE.match(s)
    if not m:
        core_str, pre_tag, pre_num_s = s, "", ""
    else:
        core_str = m.group(1) or ""
        pre_tag = (m.group(2) or "").lower()
        pre_num_s = m.group(3) or ""
    if not core_str:
        return None
    raw_parts = re.split(r"[._\-]+", core_str)
    parts: list[tuple[int, Any]] = []
    for p in raw_parts:
        if not p:
            continue
        if p.isdigit():
            parts.append((1, int(p)))
        else:
            m_lead = re.match(r"^(\d+)([A-Za-z]+.*)$", p)
            if m_lead:
                parts.append((1, int(m_lead.group(1))))
                parts.append((0, m_lead.group(2).lower()))
            else:
                parts.append((0, p.lower()))
    if not parts:
        return None
    # Normalize trailing numeric zeros in core version (e.g. 1.2 == 1.2.0)
    while len(parts) > 1 and parts[-1] == (1, 0):
        parts.pop()
    pre_rank = _PRE_RANK.get(pre_tag, 5)
    pre_num = int(pre_num_s) if pre_num_s.isdigit() else 0
    return (tuple(parts), pre_rank, pre_num)


def _compare_versions(installed: str, latest: str) -> int | None:
    """Return -1 if installed < latest, 0 if equal, 1 if installed > latest, None if incomparable."""
    k1 = _split_version_key(installed)
    k2 = _split_version_key(latest)
    if k1 is None or k2 is None:
        return None
    p1, r1, n1 = k1
    p2, r2, n2 = k2
    max_len = max(len(p1), len(p2))
    for idx in range(max_len):
        a = p1[idx] if idx < len(p1) else (1, 0)
        b = p2[idx] if idx < len(p2) else (1, 0)
        if a[0] == b[0]:
            if a[1] < b[1]:
                return -1
            if a[1] > b[1]:
                return 1
        else:
            sa, sb = str(a[1]), str(b[1])
            if sa < sb:
                return -1
            if sa > sb:
                return 1
    if (r1, n1) < (r2, n2):
        return -1
    if (r1, n1) > (r2, n2):
        return 1
    return 0


def _split_brew_version(raw: str) -> tuple[str, int]:
    if "_" in raw:
        base, rev_s = raw.rsplit("_", 1)
        if rev_s.isdigit():
            return base, int(rev_s)
    return raw, 0


def _compare_brew_versions(installed_raw: str, latest_stable: str, latest_revision: int) -> int | None:
    inst_base, inst_rev = _split_brew_version(installed_raw)
    cmp_base = _compare_versions(inst_base, latest_stable)
    if cmp_base is None:
        return None
    if cmp_base != 0:
        return cmp_base
    if inst_rev < latest_revision:
        return -1
    if inst_rev > latest_revision:
        return 1
    return 0


def compute_cvss_v3_score(vector: str) -> float | None:
    """Pure-stdlib FIRST.org CVSS v3.0 / v3.1 base score calculator."""
    if not vector:
        return None
    s = vector.strip()
    if s.replace(".", "", 1).isdigit():
        try:
            val = float(s)
            return val if 0.0 <= val <= 10.0 else None
        except ValueError:
            return None
    if not (s.startswith("CVSS:3.0/") or s.startswith("CVSS:3.1/")):
        return None
    metrics: dict[str, str] = {}
    for seg in s.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            metrics[k.upper()] = v.upper()
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[metrics["AV"]]
        ac = {"L": 0.77, "H": 0.44}[metrics["AC"]]
        ui = {"N": 0.85, "R": 0.62}[metrics["UI"]]
        scope = metrics["S"]
        if scope not in ("U", "C"):
            return None
        if scope == "U":
            pr = {"N": 0.85, "L": 0.62, "H": 0.27}[metrics["PR"]]
        else:
            pr = {"N": 0.85, "L": 0.68, "H": 0.50}[metrics["PR"]]
        c = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["C"]]
        i = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["I"]]
        a = {"H": 0.56, "L": 0.22, "N": 0.0}[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a)
    if iss <= 0.0:
        return 0.0
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0) if scope == "U" else min(1.08 * (impact + exploitability), 10.0)
    # Standard CVSS v3.1 integer-scaled roundup to 1 decimal place
    int_input = round(raw * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


# ===========================================================================
# Section 4.1 & 4.2: Linux OS Packages, Cached Security Updates, Reboot & EOL
# ===========================================================================
def detect_ubuntu_esm(dpkg_records: list[dict], apt_sources_dir: str = "/etc/apt/sources.list.d") -> bool:
    for rec in dpkg_records:
        rv = rec.get("raw_version", "")
        if "+esm" in rv or "~esm" in rv:
            return True
    if os.path.isdir(apt_sources_dir):
        try:
            for entry in os.scandir(apt_sources_dir):
                nl = entry.name.lower()
                if "ubuntu-esm" in nl and nl.endswith((".list", ".sources")):
                    return True
        except OSError:
            pass
    return False


def resolve_osv_distro_ecosystem(os_release: dict, esm_active: bool = False) -> tuple[str, str, str]:
    """Return (display_ecosystem, osv_ecosystem, unsupported_note)."""
    distro_id = (os_release.get("ID") or "").strip().lower()
    ver_id = (os_release.get("VERSION_ID") or "").strip()

    if distro_id == "debian":
        major = ver_id.split(".", 1)[0]
        if major.isdigit():
            return "Debian", f"Debian:{major}", ""
        return "Debian", "", "Debian testing/unstable lacks a fixed VERSION_ID for OSV.dev distro CVE queries."

    if distro_id == "ubuntu":
        if re.match(r"^\d+\.\d+$", ver_id):
            if ver_id in UBUNTU_LTS_VERSIONS:
                if esm_active:
                    return "Ubuntu", f"Ubuntu:Pro:{ver_id}:LTS", ""
                return "Ubuntu", f"Ubuntu:{ver_id}:LTS", ""
            return "Ubuntu", f"Ubuntu:{ver_id}", ""
        return "Ubuntu", "", "Could not map Ubuntu VERSION_ID to an OSV.dev ecosystem."

    if distro_id == "alpine":
        parts = ver_id.split(".")
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            return "Alpine", f"Alpine:v{parts[0]}.{parts[1]}", ""
        return "Alpine", "", "Alpine edge/rolling VERSION_ID is not mapped to a fixed OSV.dev release branch."

    if distro_id == "rocky":
        major = ver_id.split(".", 1)[0]
        if major.isdigit():
            return "Rocky Linux", f"Rocky Linux:{major}", ""

    if distro_id == "almalinux":
        major = ver_id.split(".", 1)[0]
        if major.isdigit():
            return "AlmaLinux", f"AlmaLinux:{major}", ""

    if distro_id == "arch":
        return (
            "Arch Linux",
            "",
            "Arch Linux packages are not indexed as a native OSV.dev distro ecosystem; local inventory and cached pacman -Qu updates were checked.",
        )

    if distro_id in ("rhel", "fedora", "centos", "amzn", "ol", "sles", "opensuse-leap", "opensuse-tumbleweed"):
        label = os_release.get("NAME") or distro_id.upper()
        return (
            "RPM",
            "",
            f"{label} OS packages require vendor repository/module stream scoping not uniformly indexed in OSV.dev; local inventory and cached security updates were checked.",
        )

    if distro_id:
        return (
            distro_id.capitalize(),
            "",
            f"Distro '{distro_id}' is a derivative or unindexed OS release in OSV.dev; local OS inventory and cached updates were checked without guessing an upstream distro ID.",
        )
    return "Linux OS", "", ""


def evaluate_distro_eol(
    os_release: dict,
    *,
    esm_active: bool = False,
    today: datetime.date | None = None,
) -> dict[str, Any]:
    """Evaluate offline distro EOL status against DISTRO_EOL_TABLE."""
    cur_date = today or datetime.date.today()
    distro_id = (os_release.get("ID") or "").strip().lower()
    ver_id = (os_release.get("VERSION_ID") or "").strip()
    out = {"eol_date": "", "eol_status": "unknown", "days_remaining": None}
    if not distro_id or not ver_id:
        return out

    key_ver = ver_id
    if distro_id in ("debian", "centos", "rocky", "almalinux", "rhel", "fedora"):
        key_ver = ver_id.split(".", 1)[0]
    elif distro_id == "alpine":
        parts = ver_id.split(".")
        if len(parts) >= 2:
            key_ver = f"{parts[0]}.{parts[1]}"

    eol_s = ""
    if distro_id == "ubuntu" and esm_active and key_ver in UBUNTU_ESM_EOL_TABLE:
        eol_s = UBUNTU_ESM_EOL_TABLE[key_ver]
    else:
        eol_s = DISTRO_EOL_TABLE.get((distro_id, key_ver), "")

    if not eol_s:
        return out

    eol_dt = datetime.date.fromisoformat(eol_s)
    delta_days = (eol_dt - cur_date).days
    out["eol_date"] = eol_s
    out["days_remaining"] = delta_days
    if delta_days < -180:
        out["eol_status"] = "eol_critical"
    elif delta_days < 0:
        out["eol_status"] = "eol"
    elif delta_days <= 90:
        out["eol_status"] = "eol_soon"
    else:
        out["eol_status"] = "supported"
    return out


def parse_dpkg_query_output(text: str, display_eco: str, osv_eco: str) -> list[dict]:
    records = []
    status = "ok" if osv_eco else "unsupported"
    for raw in text.splitlines():
        if not raw.strip():
            continue
        parts = raw.split("\t")
        if len(parts) < 3:
            continue
        pkg_status = parts[0].strip().lower()
        if pkg_status != "install ok installed":
            continue
        pkg = parts[1].strip()
        ver = parts[2].strip()
        src_pkg = parts[3].strip() if len(parts) > 3 and parts[3].strip() else pkg
        # Strip optional " (version)" if ever present in source field
        src_pkg = src_pkg.split(" ", 1)[0].strip()
        src_ver = parts[4].strip() if len(parts) > 4 and parts[4].strip() else ver
        if not pkg or not ver:
            continue
        records.append(make_record(
            ecosystem=display_eco,
            name=pkg,
            source_pkg=src_pkg,
            version=ver,
            raw_version=ver,
            source="dpkg",
            osv_ecosystem=osv_eco,
            osv_name=src_pkg,
            osv_version=src_ver,
            status=status,
        ))
    return records


def parse_apk_installed_text(text: str, display_eco: str, osv_eco: str) -> list[dict]:
    records = []
    status = "ok" if osv_eco else "unsupported"
    cur_p, cur_v, cur_o = "", "", ""

    def _flush() -> None:
        nonlocal cur_p, cur_v, cur_o
        if cur_p and cur_v:
            src = cur_o or cur_p
            records.append(make_record(
                ecosystem=display_eco,
                name=cur_p,
                source_pkg=src,
                version=cur_v,
                raw_version=cur_v,
                source="apk",
                osv_ecosystem=osv_eco,
                osv_name=src,
                osv_version=cur_v,
                status=status,
            ))
        cur_p, cur_v, cur_o = "", "", ""

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            _flush()
            continue
        if line.startswith("P:"):
            cur_p = line[2:].strip()
        elif line.startswith("V:"):
            cur_v = line[2:].strip()
        elif line.startswith("o:"):
            cur_o = line[2:].strip()
    _flush()
    return records


def parse_rpm_qa_output(text: str, display_eco: str, osv_eco: str) -> list[dict]:
    records = []
    status = "ok" if osv_eco else "unsupported"
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name = parts[0].strip()
        if name == "gpg-pubkey":
            continue
        epoch_raw = parts[1].strip()
        ver_rel = parts[2].strip()
        src_rpm = parts[3].strip() if len(parts) > 3 else ""
        if not name or not ver_rel:
            continue
        epoch = "0" if epoch_raw in ("", "(none)", "0") else epoch_raw
        disp_ver = ver_rel if epoch == "0" else f"{epoch}:{ver_rel}"
        osv_ver = f"{epoch}:{ver_rel}"
        src_pkg = re.sub(r"-[^-]+-[^-]+\.[^.]+\.rpm$", "", src_rpm) if src_rpm.endswith(".rpm") else name
        records.append(make_record(
            ecosystem=display_eco,
            name=name,
            source_pkg=src_pkg,
            version=disp_ver,
            raw_version=disp_ver,
            source="rpm",
            osv_ecosystem=osv_eco,
            osv_name=name,
            osv_version=osv_ver,
            status=status,
        ))
    return records


def parse_pacman_q_output(text: str) -> list[dict]:
    records = []
    for raw in text.splitlines():
        parts = raw.strip().split()
        if len(parts) != 2:
            continue
        name, ver = parts
        records.append(make_record(
            ecosystem="Arch Linux",
            name=name,
            source_pkg=name,
            version=ver,
            raw_version=ver,
            source="pacman",
            osv_ecosystem="",
            status="unsupported",
        ))
    return records


_APT_INST_RE = re.compile(r"^Inst\s+(\S+)(?:\s+\[([^\]]+)\])?\s+\(([^\s\)]+)\s+([^)\[]+)")


def parse_apt_sim_output(text: str, ecosystem: str) -> list[dict]:
    updates = []
    for raw in text.splitlines():
        m = _APT_INST_RE.match(raw.strip())
        if not m:
            continue
        pkg_raw, old_ver, new_ver, origin = m.group(1), m.group(2) or "", m.group(3), m.group(4).strip()
        pkg = pkg_raw.split(":", 1)[0]
        ol = origin.lower()
        is_sec = ("-security" in ol) or ("debian-security" in ol) or ("esm-" in ol)
        updates.append({
            "ecosystem": ecosystem,
            "name": pkg,
            "version": old_ver,
            "latest_version": new_ver,
            "source": "apt-cache",
            "security": is_sec,
        })
    return updates


def parse_dnf_check_update_output(text: str, ecosystem: str, security_names: set[str] | None = None) -> list[dict]:
    updates = []
    sec_set = security_names or set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Last metadata", "Obsoleting", "Security:")):
            continue
        parts = line.split()
        if len(parts) < 3 or "." not in parts[0]:
            continue
        name_arch, new_ver, repo = parts[0], parts[1], parts[2]
        name = name_arch.rsplit(".", 1)[0]
        if not name or name.lower() in ("obsoleting",):
            continue
        is_sec = (name in sec_set) or ("security" in repo.lower())
        updates.append({
            "ecosystem": ecosystem,
            "name": name,
            "version": "",
            "latest_version": new_ver,
            "source": "dnf-cache",
            "security": is_sec,
        })
    return updates


_APK_UPGRADE_RE = re.compile(r"^(\S+)-(\d[^\s]*)\s+<\s+(\S+)\s*$")


def parse_apk_version_output(text: str, ecosystem: str = "Alpine") -> list[dict]:
    updates = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("Installed:"):
            continue
        m = _APK_UPGRADE_RE.match(line)
        if not m:
            continue
        updates.append({
            "ecosystem": ecosystem,
            "name": m.group(1),
            "version": m.group(2),
            "latest_version": m.group(3),
            "source": "apk-cache",
            "security": False,
        })
    return updates


def detect_pending_kernel_reboot(
    ctx: ScanContext,
    os_records: list[dict],
    *,
    reboot_required_path: str = "/var/run/reboot-required",
    reboot_pkgs_path: str = "/var/run/reboot-required.pkgs",
) -> tuple[bool, str, str]:
    """Return (reboot_required, latest_installed_kernel, reason)."""
    running = ctx.kernel_release.strip()
    latest_installed = running
    reasons: list[str] = []

    if os.path.isfile(reboot_required_path):
        pkgs_txt = ctx.safe_read_text(reboot_pkgs_path, max_bytes=16384, purpose="reboot-required.pkgs", allow_in_strict=True) or ""
        pkgs = [ln.strip() for ln in pkgs_txt.splitlines() if ln.strip()]
        if pkgs:
            reasons.append(f"{reboot_required_path} ({', '.join(pkgs[:5])})")
        else:
            reasons.append(reboot_required_path)

    if ctx.is_linux and shutil.which("needs-restarting"):
        rc, out, _ = ctx.run_cmd(["needs-restarting", "-r"], timeout=8.0)
        if rc == 1:
            reasons.append("needs-restarting -r reported reboot required")

    # Same-flavor installed kernel comparison
    if running:
        # Debian / Ubuntu flavor pattern: e.g. 6.8.0-51-generic -> prefix=(6,8,0,51), flavor="generic"
        m_deb = re.match(r"^(\d+\.\d+\.\d+-\d+)-([A-Za-z0-9_\-]+)$", running)
        if m_deb:
            run_ver_abi, flavor = m_deb.group(1), m_deb.group(2)
            best_ver = run_ver_abi
            pat = re.compile(r"^linux-image-(\d+\.\d+\.\d+-\d+)-" + re.escape(flavor) + r"$")
            for rec in os_records:
                if rec["source"] != "dpkg":
                    continue
                mp = pat.match(rec["name"])
                if mp:
                    cand = mp.group(1)
                    if _compare_versions(best_ver, cand) == -1:
                        best_ver = cand
            if best_ver != run_ver_abi:
                latest_installed = f"{best_ver}-{flavor}"
                reasons.append(f"installed kernel {latest_installed} > running {running}")
        else:
            # RPM pattern: e.g. 5.14.0-427.42.1.el9_4.x86_64 -> strip .arch
            run_no_arch = re.sub(r"\.(x86_64|aarch64|ppc64le|s390x)$", "", running)
            best_rpm = run_no_arch
            for rec in os_records:
                if rec["source"] != "rpm" or rec["name"] not in ("kernel-core", "kernel"):
                    continue
                cand = rec["raw_version"].split(":", 1)[-1]
                if _compare_versions(best_rpm, cand) == -1:
                    best_rpm = cand
            if best_rpm != run_no_arch:
                latest_installed = best_rpm
                reasons.append(f"installed kernel {best_rpm} > running {run_no_arch}")

    return bool(reasons), latest_installed, "; ".join(reasons)


def collect_os_packages_and_updates(
    ctx: ScanContext,
    coverage_notes: list[str],
    errors: list[dict],
) -> tuple[list[dict], dict[str, Any]]:
    records: list[dict] = []
    distro_id = (ctx.os_release.get("ID") or "").strip().lower()
    ver_id = (ctx.os_release.get("VERSION_ID") or "").strip()

    os_health: dict[str, Any] = {
        "distro": distro_id,
        "version_id": ver_id,
        "osv_ecosystem": "",
        "esm_active": False,
        "eol_date": "",
        "eol_status": "unknown",
        "reboot_required": False,
        "reboot_reason": "",
        "running_kernel": ctx.kernel_release,
        "latest_installed_kernel": ctx.kernel_release,
        "pkg_cache_age_days": None,
        "os_security_updates": [],
        "os_regular_updates": [],
    }
    if not ctx.is_linux:
        return records, os_health

    # 1. Local OS package inventory
    if shutil.which("dpkg-query"):
        rc, out, err = ctx.run_cmd(
            ["dpkg-query", "-W", "-f=${Status}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"],
            timeout=15.0,
        )
        if rc == 0 and out:
            prelim = parse_dpkg_query_output(out, "Debian", "")
            esm_active = detect_ubuntu_esm(prelim) if distro_id == "ubuntu" else False
            disp_eco, osv_eco, note = resolve_osv_distro_ecosystem(ctx.os_release, esm_active=esm_active)
            os_health["esm_active"] = esm_active
            os_health["osv_ecosystem"] = osv_eco
            if note:
                coverage_notes.append(note)
            records.extend(parse_dpkg_query_output(out, disp_eco, osv_eco))
        elif rc != 0:
            errors.append({"source": "dpkg-query", "error": ctx.redact(err or f"exit {rc}")})
    elif os.path.isfile("/lib/apk/db/installed") or os.path.isfile("/usr/lib/apk/db/installed") or shutil.which("apk"):
        disp_eco, osv_eco, note = resolve_osv_distro_ecosystem(ctx.os_release)
        os_health["osv_ecosystem"] = osv_eco
        if note:
            coverage_notes.append(note)
        apk_txt = None
        for apk_db in ("/lib/apk/db/installed", "/usr/lib/apk/db/installed"):
            if os.path.isfile(apk_db):
                apk_txt = ctx.safe_read_text(apk_db, max_bytes=8 * 1024 * 1024, purpose="apk db", allow_in_strict=True)
                if apk_txt:
                    break
        if apk_txt:
            records.extend(parse_apk_installed_text(apk_txt, disp_eco, osv_eco))
        elif shutil.which("apk"):
            rc, out, err = ctx.run_cmd(["apk", "info", "-v"], timeout=10.0)
            if rc != 0:
                errors.append({"source": "apk", "error": ctx.redact(err or f"exit {rc}")})
    elif shutil.which("rpm"):
        disp_eco, osv_eco, note = resolve_osv_distro_ecosystem(ctx.os_release)
        os_health["osv_ecosystem"] = osv_eco
        if note:
            coverage_notes.append(note)
        rc, out, err = ctx.run_cmd(
            ["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCH}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n"],
            timeout=15.0,
        )
        if rc == 0 and out:
            records.extend(parse_rpm_qa_output(out, disp_eco, osv_eco))
        elif rc != 0:
            errors.append({"source": "rpm", "error": ctx.redact(err or f"exit {rc}")})
    elif shutil.which("pacman"):
        disp_eco, osv_eco, note = resolve_osv_distro_ecosystem(ctx.os_release)
        os_health["osv_ecosystem"] = osv_eco
        if note:
            coverage_notes.append(note)
        rc, out, err = ctx.run_cmd(["pacman", "-Q"], timeout=10.0)
        if rc == 0 and out:
            records.extend(parse_pacman_q_output(out))
        elif rc != 0:
            errors.append({"source": "pacman", "error": ctx.redact(err or f"exit {rc}")})

    # 2. Offline Distro EOL evaluation
    eol_info = evaluate_distro_eol(ctx.os_release, esm_active=os_health["esm_active"])
    os_health["eol_date"] = eol_info["eol_date"]
    os_health["eol_status"] = eol_info["eol_status"]

    # 3. Pending OS updates from read-only local cache (zero network, zero writes)
    os_by_name = {r["name"]: r for r in records}
    disp_eco_name = records[0]["ecosystem"] if records else (distro_id.capitalize() or "Linux OS")
    cached_updates: list[dict] = []

    if shutil.which("apt-get"):
        for stamp in ("/var/lib/apt/periodic/update-success-stamp", "/var/cache/apt/pkgcache.bin"):
            try:
                st = os.stat(stamp)
                age_days = max(0, int((time.time() - st.st_mtime) // 86400))
                os_health["pkg_cache_age_days"] = age_days
                break
            except OSError:
                continue
        if os_health["pkg_cache_age_days"] is None or os_health["pkg_cache_age_days"] > 7:
            coverage_notes.append(
                "Local APT package cache is older than 7 days (or missing); pending OS update counts reflect cached metadata only (scan.py never runs apt update)."
            )
        rc, out, err = ctx.run_cmd(
            [
                "apt-get", "-s", "--with-new-pkgs",
                "-o", "Debug::NoLocking=true",
                "-o", "Dir::Etc::netrc=/dev/null",
                "-o", "Dir::Etc::netrcparts=/dev/null",
                "upgrade",
            ],
            timeout=15.0,
        )
        if rc == 0 and out:
            cached_updates = parse_apt_sim_output(out, disp_eco_name)
        elif rc != 0:
            errors.append({"source": "apt-cache", "error": ctx.redact(err or f"exit {rc}")})
    elif shutil.which("dnf") or shutil.which("yum"):
        mgr = "dnf" if shutil.which("dnf") else "yum"
        base_cmd = [mgr, "-C", "-q"]
        if mgr == "dnf" and ctx.euid != 0 and os.path.isdir("/var/cache/dnf") and os.access("/var/cache/dnf", os.R_OK):
            base_cmd.append("--setopt=cachedir=/var/cache/dnf")
        sec_names: set[str] = set()
        if mgr == "dnf":
            rc_s, out_s, _ = ctx.run_cmd(base_cmd + ["check-update", "--security"], timeout=20.0)
            if rc_s in (0, 100) and out_s:
                for u in parse_dnf_check_update_output(out_s, disp_eco_name):
                    sec_names.add(u["name"])
        rc, out, err = ctx.run_cmd(base_cmd + ["check-update"], timeout=20.0)
        if rc in (0, 100) and out:
            cached_updates = parse_dnf_check_update_output(out, disp_eco_name, security_names=sec_names)
            for u in cached_updates:
                if not u["version"] and u["name"] in os_by_name:
                    u["version"] = os_by_name[u["name"]]["raw_version"]
        elif rc not in (0, 100):
            coverage_notes.append(f"Local {mgr} cache unavailable in read-only --cacheonly mode ({ctx.redact(err, 120) or f'exit {rc}'}).")
    elif shutil.which("apk"):
        rc, out, _ = ctx.run_cmd(["apk", "version", "-l", "<", "--no-network"], timeout=10.0)
        if rc == 0 and out:
            cached_updates = parse_apk_version_output(out, disp_eco_name)
    elif shutil.which("zypper"):
        rc_s, out_s, _ = ctx.run_cmd(["zypper", "--no-refresh", "list-patches", "--category", "security"], timeout=15.0)
        if rc_s == 0 and out_s and "|" in out_s:
            for raw in out_s.splitlines():
                cols = [c.strip() for c in raw.split("|")]
                if len(cols) >= 5 and cols[2].lower() == "security" and cols[4].lower() in ("needed",):
                    cached_updates.append({
                        "ecosystem": disp_eco_name,
                        "name": cols[1],
                        "version": "",
                        "latest_version": "patch",
                        "source": "zypper-cache",
                        "security": True,
                    })
    elif shutil.which("pacman"):
        rc, out, _ = ctx.run_cmd(["pacman", "-Qu"], timeout=10.0)
        if rc == 0 and out:
            for raw in out.splitlines():
                # Format: pkg old_ver -> new_ver
                m = re.match(r"^(\S+)\s+(\S+)\s+->\s+(\S+)", raw.strip())
                if m:
                    cached_updates.append({
                        "ecosystem": "Arch Linux",
                        "name": m.group(1),
                        "version": m.group(2),
                        "latest_version": m.group(3),
                        "source": "pacman-cache",
                        "security": False,
                    })

    for u in cached_updates:
        rec = os_by_name.get(u["name"])
        if rec is not None:
            rec["latest_version"] = u["latest_version"]
            rec["update_available"] = True
            if u.get("security"):
                rec["security_update"] = True
        if u.get("security"):
            os_health["os_security_updates"].append(u)
        else:
            os_health["os_regular_updates"].append(u)

    # 4. Pending kernel reboot detection
    reboot_req, latest_kern, reboot_reason = detect_pending_kernel_reboot(ctx, records)
    os_health["reboot_required"] = reboot_req
    os_health["latest_installed_kernel"] = latest_kern
    os_health["reboot_reason"] = reboot_reason

    return records, os_health


# ===========================================================================
# Section 4.3: Linuxbrew, Snap & Flatpak
# ===========================================================================
def collect_linuxbrew(ctx: ScanContext, coverage_notes: list[str]) -> list[dict]:
    records: list[dict] = []
    cellars = [Path("/home/linuxbrew/.linuxbrew/Cellar"), ctx.home / ".linuxbrew/Cellar"]
    seen_real: set[str] = set()
    for cellar in cellars:
        if not cellar.is_dir():
            continue
        real_c = os.path.realpath(str(cellar))
        if real_c in seen_real:
            continue
        seen_real.add(real_c)
        try:
            formula_dirs = sorted(p for p in cellar.iterdir() if p.is_dir() and not p.name.startswith("."))
        except OSError:
            continue
        for fdir in formula_dirs:
            try:
                ver_dirs = [p for p in fdir.iterdir() if p.is_dir() and not p.name.startswith(".")]
            except OSError:
                continue
            if not ver_dirs:
                continue
            # Pick highest installed version
            best = ver_dirs[0]
            for cand in ver_dirs[1:]:
                c_base, c_rev = _split_brew_version(cand.name)
                if _compare_brew_versions(best.name, c_base, c_rev) == -1:
                    best = cand
            raw_ver = best.name
            base_ver, _ = _split_brew_version(raw_ver)
            tap = ""
            receipt = best / "INSTALL_RECEIPT.json"
            if receipt.is_file():
                rdata = ctx.safe_load_json(receipt, purpose="brew receipt", allow_in_strict=True)
                if isinstance(rdata, dict) and isinstance(rdata.get("source"), dict):
                    tap = str(rdata["source"].get("tap") or "")
            status = "ok" if tap in ("", "homebrew/core") else "unknown_tap"
            records.append(make_record(
                ecosystem="Linuxbrew",
                name=fdir.name,
                version=base_ver,
                raw_version=raw_ver,
                source="linuxbrew",
                installed_path=str(best),
                tap=tap or "homebrew/core",
                status=status,
            ))
    if records:
        coverage_notes.append(
            "Linuxbrew/Homebrew formulae are not fully indexed by OSV.dev; lifecycle flags (deprecated/disabled) and available updates are checked instead."
        )
    return records


def collect_snap_and_flatpak(ctx: ScanContext, errors: list[dict]) -> list[dict]:
    records: list[dict] = []
    if not ctx.is_linux:
        return records
    if shutil.which("snap"):
        rc, out, err = ctx.run_cmd(["snap", "list"], timeout=10.0)
        if rc == 0 and out:
            for idx, raw in enumerate(out.splitlines()):
                line = raw.strip()
                if not line or (idx == 0 and line.lower().startswith("name ")):
                    continue
                parts = line.split()
                if len(parts) >= 2:
                    channel = parts[3] if len(parts) >= 4 else ""
                    records.append(make_record(
                        ecosystem="Snap",
                        name=parts[0],
                        version=parts[1],
                        raw_version=parts[1],
                        source="snap",
                        channel=channel,
                        status="unsupported",
                    ))
        elif rc != 0 and os.path.isdir("/snap"):
            errors.append({"source": "snap", "error": ctx.redact(err or f"exit {rc}")})

    if shutil.which("flatpak"):
        rc, out, err = ctx.run_cmd(["flatpak", "list", "--app", "--columns=application,version"], timeout=10.0)
        if rc == 0 and out:
            for raw in out.splitlines():
                parts = raw.strip().split("\t") if "\t" in raw else raw.strip().split()
                if not parts or not parts[0]:
                    continue
                app_id = parts[0].strip()
                ver = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "unknown"
                records.append(make_record(
                    ecosystem="Flatpak",
                    name=app_id,
                    version=ver,
                    raw_version=ver,
                    source="flatpak",
                    status="unsupported",
                ))
        elif rc != 0:
            errors.append({"source": "flatpak", "error": ctx.redact(err or f"exit {rc}")})
    return records


# ===========================================================================
# Section 4.4: Python Global (dist-info direct read, pipx, uv tool, Conda)
# ===========================================================================
def canonicalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _parse_email_headers(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        if not raw.strip():
            break
        if ":" in raw and not raw[0].isspace():
            k, v = raw.split(":", 1)
            kl = k.strip().lower()
            if kl not in out:
                out[kl] = v.strip()
    return out


def _user_homes(ctx: ScanContext) -> list[Path]:
    homes = [ctx.home]
    if ctx.euid == 0 and ctx.home != Path("/root") and os.path.isdir("/root"):
        homes.append(Path("/root"))
    return homes


def _parse_uv_receipt_toml(text: str) -> list[tuple[str, str]]:
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            reqs = data.get("tool", {}).get("requirements", [])
            out = []
            for r in reqs:
                if isinstance(r, dict) and r.get("name"):
                    out.append((str(r["name"]), str(r.get("version") or "")))
            if out:
                return out
        except Exception:
            pass
    # Minimal stdlib fallback parser for Python 3.8-3.10
    names = re.findall(r'\bname\s*=\s*"([^"]+)"', text)
    vers = re.findall(r'\bversion\s*=\s*"([^"]+)"', text)
    if names:
        return [(names[0], vers[0] if vers else "")]
    return []


def collect_python_packages(ctx: ScanContext, errors: list[dict]) -> list[dict]:
    records: list[dict] = []
    # 1. Direct dist-info scan in non-distro locations (strictly skips /usr/lib/python*!)
    site_globs: list[tuple[Path, str]] = [
        (Path("/usr/local/lib"), "python3*/dist-packages/*.dist-info"),
        (Path("/usr/local/lib"), "python3*/site-packages/*.dist-info"),
    ]
    for h in _user_homes(ctx):
        site_globs.append((h / ".local/lib", "python3*/site-packages/*.dist-info"))
        site_globs.append((h / ".pyenv/versions", "*/lib/python3*/site-packages/*.dist-info"))

    seen_dist: set[str] = set()
    for base, pattern in site_globs:
        if not base.is_dir():
            continue
        try:
            dist_dirs = sorted(base.glob(pattern))
        except OSError:
            continue
        for ddir in dist_dirs[:600]:
            real_d = os.path.realpath(str(ddir))
            if real_d in seen_dist or real_d.startswith("/usr/lib/python"):
                continue
            seen_dist.add(real_d)
            meta_file = ddir / "METADATA"
            if not meta_file.is_file():
                continue
            mtxt = ctx.safe_read_text(meta_file, max_bytes=65536, purpose="python METADATA", allow_in_strict=True)
            if not mtxt:
                continue
            hdrs = _parse_email_headers(mtxt)
            name = hdrs.get("name", "")
            ver = hdrs.get("version", "")
            if not name or not ver:
                continue
            canon = canonicalize_pypi_name(name)
            records.append(make_record(
                ecosystem="PyPI",
                name=canon,
                version=ver,
                raw_version=ver,
                source="pip-dist-info",
                installed_path=str(ddir),
                osv_ecosystem="PyPI",
                osv_name=canon,
                osv_version=ver.lstrip("vV") if ver[0:1] in ("v", "V") else ver,
            ))

    # 2. pipx (direct metadata JSON first, CLI fallback second)
    found_pipx_files = False
    for h in _user_homes(ctx):
        for rel in (".local/pipx/venvs", ".local/share/pipx/venvs"):
            vroot = h / rel
            if not vroot.is_dir():
                continue
            try:
                meta_files = sorted(vroot.glob("*/pipx_metadata.json"))
            except OSError:
                continue
            for mf in meta_files:
                data = ctx.safe_load_json(mf, purpose="pipx metadata", allow_in_strict=True)
                if not isinstance(data, dict):
                    continue
                mp = data.get("main_package") or {}
                name = str(mp.get("package") or "")
                ver = str(mp.get("package_version") or "")
                if name and ver:
                    found_pipx_files = True
                    canon = canonicalize_pypi_name(name)
                    records.append(make_record(
                        ecosystem="PyPI",
                        name=canon,
                        version=ver,
                        raw_version=ver,
                        source="pipx",
                        installed_path=str(mf.parent),
                        osv_ecosystem="PyPI",
                        osv_name=canon,
                        osv_version=ver,
                    ))
    if not found_pipx_files and shutil.which("pipx"):
        rc, out, err = ctx.run_user_cmd(["pipx", "list", "--json"], timeout=12.0)
        if rc == 0 and out:
            try:
                pdata = json.loads(out)
                for _vname, vinfo in (pdata.get("venvs") or {}).items():
                    mp = (vinfo or {}).get("metadata", {}).get("main_package", {})
                    name, ver = str(mp.get("package") or ""), str(mp.get("package_version") or "")
                    if name and ver:
                        canon = canonicalize_pypi_name(name)
                        records.append(make_record(
                            ecosystem="PyPI", name=canon, version=ver, raw_version=ver,
                            source="pipx", osv_ecosystem="PyPI", osv_name=canon, osv_version=ver,
                        ))
            except ValueError as exc:
                errors.append({"source": "pipx", "error": ctx.redact(str(exc))})

    # 3. uv tool (direct uv-receipt.toml first, CLI fallback second)
    found_uv_files = False
    for h in _user_homes(ctx):
        troot = h / ".local/share/uv/tools"
        if not troot.is_dir():
            continue
        try:
            receipts = sorted(troot.glob("*/uv-receipt.toml"))
        except OSError:
            continue
        for rf in receipts:
            if rf.parent.name.startswith("."):
                continue
            txt = ctx.safe_read_text(rf, max_bytes=32768, purpose="uv receipt", allow_in_strict=True)
            if not txt:
                continue
            parsed = _parse_uv_receipt_toml(txt)
            for name, ver in parsed:
                found_uv_files = True
                canon = canonicalize_pypi_name(name)
                # If version isn't pinned in receipt, look up matching dist-info inside tool venv
                if not ver:
                    for md in rf.parent.glob("lib/python*/site-packages/*.dist-info/METADATA"):
                        mtxt = ctx.safe_read_text(md, max_bytes=32768, purpose="uv dist-info", allow_in_strict=True)
                        if mtxt:
                            hdrs = _parse_email_headers(mtxt)
                            if canonicalize_pypi_name(hdrs.get("name", "")) == canon and hdrs.get("version"):
                                ver = hdrs["version"]
                                break
                st = "ok" if ver else "unknown_version"
                records.append(make_record(
                    ecosystem="PyPI", name=canon, version=ver or "unknown", raw_version=ver or "unknown",
                    source="uv-tool", installed_path=str(rf.parent),
                    osv_ecosystem="PyPI" if ver else "", osv_name=canon, osv_version=ver, status=st,
                ))
    if not found_uv_files and shutil.which("uv"):
        rc, out, _ = ctx.run_user_cmd(["uv", "tool", "list"], timeout=10.0)
        if rc == 0 and out:
            for raw in out.splitlines():
                m = re.match(r"^([A-Za-z0-9_.\-]+)\s+v?([0-9][^\s]*)", raw.strip())
                if m:
                    canon = canonicalize_pypi_name(m.group(1))
                    ver = m.group(2)
                    records.append(make_record(
                        ecosystem="PyPI", name=canon, version=ver, raw_version=ver,
                        source="uv-tool", osv_ecosystem="PyPI", osv_name=canon, osv_version=ver,
                    ))

    # 4. Conda / Miniforge / Mamba
    conda_roots = [Path("/opt/conda"), Path("/opt/miniforge3"), Path("/opt/miniconda3"), Path("/opt/anaconda3")]
    for h in _user_homes(ctx):
        for cname in ("miniconda3", "miniforge3", "mambaforge", "anaconda3"):
            conda_roots.append(h / cname)
    env_conda = os.environ.get("CONDA_PREFIX", "").strip()
    if env_conda:
        conda_roots.append(Path(env_conda))
    seen_conda: set[str] = set()
    for croot in conda_roots:
        cmeta = croot / "conda-meta"
        if not cmeta.is_dir():
            continue
        rc_real = os.path.realpath(str(cmeta))
        if rc_real in seen_conda:
            continue
        seen_conda.add(rc_real)
        try:
            jfiles = sorted(cmeta.glob("*.json"))
        except OSError:
            continue
        for jf in jfiles[:600]:
            data = ctx.safe_load_json(jf, purpose="conda-meta", allow_in_strict=True)
            if not isinstance(data, dict):
                continue
            name = str(data.get("name") or "")
            ver = str(data.get("version") or "")
            chan = str(data.get("channel") or "")
            if not name or not ver:
                continue
            is_pypi = chan.lower() == "pypi" or "/pypi" in chan.lower()
            if is_pypi:
                canon = canonicalize_pypi_name(name)
                records.append(make_record(
                    ecosystem="PyPI", name=canon, version=ver, raw_version=ver,
                    source="conda", installed_path=str(croot), channel="pypi",
                    osv_ecosystem="PyPI", osv_name=canon, osv_version=ver,
                ))
            else:
                records.append(make_record(
                    ecosystem="Conda", name=name, version=ver, raw_version=ver,
                    source="conda", installed_path=str(croot), channel=chan,
                    osv_ecosystem="", status="unsupported",
                ))
    return records


# ===========================================================================
# Section 4.5: Node.js Global (npm, pnpm, bun — zero .npmrc reads)
# ===========================================================================
def _scan_node_modules_dir(
    ctx: ScanContext,
    nm_dir: Path,
    source_tag: str,
    skip_os_names: set[str] | None = None,
) -> list[dict]:
    records: list[dict] = []
    if not nm_dir.is_dir():
        return records
    try:
        entries = sorted(p for p in nm_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
    except OSError:
        return records
    cand_dirs: list[Path] = []
    for entry in entries:
        if entry.name.startswith("@"):
            try:
                cand_dirs.extend(sorted(p for p in entry.iterdir() if p.is_dir() and not p.name.startswith(".")))
            except OSError:
                continue
        else:
            cand_dirs.append(entry)
    for pdir in cand_dirs[:400]:
        pj = pdir / "package.json"
        if not pj.is_file():
            continue
        data = ctx.safe_load_json(pj, purpose="node package.json", allow_in_strict=True)
        if not isinstance(data, dict):
            continue
        name = str(data.get("name") or "").strip()
        ver = str(data.get("version") or "").strip()
        if not name or not ver:
            continue
        if skip_os_names and (name in skip_os_names or f"node-{name}" in skip_os_names):
            continue
        clean_ver = ver.lstrip("vV") if ver[0:1] in ("v", "V") else ver
        records.append(make_record(
            ecosystem="npm",
            name=name,
            version=clean_ver,
            raw_version=ver,
            source=source_tag,
            installed_path=str(pdir),
            osv_ecosystem="npm",
            osv_name=name,
            osv_version=clean_ver,
        ))
    return records


def collect_node_packages(ctx: ScanContext, os_pkg_names: set[str], errors: list[dict]) -> list[dict]:
    records: list[dict] = []
    npm_dirs: list[tuple[Path, bool]] = [
        (Path("/usr/local/lib/node_modules"), False),
        (Path("/usr/lib/node_modules"), True),
    ]
    for h in _user_homes(ctx):
        npm_dirs.append((h / ".npm-global/lib/node_modules", False))
        for pat in (
            ".nvm/versions/node/*/lib/node_modules",
            ".fnm/node-versions/*/installation/lib/node_modules",
            ".local/share/mise/installs/node/*/lib/node_modules",
            ".volta/tools/image/packages/*",
        ):
            try:
                for p in sorted(h.glob(pat)):
                    target = p / "lib/node_modules" if (p / "lib/node_modules").is_dir() else p
                    npm_dirs.append((target, False))
            except OSError:
                continue

    seen_nm: set[str] = set()
    found_npm_dir = False
    for nm, filter_os in npm_dirs:
        if not nm.is_dir():
            continue
        real_nm = os.path.realpath(str(nm))
        if real_nm in seen_nm:
            continue
        seen_nm.add(real_nm)
        found_npm_dir = True
        records.extend(_scan_node_modules_dir(ctx, nm, "npm-global", skip_os_names=os_pkg_names if filter_os else None))

    if not found_npm_dir and shutil.which("npm"):
        rc, out, err = ctx.run_user_cmd(["npm", "list", "-g", "--depth=0", "--json"], timeout=12.0)
        if rc == 0 and out:
            try:
                ndata = json.loads(out)
                for name, info in (ndata.get("dependencies") or {}).items():
                    ver = str((info or {}).get("version") or "").strip()
                    if name and ver:
                        records.append(make_record(
                            ecosystem="npm", name=name, version=ver, raw_version=ver,
                            source="npm-global", osv_ecosystem="npm", osv_name=name, osv_version=ver,
                        ))
            except ValueError as exc:
                errors.append({"source": "npm", "error": ctx.redact(str(exc))})

    # pnpm global (Linux XDG path: ~/.local/share/pnpm/global/*/node_modules)
    pnpm_roots: list[Path] = []
    pnpm_env = os.environ.get("PNPM_HOME", "").strip()
    if pnpm_env:
        pnpm_roots.append(Path(pnpm_env) / "global")
    for h in _user_homes(ctx):
        pnpm_roots.append(h / ".local/share/pnpm/global")
    seen_pnpm = False
    for proot in pnpm_roots:
        if not proot.is_dir():
            continue
        try:
            for nm in sorted(proot.glob("*/node_modules")):
                seen_pnpm = True
                records.extend(_scan_node_modules_dir(ctx, nm, "pnpm-global"))
        except OSError:
            continue
    if not seen_pnpm and shutil.which("pnpm"):
        rc, out, _ = ctx.run_user_cmd(["pnpm", "list", "-g", "--depth=0", "--json"], timeout=12.0)
        if rc == 0 and out:
            try:
                plist = json.loads(out)
                if isinstance(plist, list):
                    for entry in plist:
                        for name, info in ((entry or {}).get("dependencies") or {}).items():
                            ver = str((info or {}).get("version") or "").strip()
                            if name and ver:
                                records.append(make_record(
                                    ecosystem="npm", name=name, version=ver, raw_version=ver,
                                    source="pnpm-global", osv_ecosystem="npm", osv_name=name, osv_version=ver,
                                ))
            except ValueError:
                pass

    # bun global (~/.bun/install/global)
    for h in _user_homes(ctx):
        broot = h / ".bun/install/global"
        bpj = broot / "package.json"
        if not bpj.is_file():
            continue
        bdata = ctx.safe_load_json(bpj, purpose="bun global package.json", allow_in_strict=True)
        if not isinstance(bdata, dict):
            continue
        deps = bdata.get("dependencies") or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            resolved_pj = broot / "node_modules" / name / "package.json"
            ver = ""
            if resolved_pj.is_file():
                rdata = ctx.safe_load_json(resolved_pj, purpose="bun resolved package.json", allow_in_strict=True)
                if isinstance(rdata, dict):
                    ver = str(rdata.get("version") or "").strip()
            if ver:
                records.append(make_record(
                    ecosystem="npm", name=name, version=ver, raw_version=ver,
                    source="bun-global", installed_path=str(resolved_pj.parent),
                    osv_ecosystem="npm", osv_name=name, osv_version=ver,
                ))
            else:
                spec_s = str(spec or "").strip()
                exact = re.match(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.\-]+)?$", spec_s)
                if exact:
                    records.append(make_record(
                        ecosystem="npm", name=name, version=spec_s, raw_version=spec_s,
                        source="bun-global", installed_path=str(bpj),
                        osv_ecosystem="npm", osv_name=name, osv_version=spec_s,
                    ))
                else:
                    records.append(make_record(
                        ecosystem="npm", name=name, version=spec_s or "unknown", raw_version=spec_s or "unknown",
                        source="bun-global", installed_path=str(bpj),
                        osv_ecosystem="", status="unknown_version",
                    ))
    return records


# ===========================================================================
# Section 4.6: Rust (.crates2.json) & Go (Pure-Python ELF .go.buildinfo + fallback)
# ===========================================================================
_CARGO_KEY_RE = re.compile(r"^([A-Za-z0-9_\-]+)\s+([^\s]+)\s+\(([^)]+)\)$")


def collect_rust_packages(ctx: ScanContext) -> list[dict]:
    records: list[dict] = []
    seen_files: set[str] = set()
    for h in _user_homes(ctx):
        cf = h / ".cargo/.crates2.json"
        if not cf.is_file():
            continue
        rf = os.path.realpath(str(cf))
        if rf in seen_files:
            continue
        seen_files.add(rf)
        data = ctx.safe_load_json(cf, purpose="cargo .crates2.json", allow_in_strict=True)
        if not isinstance(data, dict):
            continue
        installs = data.get("installs") or {}
        if not isinstance(installs, dict):
            continue
        for key in sorted(installs.keys()):
            m = _CARGO_KEY_RE.match(str(key).strip())
            if not m:
                continue
            name, ver, src_uri = m.group(1), m.group(2), m.group(3)
            is_reg = src_uri.startswith("registry+")
            clean_v = ver.lstrip("vV") if ver[0:1] in ("v", "V") else ver
            records.append(make_record(
                ecosystem="crates.io",
                name=name,
                version=clean_v,
                raw_version=ver,
                source="cargo",
                installed_path=str(cf),
                osv_ecosystem="crates.io" if is_reg else "",
                osv_name=name,
                osv_version=clean_v,
                status="ok" if is_reg else "unsupported",
            ))
    return records


def _read_uvarint(buf: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    for _ in range(10):
        if pos >= len(buf):
            return None
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    return None


def normalize_go_stdlib_version(go_ver: str) -> str:
    s = go_ver.strip()
    if s.startswith("devel"):
        return ""
    s = s.split()[0]
    if s.startswith("go"):
        s = s[2:]
    # Strip vendor/experiment suffixes like "1.22.5-X:boringcrypto" -> "1.22.5"
    m = re.match(r"^(\d+\.\d+(?:\.\d+)?(?:(?:rc|beta|alpha)\d+)?)", s)
    if not m:
        return ""
    ver = m.group(1)
    if ver.count(".") == 1 and re.match(r"^\d+\.\d+$", ver):
        ver = ver + ".0"
    return ver


def parse_go_modinfo_text(go_version: str, mod_text: str) -> dict[str, str]:
    stdlib_ver = normalize_go_stdlib_version(go_version)
    mod_path, mod_ver = "", ""
    for raw in mod_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("\t")
        if parts[0] == "mod" and len(parts) >= 3:
            mod_path = parts[1].strip()
            mod_ver = parts[2].strip()
            break
    return {
        "go_version": go_version.strip(),
        "stdlib_version": stdlib_ver,
        "module_path": mod_path,
        "module_version": mod_ver,
    }


def parse_go_buildinfo_blob(blob: bytes) -> dict[str, Any] | None:
    """Parse a raw Go buildinfo block extracted from an ELF binary (Go 1.18+ inline varint format)."""
    if not blob or len(blob) < 32 or not blob.startswith(GO_BUILDINFO_MAGIC):
        return None
    flags = blob[15]
    if (flags & 0x2) == 0:
        return {"legacy_ptr": True}
    pos = 32
    v_res = _read_uvarint(blob, pos)
    if v_res is None:
        return None
    v_len, pos = v_res
    if v_len <= 0 or v_len > 256 or pos + v_len > len(blob):
        return None
    go_ver = blob[pos:pos + v_len].decode("utf-8", errors="replace")
    pos += v_len

    m_res = _read_uvarint(blob, pos)
    if m_res is None:
        return parse_go_modinfo_text(go_ver, "")
    m_len, pos = m_res
    if m_len < 0 or m_len > 65536 or pos + m_len > len(blob):
        mod_bytes = blob[pos:]
    else:
        mod_bytes = blob[pos:pos + m_len]
    if (
        len(mod_bytes) >= 32
        and mod_bytes.startswith(GO_MODINFO_SENTINEL_START)
        and mod_bytes.endswith(GO_MODINFO_SENTINEL_END)
    ):
        mod_bytes = mod_bytes[16:-16]
    mod_text = mod_bytes.decode("utf-8", errors="replace")
    return parse_go_modinfo_text(go_ver, mod_text)


def parse_go_version_m_output(text: str) -> dict[str, str] | None:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return None
    # First line: "/path/to/bin: go1.22.5"
    first = lines[0]
    m_gv = re.search(r"\b(go\d+\.\d+[^\s]*)", first)
    go_ver = m_gv.group(1) if m_gv else ""
    mod_text = "\n".join(lines[1:])
    if not go_ver and not mod_text:
        return None
    return parse_go_modinfo_text(go_ver, mod_text)


def escape_go_module_path(mod_path: str) -> str:
    """Escape uppercase letters as !<lower> per https://go.dev/ref/mod#goproxy-protocol."""
    out = []
    for ch in mod_path:
        if "A" <= ch <= "Z":
            out.append("!" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def collect_go_packages(ctx: ScanContext, errors: list[dict]) -> list[dict]:
    records: list[dict] = []
    dirs: list[Path] = [Path("/usr/local/bin")]
    gopath = os.environ.get("GOPATH", "").strip()
    if gopath:
        for gp in gopath.split(os.pathsep):
            if gp:
                dirs.append(Path(gp) / "bin")
    for h in _user_homes(ctx):
        dirs.append(h / "go/bin")

    candidates: list[Path] = []
    seen_real: set[str] = set()
    for d in dirs:
        if not d.is_dir():
            continue
        try:
            entries = sorted(p for p in d.iterdir() if p.is_file() and os.access(str(p), os.X_OK))
        except OSError:
            continue
        for p in entries:
            rp = os.path.realpath(str(p))
            if rp in seen_real:
                continue
            seen_real.add(rp)
            candidates.append(p)
            if len(candidates) >= MAX_GO_BINARIES:
                break
        if len(candidates) >= MAX_GO_BINARIES:
            break

    has_go_cli = bool(shutil.which("go"))
    for bin_path in candidates:
        parsed = None
        src_tag = "go-elf"
        blob = ctx.safe_read_go_buildinfo(bin_path)
        if blob:
            info = parse_go_buildinfo_blob(blob)
            if info and info.get("legacy_ptr") and has_go_cli:
                rc, out, _ = ctx.run_user_cmd(["go", "version", "-m", str(bin_path)], timeout=8.0)
                if rc == 0 and out:
                    parsed = parse_go_version_m_output(out)
                    src_tag = "go-bin"
            elif info and not info.get("legacy_ptr"):
                parsed = info
        if not parsed:
            continue

        bin_name = bin_path.name
        stdlib_v = parsed.get("stdlib_version", "")
        if stdlib_v:
            rec_std = make_record(
                ecosystem="Go",
                name="stdlib",
                version=stdlib_v,
                raw_version=parsed.get("go_version") or f"go{stdlib_v}",
                source=f"{src_tag}:{bin_name}",
                installed_path=str(bin_path),
                osv_ecosystem="Go",
                osv_name="stdlib",
                osv_version=stdlib_v,
                status="unsupported",  # stdlib is checked in OSV only, not proxy.golang.org/@latest
            )
            records.append(rec_std)

        mod_path = parsed.get("module_path", "")
        mod_ver = parsed.get("module_version", "")
        if mod_path and mod_path != "command-line-arguments":
            if not mod_ver or mod_ver == "(devel)":
                records.append(make_record(
                    ecosystem="Go",
                    name=mod_path,
                    version=mod_ver or "(devel)",
                    raw_version=mod_ver or "(devel)",
                    source=f"{src_tag}:{bin_name}",
                    installed_path=str(bin_path),
                    osv_ecosystem="",
                    status="unknown_version",
                ))
            else:
                osv_v = mod_ver if mod_ver.startswith("v") else f"v{mod_ver}"
                is_pseudo = bool(GO_PSEUDO_VER_RE.search(osv_v))
                records.append(make_record(
                    ecosystem="Go",
                    name=mod_path,
                    version=osv_v,
                    raw_version=mod_ver,
                    source=f"{src_tag}:{bin_name}",
                    installed_path=str(bin_path),
                    osv_ecosystem="Go",
                    osv_name=mod_path,
                    osv_version=osv_v,
                    status="unknown_version" if is_pseudo else "ok",
                ))
    _ = errors
    return records


# ===========================================================================
# Section 4.7: RubyGems & PHP Composer Global (Packagist)
# ===========================================================================
_GEM_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)$")


def parse_gem_list_output(text: str) -> list[dict]:
    records: list[dict] = []
    for raw in text.splitlines():
        m = _GEM_LINE_RE.match(raw.strip())
        if not m:
            continue
        name = m.group(1)
        raw_vers = m.group(2)
        vers: list[str] = []
        for tok in raw_vers.split(","):
            t = tok.strip()
            if t.startswith("default:"):
                t = t[len("default:"):].strip()
            t = t.split()[0] if t else ""
            if t and t[0].isdigit():
                vers.append(t)
        if not vers:
            continue
        best = vers[0]
        for v in vers[1:]:
            if _compare_versions(best, v) == -1:
                best = v
        records.append(make_record(
            ecosystem="RubyGems",
            name=name,
            version=best,
            raw_version=best,
            source="rubygems",
            osv_ecosystem="RubyGems",
            osv_name=name,
            osv_version=best,
        ))
    return records


def collect_rubygems_and_composer(ctx: ScanContext, errors: list[dict]) -> list[dict]:
    records: list[dict] = []
    if shutil.which("gem"):
        rc, out, err = ctx.run_user_cmd(["gem", "list", "--local"], timeout=12.0)
        if rc == 0 and out:
            records.extend(parse_gem_list_output(out))
        elif rc != 0:
            errors.append({"source": "gem", "error": ctx.redact(err or f"exit {rc}")})

    # PHP Composer global composer.lock (auth.json remains Tier-1 blocked by _guard())
    seen_locks: set[str] = set()
    for h in _user_homes(ctx):
        for rel in (".config/composer/composer.lock", ".composer/composer.lock"):
            lf = h / rel
            if not lf.is_file():
                continue
            rl = os.path.realpath(str(lf))
            if rl in seen_locks:
                continue
            seen_locks.add(rl)
            data = ctx.safe_load_json(lf, purpose="composer.lock", allow_in_strict=True)
            if not isinstance(data, dict):
                continue
            for pkg in (data.get("packages") or []):
                if not isinstance(pkg, dict):
                    continue
                name = str(pkg.get("name") or "").strip()
                raw_v = str(pkg.get("version") or "").strip()
                if not name or "/" not in name or not raw_v:
                    continue
                if raw_v.startswith("dev-") or raw_v.endswith("-dev"):
                    records.append(make_record(
                        ecosystem="Packagist", name=name, version=raw_v, raw_version=raw_v,
                        source="composer-global", installed_path=str(lf),
                        osv_ecosystem="", status="unknown_version",
                    ))
                    continue
                clean_v = raw_v[1:] if raw_v[0:1] in ("v", "V") and len(raw_v) > 1 and raw_v[1].isdigit() else raw_v
                records.append(make_record(
                    ecosystem="Packagist",
                    name=name,
                    version=clean_v,
                    raw_version=raw_v,
                    source="composer-global",
                    installed_path=str(lf),
                    osv_ecosystem="Packagist",
                    osv_name=name,
                    osv_version=clean_v,
                ))
    return records


# ===========================================================================
# Deduplication
# ===========================================================================
def deduplicate_records(records: list[dict]) -> list[dict]:
    merged: dict[tuple[str, str, str], dict] = {}
    order: list[tuple[str, str, str]] = []
    for rec in records:
        key = (rec["ecosystem"], rec["name"], rec["raw_version"] if rec["ecosystem"] == "Linuxbrew" else rec["version"])
        existing = merged.get(key)
        if existing is None:
            merged[key] = rec
            order.append(key)
        else:
            for s in rec.get("sources", [rec["source"]]):
                if s not in existing["sources"]:
                    existing["sources"].append(s)
            if not existing["installed_path"] and rec.get("installed_path"):
                existing["installed_path"] = rec["installed_path"]
            if rec.get("update_available"):
                existing["update_available"] = True
                existing["latest_version"] = rec.get("latest_version") or existing["latest_version"]
            if rec.get("security_update"):
                existing["security_update"] = True
    return [merged[k] for k in order]


# ===========================================================================
# Section 4.8: OSV.dev Batch Vulnerability Client & Distro Noise Filtering
# ===========================================================================
def _advisory_sort_key(item: tuple[str, str]) -> tuple:
    """Sort Tier-A language/errata advisories first, then Tier-B distro CVEs newest year & modified first."""
    vid, modified = item
    vu = vid.upper()
    if vu.startswith(TIER_A_ADVISORY_PREFIXES):
        return (0, 0, (), vid)
    m_yr = re.search(r"CVE-(\d{4})-", vu)
    year = int(m_yr.group(1)) if m_yr else 0
    inv_mod = tuple(-ord(c) for c in (modified or ""))
    return (1, -year, inv_mod, vid)


def _first_summary_line(vuln: dict, redact_fn: Callable[..., str]) -> str:
    summary = str(vuln.get("summary") or "").strip()
    if not summary:
        details = str(vuln.get("details") or "").strip()
        if details:
            # Extract first meaningful sentence
            flat = re.sub(r"\s+", " ", details)
            m = re.match(r"^(.{20,220}?[.!?])(?:\s|$)", flat)
            summary = m.group(1) if m else flat[:240]
    return redact_fn(summary, 240) if summary else ""


def _extract_cves(vuln: dict) -> list[str]:
    found: set[str] = set()
    for field in ([vuln.get("id", "")], vuln.get("aliases") or [], vuln.get("upstream") or []):
        if isinstance(field, list):
            for val in field:
                for m in CVE_ID_RE.findall(str(val)):
                    found.add(m.upper())
    return sorted(found)


def _map_word_severity(word: str) -> str | None:
    wl = word.strip().lower()
    if wl in ("critical", "high", "important"):
        return HIGH
    if wl in ("moderate", "medium"):
        return MEDIUM
    if wl in ("low", "minor"):
        return LOW
    if wl in ("negligible", "unimportant", "none"):
        return "negligible"
    return None


def _resolve_advisory_for_query(
    vuln: dict,
    osv_eco: str,
    osv_name: str,
    redact_fn: Callable[..., str],
) -> dict[str, Any] | None:
    """Resolve severity, fixed_version, cves, summary for a matched (osv_eco, osv_name).
    Returns None if withdrawn, or {"skip_reason": "negligible" | "unfixed"} for filtered distro noise.
    """
    if vuln.get("withdrawn"):
        return None
    vid = str(vuln.get("id") or "").strip()
    is_distro_tracker = vid.upper().startswith(DISTRO_TRACKER_PREFIXES)

    matched_aff: list[dict] = []
    for aff in (vuln.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") == osv_eco and pkg.get("name") == osv_name:
            matched_aff.append(aff)
    if not matched_aff:
        matched_aff = [a for a in (vuln.get("affected") or []) if isinstance(a, dict) and (a.get("package") or {}).get("ecosystem") == osv_eco]

    fixed_versions: list[str] = []
    debian_urgency = ""
    aff_severity = ""
    for aff in matched_aff:
        eco_spec = aff.get("ecosystem_specific") or {}
        if isinstance(eco_spec, dict):
            if eco_spec.get("urgency") and not debian_urgency:
                debian_urgency = str(eco_spec["urgency"]).strip().lower()
            if eco_spec.get("severity") and not aff_severity:
                aff_severity = str(eco_spec["severity"]).strip()
        db_spec = aff.get("database_specific") or {}
        if isinstance(db_spec, dict) and db_spec.get("severity") and not aff_severity:
            aff_severity = str(db_spec["severity"]).strip()
        for rng in (aff.get("ranges") or []):
            if not isinstance(rng, dict):
                continue
            for ev in (rng.get("events") or []):
                if isinstance(ev, dict) and ev.get("fixed"):
                    fv = str(ev["fixed"]).strip()
                    if fv and fv not in fixed_versions:
                        fixed_versions.append(fv)

    ubuntu_sev = ""
    best_cvss: float | None = None
    for sev_entry in (vuln.get("severity") or []):
        if not isinstance(sev_entry, dict):
            continue
        stype = str(sev_entry.get("type") or "").strip()
        sscore = str(sev_entry.get("score") or "").strip()
        if stype.lower() == "ubuntu" and sscore:
            ubuntu_sev = sscore.lower()
        elif sscore:
            sc = compute_cvss_v3_score(sscore)
            if sc is not None and (best_cvss is None or sc > best_cvss):
                best_cvss = sc

    # Distro tracker noise filtering (Debian / Ubuntu / Alpine unfixed & negligible entries)
    if is_distro_tracker:
        if debian_urgency in ("unimportant", "end-of-life") or ubuntu_sev == "negligible":
            return {"skip_reason": "negligible"}
        if not fixed_versions:
            return {"skip_reason": "unfixed"}

    # Severity resolution order
    resolved_sev: str | None = None
    if ubuntu_sev:
        mapped = _map_word_severity(ubuntu_sev)
        if mapped == "negligible":
            return {"skip_reason": "negligible"}
        resolved_sev = mapped
    if resolved_sev is None and debian_urgency and debian_urgency != "not yet assigned":
        mapped = _map_word_severity(debian_urgency)
        if mapped == "negligible":
            return {"skip_reason": "negligible"}
        resolved_sev = mapped
    if resolved_sev is None:
        raw_sum = str(vuln.get("summary") or "").strip()
        m_rlsa = re.match(r"^(Critical|Important|Moderate|Low)\s*:", raw_sum, re.I)
        if m_rlsa:
            resolved_sev = _map_word_severity(m_rlsa.group(1))
    if resolved_sev is None and aff_severity:
        mapped = _map_word_severity(aff_severity)
        if mapped and mapped != "negligible":
            resolved_sev = mapped
    if resolved_sev is None:
        top_db = vuln.get("database_specific") or {}
        if isinstance(top_db, dict) and top_db.get("severity"):
            mapped = _map_word_severity(str(top_db["severity"]))
            if mapped and mapped != "negligible":
                resolved_sev = mapped
    if resolved_sev is None and best_cvss is not None:
        if best_cvss >= 7.0:
            resolved_sev = HIGH
        elif best_cvss >= 4.0:
            resolved_sev = MEDIUM
        else:
            resolved_sev = LOW
    if resolved_sev is None:
        resolved_sev = LOW

    return {
        "id": vid,
        "cves": _extract_cves(vuln),
        "severity": resolved_sev,
        "cvss": best_cvss,
        "fixed_version": fixed_versions[0] if fixed_versions else "",
        "summary": _first_summary_line(vuln, redact_fn),
    }


def query_osv_vulnerabilities(
    ctx: ScanContext,
    records: list[dict],
    stats: dict[str, Any],
    coverage_notes: list[str],
    errors: list[dict],
) -> list[dict]:
    """Batch-query OSV.dev for eligible records, fetch prioritized details, and return findings."""
    findings: list[dict] = []
    ua = f"linux-security-scan/{ctx.version}"

    key_to_records: dict[tuple[str, str, str], list[dict]] = {}
    ordered_keys: list[tuple[str, str, str]] = []
    for rec in records:
        eco = rec.get("osv_ecosystem", "")
        oname = rec.get("osv_name", "")
        over = rec.get("osv_version", "")
        if not eco or not oname or not over or rec.get("status") == "unknown_version":
            continue
        if not is_valid_osv_ecosystem(eco):
            continue
        qkey = (eco, oname, over)
        if qkey not in key_to_records:
            key_to_records[qkey] = []
            ordered_keys.append(qkey)
        key_to_records[qkey].append(rec)

    if not ordered_keys:
        return findings

    key_hits: dict[tuple[str, str, str], list[str]] = {}
    unique_id_modified: dict[str, str] = {}

    for start in range(0, len(ordered_keys), OSV_BATCH_SIZE):
        chunk = ordered_keys[start:start + OSV_BATCH_SIZE]
        queries = [
            {"package": {"ecosystem": eco, "name": name}, "version": ver}
            for (eco, name, ver) in chunk
        ]
        try:
            resp = _https_json(
                "https://api.osv.dev/v1/querybatch",
                method="POST",
                payload={"queries": queries},
                timeout=20.0,
                max_bytes=4 * 1024 * 1024,
                user_agent=ua,
            )
        except Exception as exc:
            errors.append({"source": "osv.dev/querybatch", "error": ctx.redact(str(exc))})
            continue
        results = resp.get("results") if isinstance(resp, dict) else None
        if not isinstance(results, list):
            continue
        for qkey, res_obj in zip(chunk, results):
            if not isinstance(res_obj, dict):
                continue
            vlist = res_obj.get("vulns") or []
            vids: list[str] = []
            for v in vlist:
                if isinstance(v, dict) and v.get("id"):
                    vid = str(v["id"]).strip()
                    mod = str(v.get("modified") or "")
                    vids.append(vid)
                    if vid not in unique_id_modified or mod > unique_id_modified[vid]:
                        unique_id_modified[vid] = mod
            if vids:
                key_hits[qkey] = vids

    if not unique_id_modified:
        return findings

    sorted_ids = [
        vid for (vid, _mod) in sorted(unique_id_modified.items(), key=_advisory_sort_key)
    ]
    to_fetch = sorted_ids[:MAX_OSV_DETAIL_FETCHES]
    unfetched_set = set(sorted_ids[MAX_OSV_DETAIL_FETCHES:])
    stats["osv_detail_truncated"] = len(unfetched_set)

    vuln_details: dict[str, dict] = {}

    def _fetch_one(vid: str) -> tuple[str, dict | None, str]:
        url = f"https://api.osv.dev/v1/vulns/{urllib.parse.quote(vid, safe=':')}"
        try:
            data = _https_json(url, timeout=8.0, max_bytes=2 * 1024 * 1024, user_agent=ua)
            return vid, data if isinstance(data, dict) else None, ""
        except Exception as exc:
            return vid, None, ctx.redact(str(exc))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for vid, data, err_msg in pool.map(_fetch_one, to_fetch):
            if data is not None:
                vuln_details[vid] = data
            elif err_msg:
                errors.append({"source": f"osv.dev/vulns/{vid}", "error": err_msg})

    emitted_finding_keys: set[str] = set()
    tier_b_truncated_samples: list[str] = []
    tier_b_truncated_count = 0

    for qkey, vids in key_hits.items():
        osv_eco, osv_name, osv_ver = qkey
        recs = key_to_records[qkey]
        disp_eco = recs[0]["ecosystem"]
        merged_sources = sorted({s for r in recs for s in r.get("sources", [r["source"]])})
        bin_names = sorted({r["name"] for r in recs})
        pkg_label = osv_name if bin_names == [osv_name] else f"{osv_name} ({', '.join(bin_names[:4])})"

        for vid in vids:
            if vid in unfetched_set:
                if vid.upper().startswith(DISTRO_TRACKER_PREFIXES):
                    tier_b_truncated_count += 1
                    if len(tier_b_truncated_samples) < 5 and vid not in tier_b_truncated_samples:
                        tier_b_truncated_samples.append(vid)
                else:
                    pkg_key = f"{disp_eco}:{osv_name}=={osv_ver}:{vid}"
                    if pkg_key not in emitted_finding_keys:
                        emitted_finding_keys.add(pkg_key)
                        findings.append(ctx.make_finding(
                            MEDIUM,
                            "packages",
                            "pkg_vuln_unfetched_detail",
                            f"Known vulnerability advisory {vid} in {disp_eco} package {pkg_label} ({osv_ver})",
                            detail=f"Advisory detail fetch cap ({MAX_OSV_DETAIL_FETCHES}) reached; inspect {vid} manually. sources={','.join(merged_sources[:4])}",
                            evidence={
                                "pkg_key": pkg_key,
                                "ecosystem": disp_eco,
                                "package": osv_name,
                                "installed_version": osv_ver,
                                "vuln_id": vid,
                                "sources": merged_sources,
                            },
                        ))
                continue

            vdoc = vuln_details.get(vid)
            if not vdoc:
                continue
            resolved = _resolve_advisory_for_query(vdoc, osv_eco, osv_name, ctx.redact)
            if resolved is None:
                continue
            skip_reason = resolved.get("skip_reason")
            if skip_reason == "negligible":
                stats["distro_negligible_skipped"] += 1
                continue
            if skip_reason == "unfixed":
                stats["distro_unfixed_skipped"] += 1
                continue

            for r in recs:
                r["vulns"].append(resolved)

            pkg_key = f"{disp_eco}:{osv_name}=={osv_ver}:{vid}"
            if pkg_key in emitted_finding_keys:
                continue
            emitted_finding_keys.add(pkg_key)

            sev = resolved["severity"]
            code = {"high": "pkg_vuln_high", "medium": "pkg_vuln_medium"}.get(sev, "pkg_vuln_low")
            cve_label = ", ".join(resolved["cves"][:3]) if resolved["cves"] else vid
            fix_s = f"fixed in {resolved['fixed_version']}" if resolved["fixed_version"] else "no fixed version listed"
            sum_s = f" — {resolved['summary']}" if resolved["summary"] else ""
            src_s = ", ".join(merged_sources[:4])
            findings.append(ctx.make_finding(
                sev,
                "packages",
                code,
                f"Vulnerable {disp_eco} package: {pkg_label} {osv_ver} ({cve_label})",
                detail=f"{vid} ({fix_s}; sources={src_s}){sum_s}",
                evidence={
                    "pkg_key": pkg_key,
                    "ecosystem": disp_eco,
                    "package": osv_name,
                    "binaries": bin_names,
                    "installed_version": osv_ver,
                    "vuln_id": vid,
                    "cves": resolved["cves"],
                    "fixed_version": resolved["fixed_version"],
                    "cvss": resolved["cvss"],
                    "sources": merged_sources,
                },
            ))

    if stats["distro_unfixed_skipped"] > 0 or stats["distro_negligible_skipped"] > 0:
        coverage_notes.append(
            f"Filtered {stats['distro_unfixed_skipped']} unfixed (no vendor patch / no-dsa) and "
            f"{stats['distro_negligible_skipped']} negligible/unimportant distro-tracker CVE entries from actionable findings."
        )

    if tier_b_truncated_count > 0:
        sample_s = ", ".join(tier_b_truncated_samples)
        findings.append(ctx.make_finding(
            LOW,
            "packages",
            "os_vuln_detail_truncated",
            f"{tier_b_truncated_count} additional older distro-tracker CVE entries exceeded OSV detail cap ({MAX_OSV_DETAIL_FETCHES})",
            detail=f"Samples: {sample_s}",
            evidence={
                "pkg_key": f"os_vuln_detail_truncated:{tier_b_truncated_count}",
                "truncated_count": tier_b_truncated_count,
                "samples": tier_b_truncated_samples,
            },
        ))

    return findings


# ===========================================================================
# Language Registry & Linuxbrew Online Update Lookups
# ===========================================================================
def _fetch_latest_for_ecosystem(eco: str, name: str, ua: str) -> str:
    if eco == "PyPI":
        url = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        return str((data.get("info") or {}).get("version") or "").strip()

    if eco == "npm":
        enc = "/".join(urllib.parse.quote(seg, safe="@") for seg in name.split("/"))
        url = f"https://registry.npmjs.org/{enc}/latest"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        return str(data.get("version") or "").strip()

    if eco == "crates.io":
        url = f"https://crates.io/api/v1/crates/{urllib.parse.quote(name, safe='')}"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        crate = data.get("crate") or {}
        return str(crate.get("max_stable_version") or crate.get("max_version") or "").strip()

    if eco == "Go":
        esc = escape_go_module_path(name)
        enc = "/".join(urllib.parse.quote(seg, safe="!") for seg in esc.split("/"))
        url = f"https://proxy.golang.org/{enc}/@latest"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        return str(data.get("Version") or "").strip()

    if eco == "RubyGems":
        url = f"https://rubygems.org/api/v1/gems/{urllib.parse.quote(name, safe='')}.json"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        return str(data.get("version") or "").strip()

    if eco == "Packagist":
        lower_name = name.lower()
        enc = "/".join(urllib.parse.quote(seg, safe="") for seg in lower_name.split("/"))
        url = f"https://repo.packagist.org/p2/{enc}.json"
        data = _https_json(url, timeout=8.0, user_agent=ua)
        pkgs = (data.get("packages") or {}).get(lower_name) or []
        best = ""
        for entry in pkgs:
            if not isinstance(entry, dict):
                continue
            v = str(entry.get("version") or "").strip()
            if not v or "dev" in v.lower():
                continue
            cv = v[1:] if v[0:1] in ("v", "V") and len(v) > 1 and v[1].isdigit() else v
            key = _split_version_key(cv)
            if key is None or key[1] < 5:  # skip prereleases when picking latest stable
                continue
            if not best or _compare_versions(best, cv) == -1:
                best = cv
        return best
    return ""


def check_online_updates_and_lifecycle(
    ctx: ScanContext,
    records: list[dict],
    errors: list[dict],
) -> list[dict]:
    """Query Linuxbrew bulk formula JSON + language registries for latest versions & lifecycle."""
    lifecycle_findings: list[dict] = []
    ua = f"linux-security-scan/{ctx.version}"

    # 1. Linuxbrew bulk JSON (single request if any Linuxbrew formula exists)
    brew_recs = [r for r in records if r["ecosystem"] == "Linuxbrew" and r["status"] == "ok"]
    if brew_recs:
        try:
            bdata = _https_json(
                "https://formulae.brew.sh/api/formula.json",
                timeout=20.0,
                max_bytes=32 * 1024 * 1024,
                user_agent=ua,
            )
            fmap = {str(item.get("name")): item for item in (bdata if isinstance(bdata, list) else []) if isinstance(item, dict)}
            for r in brew_recs:
                finfo = fmap.get(r["name"])
                if not finfo:
                    r["status"] = "unknown_tap"
                    continue
                versions = finfo.get("versions") or {}
                stable = str(versions.get("stable") or "").strip()
                rev = int(finfo.get("revision") or 0)
                if stable:
                    latest_disp = f"{stable}_{rev}" if rev > 0 else stable
                    r["latest_version"] = latest_disp
                    if _compare_brew_versions(r["raw_version"], stable, rev) == -1:
                        r["update_available"] = True
                if finfo.get("disabled"):
                    r["lifecycle"] = "disabled"
                    reason = ctx.redact(str(finfo.get("disable_reason") or "disabled upstream"), 160)
                    r["lifecycle_reason"] = reason
                    pkg_key = f"Linuxbrew:{r['name']}=={r['raw_version']}:disabled"
                    lifecycle_findings.append(ctx.make_finding(
                        MEDIUM, "packages", "pkg_disabled",
                        f"Disabled Linuxbrew formula installed: {r['name']} ({r['raw_version']})",
                        path=r.get("installed_path", ""),
                        detail=f"disable_reason={reason}",
                        evidence={"pkg_key": pkg_key, "ecosystem": "Linuxbrew", "package": r["name"]},
                    ))
                elif finfo.get("deprecated"):
                    r["lifecycle"] = "deprecated"
                    reason = ctx.redact(str(finfo.get("deprecation_reason") or "deprecated upstream"), 160)
                    r["lifecycle_reason"] = reason
                    pkg_key = f"Linuxbrew:{r['name']}=={r['raw_version']}:deprecated"
                    lifecycle_findings.append(ctx.make_finding(
                        LOW, "packages", "pkg_deprecated",
                        f"Deprecated Linuxbrew formula installed: {r['name']} ({r['raw_version']})",
                        path=r.get("installed_path", ""),
                        detail=f"deprecation_reason={reason}",
                        evidence={"pkg_key": pkg_key, "ecosystem": "Linuxbrew", "package": r["name"]},
                    ))
        except Exception as exc:
            errors.append({"source": "formulae.brew.sh", "error": ctx.redact(str(exc))})
            for r in brew_recs:
                r["status"] = "error"

    # 2. Language registries (deduplicated by (ecosystem, name))
    lang_ecos = ("PyPI", "npm", "crates.io", "Go", "RubyGems", "Packagist")
    by_eco_names: dict[str, dict[str, list[dict]]] = {e: {} for e in lang_ecos}
    for r in records:
        eco = r["ecosystem"]
        if eco not in by_eco_names or r["status"] != "ok":
            continue
        by_eco_names[eco].setdefault(r["name"], []).append(r)

    parallel_tasks: list[tuple[str, str]] = []
    crates_tasks: list[str] = []

    for eco in lang_ecos:
        names = sorted(by_eco_names[eco].keys())
        cap = MAX_CRATES_IO_CHECKS if eco == "crates.io" else MAX_REGISTRY_CHECKS_PER_ECOSYSTEM
        allowed = names[:cap]
        truncated = names[cap:]
        for tname in truncated:
            for r in by_eco_names[eco][tname]:
                r["status"] = "truncated"
        if eco == "crates.io":
            crates_tasks.extend(allowed)
        else:
            for aname in allowed:
                parallel_tasks.append((eco, aname))

    def _apply_latest(eco: str, name: str, latest: str, err_msg: str) -> None:
        recs = by_eco_names[eco][name]
        if err_msg:
            errors.append({"source": f"{eco}:{name}", "error": err_msg})
            for r in recs:
                r["status"] = "error"
            return
        if not latest:
            return
        for r in recs:
            r["latest_version"] = latest
            if _compare_versions(r["version"], latest) == -1:
                r["update_available"] = True

    if parallel_tasks:
        def _worker(task: tuple[str, str]) -> tuple[str, str, str, str]:
            eco, name = task
            try:
                return eco, name, _fetch_latest_for_ecosystem(eco, name, ua), ""
            except Exception as exc:
                return eco, name, "", ctx.redact(str(exc))

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for eco, name, latest, err_msg in pool.map(_worker, parallel_tasks):
                _apply_latest(eco, name, latest, err_msg)

    # crates.io serialized (concurrency 1) per crates.io crawler acceptable-use policy
    for cname in crates_tasks:
        try:
            latest = _fetch_latest_for_ecosystem("crates.io", cname, ua)
            _apply_latest("crates.io", cname, latest, "")
        except Exception as exc:
            _apply_latest("crates.io", cname, "", ctx.redact(str(exc)))

    return lifecycle_findings


# ===========================================================================
# Main Entry Point Called by scripts/scan.py
# ===========================================================================
def run_package_audit(ctx: ScanContext) -> tuple[dict[str, Any], list[dict], list[str], dict[str, Any]]:
    """Run local inventory, OS health checks, and (unless offline/strict-privacy) OSV + registry checks."""
    if ctx.strict_privacy:
        mode = "strict-privacy-offline"
        ctx.record_skipped_tier2("package_network_queries")
    elif ctx.offline:
        mode = "offline"
    else:
        mode = "online"

    is_online = mode == "online"
    coverage_notes: list[str] = []
    errors: list[dict] = []
    findings: list[dict] = []

    # 1. Local collectors
    os_records, os_health = collect_os_packages_and_updates(ctx, coverage_notes, errors)
    os_pkg_names = {r["name"] for r in os_records}

    raw_records: list[dict] = []
    raw_records.extend(os_records)
    raw_records.extend(collect_linuxbrew(ctx, coverage_notes))
    raw_records.extend(collect_snap_and_flatpak(ctx, errors))
    raw_records.extend(collect_python_packages(ctx, errors))
    raw_records.extend(collect_node_packages(ctx, os_pkg_names, errors))
    raw_records.extend(collect_rust_packages(ctx))
    raw_records.extend(collect_go_packages(ctx, errors))
    raw_records.extend(collect_rubygems_and_composer(ctx, errors))

    records = deduplicate_records(raw_records)

    if not is_online:
        for r in records:
            if r["status"] == "ok":
                r["status"] = "offline"

    # 2. Emit OS Health findings (EOL, Kernel Reboot, Pending OS Security Updates)
    eol_status = os_health.get("eol_status", "unknown")
    distro_label = f"{os_health.get('distro') or 'Linux'} {os_health.get('version_id') or ''}".strip()
    eol_date = os_health.get("eol_date", "")
    esm_note = " (verify Ubuntu Pro / ESM coverage if entitled)" if os_health.get("distro") == "ubuntu" and not os_health.get("esm_active") else ""
    if eol_status == "eol_critical":
        findings.append(ctx.make_finding(
            HIGH, "packages", "os_distro_eol_critical",
            f"Operating system release is past End-of-Life (>180 days): {distro_label}",
            detail=f"Standard security support ended on {eol_date}{esm_note}",
            evidence={"pkg_key": f"os_distro_eol:{distro_label}:{eol_date}", "eol_date": eol_date},
        ))
    elif eol_status == "eol":
        findings.append(ctx.make_finding(
            MEDIUM, "packages", "os_distro_eol",
            f"Operating system release has reached End-of-Life: {distro_label}",
            detail=f"Standard security support ended on {eol_date}{esm_note}",
            evidence={"pkg_key": f"os_distro_eol:{distro_label}:{eol_date}", "eol_date": eol_date},
        ))
    elif eol_status == "eol_soon":
        findings.append(ctx.make_finding(
            LOW, "packages", "os_distro_eol_soon",
            f"Operating system release approaches End-of-Life within 90 days: {distro_label}",
            detail=f"Security support ends on {eol_date}{esm_note}",
            evidence={"pkg_key": f"os_distro_eol_soon:{distro_label}:{eol_date}", "eol_date": eol_date},
        ))

    if os_health.get("reboot_required"):
        findings.append(ctx.make_finding(
            MEDIUM, "packages", "os_reboot_required",
            f"System reboot required to activate patched kernel/core libraries (running {os_health.get('running_kernel')})",
            detail=os_health.get("reboot_reason") or "Reboot flag set",
            evidence={
                "pkg_key": f"os_reboot_required:{os_health.get('running_kernel')}->{os_health.get('latest_installed_kernel')}",
                "running_kernel": os_health.get("running_kernel"),
                "latest_installed_kernel": os_health.get("latest_installed_kernel"),
            },
        ))

    os_sec_updates = os_health.get("os_security_updates") or []
    if os_sec_updates:
        top_names = ", ".join(u["name"] for u in os_sec_updates[:8])
        more = f" (+{len(os_sec_updates) - 8} more)" if len(os_sec_updates) > 8 else ""
        findings.append(ctx.make_finding(
            MEDIUM, "packages", "os_security_updates_available",
            f"{len(os_sec_updates)} pending OS security update(s) available in local package cache",
            detail=f"Packages: {top_names}{more}",
            evidence={
                "pkg_key": f"os_security_updates_available:{len(os_sec_updates)}:{os_sec_updates[0]['name']}",
                "count": len(os_sec_updates),
                "packages": [u["name"] for u in os_sec_updates[:25]],
            },
        ))

    # 3. Online OSV CVE batch query + language registry / Linuxbrew update & lifecycle checks
    stats: dict[str, Any] = {
        "total_installed": len(records),
        "total_vulns": 0,
        "total_outdated": 0,
        "total_os_security_updates": len(os_sec_updates),
        "total_deprecated": 0,
        "total_disabled": 0,
        "distro_unfixed_skipped": 0,
        "distro_negligible_skipped": 0,
        "osv_detail_truncated": 0,
        "by_ecosystem": {},
    }

    if is_online:
        vuln_findings = query_osv_vulnerabilities(ctx, records, stats, coverage_notes, errors)
        findings.extend(vuln_findings)
        lc_findings = check_online_updates_and_lifecycle(ctx, records, errors)
        findings.extend(lc_findings)

    # 4. Aggregate stats & updates list
    updates_out: list[dict] = []
    # Include cached OS updates (including new-ABI kernel packages not yet in installed inventory)
    seen_update_keys: set[tuple[str, str]] = set()
    for u in (os_sec_updates + (os_health.get("os_regular_updates") or [])):
        ukey = (u["ecosystem"], u["name"])
        if ukey not in seen_update_keys:
            seen_update_keys.add(ukey)
            updates_out.append(u)

    by_eco: dict[str, dict[str, int]] = {}
    for r in records:
        eco = r["ecosystem"]
        eb = by_eco.setdefault(eco, {
            "installed": 0, "outdated": 0, "vulns": 0,
            "deprecated": 0, "disabled": 0, "truncated": 0,
        })
        eb["installed"] += 1
        if r.get("vulns"):
            vcount = len(r["vulns"])
            eb["vulns"] += vcount
        if r.get("lifecycle") == "deprecated":
            eb["deprecated"] += 1
            stats["total_deprecated"] += 1
        elif r.get("lifecycle") == "disabled":
            eb["disabled"] += 1
            stats["total_disabled"] += 1
        if r.get("status") == "truncated":
            eb["truncated"] += 1
        if r.get("update_available"):
            eb["outdated"] += 1
            ukey = (eco, r["name"])
            if ukey not in seen_update_keys:
                seen_update_keys.add(ukey)
                updates_out.append({
                    "ecosystem": eco,
                    "name": r["name"],
                    "version": r["raw_version"] if eco == "Linuxbrew" else r["version"],
                    "latest_version": r["latest_version"],
                    "source": r["source"],
                    "security": bool(r.get("security_update")),
                })

    # Account for new-ABI OS updates (e.g. linux-image-6.8.0-52-generic) in outdated totals
    stats["by_ecosystem"] = by_eco
    stats["total_outdated"] = len(updates_out)
    stats["total_vulns"] = sum(
        1 for f in findings if f.get("code") in ("pkg_vuln_high", "pkg_vuln_medium", "pkg_vuln_low", "pkg_vuln_unfetched_detail")
    )

    updates_out.sort(key=lambda u: (0 if u.get("security") else 1, u.get("ecosystem", ""), u.get("name", "")))

    snapshot_items = [
        f"{r['ecosystem']}:{r['name']}=={r['raw_version']}"
        for r in records
    ]

    package_counts = {
        "vulns_high": sum(1 for f in findings if f.get("code") == "pkg_vuln_high"),
        "vulns_medium": sum(1 for f in findings if f.get("code") in ("pkg_vuln_medium", "pkg_vuln_unfetched_detail")),
        "vulns_low": sum(1 for f in findings if f.get("code") == "pkg_vuln_low"),
        "os_security_updates": len(os_sec_updates),
        "reboot_required": bool(os_health.get("reboot_required")),
        "distro_eol": os_health.get("eol_status", "unknown"),
    }

    report_section: dict[str, Any] = {
        "mode": mode,
        "os_health": os_health,
        "stats": stats,
        "coverage_notes": list(dict.fromkeys(coverage_notes)),
        "updates": updates_out,
        "errors": errors,
    }
    if ctx.verbose:
        report_section["inventory"] = sorted(records, key=lambda r: (r["ecosystem"], r["name"], r["raw_version"]))

    return report_section, findings, snapshot_items, package_counts
