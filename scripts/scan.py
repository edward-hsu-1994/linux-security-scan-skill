#!/usr/bin/env python3
"""
Linux Server & Cloud VPS Security Scan (Read-Only) - v1

Deterministic, read-only triage for Linux Server / Cloud VPS compromises:
SSH backdoors, cryptominers (XMRig, Kinsing, Outlaw, TeamTNT), systemd/cron/
udev/ld.so.preload persistence, LKM rootkits, fileless memfd execution,
webshells, risky SUID/capabilities, exposed listeners, and container escapes.

  0. Baseline, SSH & Auth  Distro/kernel/virt/container context, SELinux /
                           AppArmor, sysctl hardening, firewall state,
                           sshd_config, authorized_keys (public metadata only),
                           UID-0 / shell accounts, sudoers, PAM modules,
                           /etc/hosts hijacks
  1. Persistence           /etc/ld.so.preload & ld.so.conf.d, systemd services/
                           timers/generators, cron & at jobs, rc.local/init.d,
                           udev rules, update-motd.d, network dispatcher hooks,
                           shell rc files, $PATH hijacks, Python .pth hooks
  2. Kernel & Integrity    /proc/modules & kernel taint bitmask, known LKM
                           rootkit signatures, unbacked modules, risky SUID/
                           SGID binaries & Linux capabilities (getcap),
                           optional --deep package integrity (dpkg/rpm/apk)
  3. Implants & Webshells  Deep scan of /tmp, /var/tmp, /dev/shm, /run/shm,
                           /var/lock (ELF binaries, scripts, hidden dirs,
                           known miner/botnet artifacts, staged dumps), plus
                           bounded webroot webshell & ELF binary scan
  4. Processes & Network   Live /proc audit (memfd fileless execution, deleted
                           executables, fake [kworker] kernel threads, risky
                           path execution, /proc/<pid>/maps LD_PRELOAD, live
                           miner/reverse-shell cmdlines), ss / /proc/net
                           listeners & exposed risky ports / mining pool conns
  5. Containers & Tooling  Docker/Podman socket permissions, daemon.json TCP
                           exposure, privileged/host-mount containers (never
                           reading Config.Env), container escape indicators,
                           shell history, Git hooks, AI agent / MCP configs
  5b. AI Agent Skills      Hybrid discovery of installed skills (standard
                           roots, plugin dirs, --skill-dir), offline static
                           audit (symlinks, bundled binaries, scripts, SKILL.md
                           Unicode/commands/prompt injection), local GitHub
                           provenance extraction, and (enabled by default)
                           unauthenticated api.github.com repo health / stars
                           check (--no-skill-repos to opt out)
  6. Timeline & Diff       Recent (14-day) persistence & auth changes, auto
                           +/-30m timeline on HIGH findings, --around / --file,
                           and read-only --diff baseline comparison

PRIVACY & SAFETY GUARANTEES (enforced in code; covered by tests/test_scan.py)
  * Strictly read-only: never writes, deletes, chmods, stops, or kills.
  * Tier 1 - credential stores are NEVER opened: every file read goes through
    _guard(), which refuses /etc/shadow, /etc/gshadow, /proc/*/environ,
    SSH private keys & host private keys, TLS/K8s/WireGuard/OpenVPN private
    keys, /var/run/secrets, cloud CLI dirs (~/.aws, ~/.kube, ~/.gnupg, ...),
    .env*, .netrc, .npmrc, .pypirc, .pgpass, .my.cnf, *secret*, *credentials*,
    *.pem, *.key, *.p12, *.kdbx ... (symlinks resolved + case-folded).
  * Tier 2 - mixed configs (sshd_config, authorized_keys public metadata,
    systemd units, cron, shell rc/history, /proc/<pid>/cmdline, webshell
    snippets, git/agent configs) are parsed in memory; only allowlisted
    structural fields are emitted (Environment= values and Docker Config.Env
    are never extracted) and free text passes through redact().
    --strict-privacy skips Tier 2 entirely.
  * Final output passes through a last-line token scrubber (redact_known()).
  * Never runs secret-dumping commands (env, printenv, ps eww, cat /proc/*/
    environ, docker inspect dumping Config.Env).
  * Never prompts: stdin is /dev/null for every subprocess.

Python 3.8+ standard library only.
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import datetime
import fnmatch
import functools
import hashlib
import importlib.util
import json
import os
import platform
import pwd
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

try:  # Python 3.11+
    import tomllib  # type: ignore
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore

VERSION = "1.4.0"
SELF_SKILL_ROOT = os.path.realpath(str(Path(__file__).resolve().parents[1]))


def _resolve_target_user() -> tuple:
    """Resolve (home_path, target_uid, target_user). Under sudo, target the invoking human user."""
    euid = os.getuid()
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if euid == 0 and sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            if pw.pw_dir and os.path.isdir(pw.pw_dir):
                return Path(pw.pw_dir), pw.pw_uid, sudo_user
        except KeyError:
            pass
    try:
        pw = pwd.getpwuid(euid)
        return Path(pw.pw_dir or Path.home()), euid, pw.pw_name
    except KeyError:
        return Path.home(), euid, os.environ.get("USER", str(euid))


def _resolve_target_gid(uid: int) -> int:
    try:
        return pwd.getpwuid(uid).pw_gid
    except KeyError:
        return os.getgid()


HOME, TARGET_UID, TARGET_USER = _resolve_target_user()
TARGET_GID = _resolve_target_gid(TARGET_UID)
HOME_S = str(HOME)
UID = os.getuid()
IS_LINUX = platform.system() == "Linux"

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"
SEV_ORDER = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3}

STRICT_PRIVACY = False
_STATE_LOCK = threading.Lock()
_SKIPPED_TIER2: set = set()
_BLOCKED_READS: set = set()


def _reset_run_state() -> None:
    with _STATE_LOCK:
        _SKIPPED_TIER2.clear()
        _BLOCKED_READS.clear()


def _record_skipped_tier2(purpose: str) -> None:
    with _STATE_LOCK:
        _SKIPPED_TIER2.add(purpose)


def _record_blocked_read(path: str) -> None:
    with _STATE_LOCK:
        _BLOCKED_READS.add(path)


IO_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=12)
atexit.register(IO_POOL.shutdown, wait=False)


# ===========================================================================
# Privacy guard: the ONLY place in this file allowed to open files.
# ===========================================================================
SENSITIVE_HOME_DIRS = (
    ".aws", ".gnupg", ".kube", ".docker", ".azure", ".oci",
    ".password-store", ".terraform.d", ".electrum", ".bitcoin", ".ethereum",
    ".heroku", ".vercel", ".netlify", ".supabase", ".railway", ".fly",
    ".wrangler", ".ngrok2", ".m2", ".composer", ".config/composer",
    ".config/gcloud", ".config/gh", ".config/op", ".config/hub",
    ".config/rclone", ".config/github-copilot", ".config/solana",
    ".config/doctl", ".config/fly", ".config/netlify", ".config/supabase",
    ".config/railway", ".config/wrangler", ".config/heroku", ".config/ngrok",
    ".config/stripe", ".config/tailscale", ".config/sops",
    ".local/share/keyrings", ".local/share/atuin",
)
SENSITIVE_ABS_PREFIXES = (
    "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
    "/etc/security/opasswd", "/etc/ipsec.secrets",
    "/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets",
    "/etc/ssl/private", "/etc/pki/tls/private",
    "/etc/letsencrypt/live", "/etc/letsencrypt/archive",
    "/etc/wireguard", "/etc/openvpn",
    "/etc/kubernetes/pki", "/etc/kubernetes/admin.conf",
    "/etc/kubernetes/kubelet.conf", "/etc/kubernetes/controller-manager.conf",
    "/etc/kubernetes/scheduler.conf",
    "/var/run/secrets", "/run/secrets",
    "/var/lib/docker/swarm", "/var/lib/etcd",
    "/proc/kcore", "/proc/kmem", "/dev/mem", "/dev/kmem",
)
SENSITIVE_NAME_GLOBS = (
    ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf",
    ".mylogin.cnf", ".pass", ".username", ".env", ".env.*", "*.env", ".envrc",
    ".vault-token", "credentials", "credentials.*", "auth.json",
    "oauth_creds.json", "google_accounts.json", "token.json", "tokens.json",
    ".credentials.json", "secrets.*", "*secret*", "id_rsa*", "id_dsa*",
    "id_ecdsa*", "id_ed25519*", "id_xmss*", "ssh_host_*_key",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.p8", "*.kdbx", "*.jks",
    "*.keystore", "*.age", "age-keys.txt", "*.ovpn", "kubeconfig",
    "wallet.dat", "key3.db", "key4.db", "logins.json", "login data",
    "cookies.sqlite", ".boto", ".s3cfg", ".smbcredentials", ".davfs2",
    "gradle.properties", "settings-security.xml", "shadow", "gshadow",
    "master.passwd", "htpasswd", ".htpasswd", "wp-config.php",
)
SSH_PUBLIC_KEY_FILES = frozenset(("authorized_keys", "authorized_keys2"))
COMPOSER_DIRS_CF = frozenset((".composer", ".config/composer"))
COMPOSER_LOCK_FILES = frozenset(("composer.lock",))
PROC_SENSITIVE_RE = re.compile(r"^/proc/[^/]+/(environ|mem|auxv)$", re.I)


class SensitiveReadBlocked(PermissionError):
    """Raised when code attempts to open a Tier-1 credential path."""


def _path_candidates(path: Any) -> list:
    raw = os.path.abspath(os.path.expanduser(str(path)))
    cands = [raw]
    try:
        real = os.path.realpath(raw)
        if real != raw:
            cands.append(real)
    except OSError:
        pass
    return cands


def is_sensitive_path(path: Any, home: Any = None) -> bool:
    """True if `path` (or its symlink target) is a Tier-1 credential store we must never open."""
    home_s = os.path.abspath(str(home or HOME_S))
    sep = os.sep
    for cand in _path_candidates(path):
        cand_cf = cand.casefold()
        name = os.path.basename(cand_cf)
        if PROC_SENSITIVE_RE.match(cand_cf):
            return True
        # Special handling for any .ssh directory: block everything EXCEPT
        # authorized_keys / authorized_keys2 (public keys & options only;
        # symlink targets are checked independently in this loop).
        parts = [p for p in cand_cf.split(sep) if p]
        if ".ssh" in parts:
            idx = parts.index(".ssh")
            if idx == len(parts) - 1:
                return True
            if not (idx == len(parts) - 2 and name in SSH_PUBLIC_KEY_FILES):
                return True
        if any(fnmatch.fnmatchcase(name, g) for g in SENSITIVE_NAME_GLOBS):
            return True
        for d in SENSITIVE_HOME_DIRS:
            d_cf = d.casefold()
            full_cf = os.path.join(home_s, d).casefold()
            matched_sub = None
            if cand_cf == full_cf:
                matched_sub = ""
            elif cand_cf.startswith(full_cf + sep):
                matched_sub = cand_cf[len(full_cf) + len(sep):]
            elif cand_cf == "/root/" + d_cf:
                matched_sub = ""
            elif cand_cf.startswith("/root/" + d_cf + sep):
                matched_sub = cand_cf[len("/root/" + d_cf) + len(sep):]
            elif cand_cf.startswith("/home/"):
                rest = cand_cf[len("/home/"):]
                slash = rest.find(sep)
                if slash > 0:
                    sub = rest[slash + 1:]
                    if sub == d_cf:
                        matched_sub = ""
                    elif sub.startswith(d_cf + sep):
                        matched_sub = sub[len(d_cf) + len(sep):]
            if matched_sub is not None:
                if d_cf in COMPOSER_DIRS_CF and matched_sub in COMPOSER_LOCK_FILES:
                    continue
                return True
        for pre in SENSITIVE_ABS_PREFIXES:
            pre_cf = pre.casefold()
            if cand_cf == pre_cf or cand_cf.startswith(pre_cf + sep):
                return True
    return False


def _guard(path: Any) -> None:
    if is_sensitive_path(path):
        _record_blocked_read(str(path))
        raise SensitiveReadBlocked(str(path))


def _regular_size(path: Any) -> Any:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def safe_read_head(path: Any, n: int = 512) -> bytes | None:
    """Read up to n leading bytes (ELF magic / shebang sniffing) on a regular non-sensitive file."""
    try:
        _guard(path)
        if _regular_size(path) is None:
            return None
        with open(path, "rb") as fh:
            return fh.read(n)
    except (SensitiveReadBlocked, OSError):
        return None


def safe_read_text(
    path: Any,
    max_bytes: int = 256 * 1024,
    *,
    purpose: str = "config",
    allow_in_strict: bool = False,
) -> str | None:
    """Tier-2 guarded text reader. Skipped under --strict-privacy unless allow_in_strict=True."""
    if STRICT_PRIVACY and not allow_in_strict:
        _record_skipped_tier2(purpose)
        return None
    try:
        _guard(path)
        size = _regular_size(path)
        if size is None:
            return None
        # Linux virtual filesystems report synthetic st_size (0 for /proc, PAGE_SIZE for /sys).
        is_virtual = os.path.realpath(str(path)).startswith(("/sys/", "/proc/"))
        if not is_virtual and size > max_bytes:
            return None
        with open(path, "rb") as fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            data = data[:max_bytes]
        return data.decode("utf-8", errors="replace")
    except (SensitiveReadBlocked, OSError):
        return None


def safe_read_bytes(
    path: Any,
    max_bytes: int = 64 * 1024,
    *,
    purpose: str = "proc",
    allow_in_strict: bool = False,
) -> bytes | None:
    """Tier-2 guarded binary reader (e.g., /proc/<pid>/cmdline). Skipped under --strict-privacy unless allow_in_strict."""
    if STRICT_PRIVACY and not allow_in_strict:
        _record_skipped_tier2(purpose)
        return None
    try:
        _guard(path)
        size = _regular_size(path)
        if size is None:
            return None
        is_virtual = os.path.realpath(str(path)).startswith(("/sys/", "/proc/"))
        if not is_virtual and size > max_bytes:
            return None
        with open(path, "rb") as fh:
            return fh.read(max_bytes)
    except (SensitiveReadBlocked, OSError):
        return None


def safe_sha256(path: Any, max_bytes: int = 64 * 1024 * 1024) -> str | None:
    """Compute SHA-256 of a non-sensitive regular file (used only for flagged artifacts)."""
    try:
        _guard(path)
        size = _regular_size(path)
        if size is None or size > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except (SensitiveReadBlocked, OSError):
        return None


GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"


def safe_read_go_buildinfo(
    path: Any,
    max_scan_bytes: int = 2 * 1024 * 1024,
    max_file_bytes: int = 128 * 1024 * 1024,
) -> bytes | None:
    """Guarded reader extracting only the Go buildinfo blob from an ELF binary (section or writable PT_LOAD)."""
    try:
        _guard(path)
        size = _regular_size(path)
        if size is None or size < 64 or size > max_file_bytes:
            return None
        with open(path, "rb") as fh:
            ehdr = fh.read(64)
            if len(ehdr) < 52 or not ehdr.startswith(b"\x7fELF"):
                return None
            ei_class, ei_data = ehdr[4], ehdr[5]
            if ei_class not in (1, 2) or ei_data not in (1, 2):
                return None
            endian = "<" if ei_data == 1 else ">"
            if ei_class == 2:
                if len(ehdr) < 64:
                    return None
                e_phoff, e_shoff = struct.unpack(endian + "QQ", ehdr[32:48])
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(endian + "HHHHH", ehdr[54:64])
            else:
                e_phoff, e_shoff = struct.unpack(endian + "II", ehdr[28:36])
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(endian + "HHHHH", ehdr[42:52])

            # 1. Standard ELF section table lookup (.go.buildinfo)
            if (
                e_shoff > 0
                and 0 < e_shnum <= 4096
                and e_shstrndx < e_shnum
                and (64 if ei_class == 2 else 40) <= e_shentsize <= 256
                and e_shoff + e_shnum * e_shentsize <= size
            ):
                fh.seek(e_shoff)
                sh_raw = fh.read(e_shnum * e_shentsize)
                if len(sh_raw) == e_shnum * e_shentsize:
                    def _sh_entry(idx: int) -> tuple[int, int, int]:
                        off = idx * e_shentsize
                        if ei_class == 2:
                            sh_name = struct.unpack(endian + "I", sh_raw[off:off + 4])[0]
                            sh_offset, sh_size = struct.unpack(endian + "QQ", sh_raw[off + 24:off + 40])
                        else:
                            sh_name = struct.unpack(endian + "I", sh_raw[off:off + 4])[0]
                            sh_offset, sh_size = struct.unpack(endian + "II", sh_raw[off + 16:off + 24])
                        return sh_name, sh_offset, sh_size

                    _, str_off, str_sz = _sh_entry(e_shstrndx)
                    if 0 < str_sz <= 1024 * 1024 and str_off + str_sz <= size:
                        fh.seek(str_off)
                        shstr = fh.read(str_sz)
                        for idx in range(e_shnum):
                            sh_name, sh_off, sh_sz = _sh_entry(idx)
                            if sh_name >= len(shstr):
                                continue
                            end = shstr.find(b"\x00", sh_name)
                            sname = shstr[sh_name:end if end >= 0 else len(shstr)]
                            if sname == b".go.buildinfo" and sh_sz >= 32 and sh_off < size:
                                fh.seek(sh_off)
                                blob = fh.read(min(sh_sz, 256 * 1024, size - sh_off))
                                mpos = blob.find(GO_BUILDINFO_MAGIC)
                                if mpos >= 0:
                                    return blob[mpos:mpos + 65536]

            # 2. Fallback for GNU-stripped Go binaries: scan writable PT_LOAD program segments
            if (
                e_phoff > 0
                and 0 < e_phnum <= 256
                and (56 if ei_class == 2 else 32) <= e_phentsize <= 128
                and e_phoff + e_phnum * e_phentsize <= size
            ):
                fh.seek(e_phoff)
                ph_raw = fh.read(e_phnum * e_phentsize)
                if len(ph_raw) == e_phnum * e_phentsize:
                    scanned = 0
                    for idx in range(e_phnum):
                        off = idx * e_phentsize
                        if ei_class == 2:
                            p_type, p_flags = struct.unpack(endian + "II", ph_raw[off:off + 8])
                            p_offset, _va, _pa, p_filesz = struct.unpack(endian + "QQQQ", ph_raw[off + 8:off + 40])
                        else:
                            p_type, p_offset, _va, _pa, p_filesz, _msz, p_flags = struct.unpack(
                                endian + "IIIIIII", ph_raw[off:off + 28]
                            )
                        if p_type != 1 or not (p_flags & 0x2) or p_filesz < 32 or p_offset >= size:
                            continue
                        budget = max_scan_bytes - scanned
                        if budget <= 32:
                            break
                        to_read = min(p_filesz, budget, size - p_offset)
                        fh.seek(p_offset)
                        chunk = fh.read(to_read)
                        scanned += len(chunk)
                        mpos = chunk.find(GO_BUILDINFO_MAGIC)
                        if mpos >= 0:
                            if len(chunk) - mpos < 65536 and p_offset + mpos < size:
                                fh.seek(p_offset + mpos)
                                return fh.read(min(65536, size - (p_offset + mpos), p_filesz - mpos))
                            return chunk[mpos:mpos + 65536]
        return None
    except (SensitiveReadBlocked, OSError, struct.error):
        return None


def safe_load_json(
    path: Any,
    max_bytes: int = 2 * 1024 * 1024,
    *,
    purpose: str = "json config",
    allow_in_strict: bool = False,
) -> Any:
    raw = safe_read_text(path, max_bytes=max_bytes, purpose=purpose, allow_in_strict=allow_in_strict)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


# ===========================================================================
# Multi-layer secret redactor (applied to Tier-2 text & final output)
# ===========================================================================
KNOWN_TOKEN_RES = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(glpat-[A-Za-z0-9_\-]{16,})\b"),
    re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b"),
    re.compile(r"\b(AIza[0-9A-Za-z_\-]{30,})\b"),
    re.compile(r"\b(ya29\.[0-9A-Za-z_\-\.]{20,})\b"),
    re.compile(r"\b(npm_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(pypi-[A-Za-z0-9_\-]{20,})\b"),
    re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
    re.compile(r"\b(Bearer\s+[A-Za-z0-9_\-\.=+/]{16,})\b", re.I),
    re.compile(r"\b(Basic\s+[A-Za-z0-9+/=]{12,})\b", re.I),
    re.compile(r"\b(dop_v1_[a-f0-9]{32,}|dckr_pat_[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{20,})\b"),
]
KV_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD|WD|PHRASE)?|AUTH|CRED(?:ENTIAL)?S?|APIKEY|PRIVATE|COOKIE|SESSION|DSN|BEARER|WEBHOOK)[A-Z0-9_]*)\s*([=:])\s*(['\"]?)([^\s'\"`;&|]{4,})\3"
)
FLAG_SECRET_RE = re.compile(
    r"(?i)(--?(?:password|passwd|pass|token|api[-_]?key|secret|auth|bearer|header|user|u)\b(?:\s+|=))(['\"]?)([^\s'\"`;&|]{3,})\2"
)
URL_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s@:]+):([^/\s@]+)@")
URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|key|api_key|apikey|access_token|secret|password|auth|sig|signature)=)([^&\s'\"]+)"
)
HIGH_ENTROPY_RE = re.compile(r"\b[A-Za-z0-9_\-+/=]{32,}\b")
SHA_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
PATH_LIKE_RE = re.compile(r"^[/~.]")


def redact_known(text: str) -> str:
    if not text:
        return text
    s = text
    for rx in KNOWN_TOKEN_RES:
        s = rx.sub("[REDACTED]", s)
    s = URL_USERINFO_RE.sub(r"\1\2:[REDACTED]@", s)
    s = URL_QUERY_SECRET_RE.sub(r"\1[REDACTED]", s)
    return s


def _looks_high_entropy(tok: str) -> bool:
    if SHA_HEX_RE.match(tok) or PATH_LIKE_RE.match(tok):
        return False
    if "/" in tok and "=" not in tok and "+" not in tok:
        segs = tok.split("/")
        if len(segs) >= 3 and all(segs):
            if not any(
                len(seg) >= 24
                and sum(bool(re.search(p, seg)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]")) >= 3
                and len(set(seg)) >= 12
                for seg in segs
            ):
                return False
    classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]"))
    if classes < 3:
        return False
    return len(set(tok)) >= min(16, len(tok) // 2)


def redact(text: str, max_len: int = 240) -> str:
    if not text:
        return ""
    s = redact_known(text)
    s = KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", s)
    s = FLAG_SECRET_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", s)
    s = HIGH_ENTROPY_RE.sub(lambda m: "[REDACTED_TOKEN]" if _looks_high_entropy(m.group(0)) else m.group(0), s)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) > max_len:
        s = s[:max_len - 3] + "..."
    return s


def sanitize_url(url: str) -> str:
    try:
        p = urllib.parse.urlsplit(url)
        netloc = p.hostname or ""
        if p.port:
            netloc = f"{netloc}:{p.port}"
        return urllib.parse.urlunsplit((p.scheme, netloc, p.path, "", ""))
    except Exception:
        return redact(url, 120)


# ===========================================================================
# Helpers: subprocesses, timestamps, file metadata, ELF & package ownership
# ===========================================================================
def run_cmd(cmd: list, timeout: float = 8.0) -> tuple:
    """Run a read-only command with stdin=/dev/null and LC_MESSAGES=C."""
    env = dict(os.environ)
    env["LC_MESSAGES"] = "C"
    env["LANG"] = env.get("LANG", "C.UTF-8")
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


_STRIPPED_PKG_ENV_PREFIXES = ("NPM_CONFIG_", "CARGO_REGISTRIES_", "BUNDLE_")
_STRIPPED_PKG_ENV_KEYS = frozenset((
    "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
    "GOPROXY", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "COMPOSER_AUTH",
))


def run_user_cmd(cmd: list, timeout: float = 15.0) -> tuple:
    """Run a user-scoped package manager CLI safely (drops privileges under sudo; blocks config/token reads)."""
    env = {
        k: v for k, v in os.environ.items()
        if k not in _STRIPPED_PKG_ENV_KEYS and not k.startswith(_STRIPPED_PKG_ENV_PREFIXES)
    }
    env["LC_MESSAGES"] = "C"
    env["LANG"] = env.get("LANG", "C.UTF-8")
    env["PIP_CONFIG_FILE"] = "/dev/null"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["NPM_CONFIG_USERCONFIG"] = "/dev/null"
    env["NPM_CONFIG_GLOBALCONFIG"] = "/dev/null"
    env["NO_UPDATE_NOTIFIER"] = "1"

    cwd = HOME_S if os.path.isdir(HOME_S) else "/"
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "errors": "replace",
        "timeout": timeout,
        "env": env,
        "cwd": cwd,
    }
    if UID == 0 and TARGET_UID != 0:
        for xdg in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
            env.pop(xdg, None)
        env["HOME"] = HOME_S
        env["USER"] = TARGET_USER
        env["LOGNAME"] = TARGET_USER
        if sys.version_info >= (3, 9):
            kwargs["user"] = TARGET_UID
            kwargs["group"] = TARGET_GID
        else:  # pragma: no cover - Python 3.8 fallback
            def _drop_privs() -> None:
                os.setgid(TARGET_GID)
                os.setuid(TARGET_UID)

            kwargs["preexec_fn"] = _drop_privs
    try:
        proc = subprocess.run(cmd, **kwargs)
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)


def fmt_ts(ts: float | None) -> str:
    if not ts:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError, ValueError):
        return ""


def parse_ts(s: str) -> float | None:
    s = s.strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(s, fmt).timestamp()
        except ValueError:
            continue
    return None


def file_meta(path: Any) -> dict | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    mode = st.st_mode
    is_link = stat.S_ISLNK(mode)
    target = ""
    target_mode = None
    target_uid = None
    target_gid = None
    if is_link:
        try:
            target = os.readlink(path)
        except OSError:
            target = ""
        # POSIX symlink bits are always 0o777 and do not govern write access;
        # evaluate permissions against the resolved target when present.
        try:
            tst = os.stat(path)
            tmode = tst.st_mode
            target_mode = oct(stat.S_IMODE(tmode))
            target_uid = tst.st_uid
            target_gid = tst.st_gid
            world_writable = bool(tmode & stat.S_IWOTH)
            group_writable = bool(tmode & stat.S_IWGRP)
        except OSError:
            world_writable = False
            group_writable = False
    else:
        world_writable = bool(mode & stat.S_IWOTH)
        group_writable = bool(mode & stat.S_IWGRP)
    return {
        "path": str(path),
        "size": st.st_size,
        "mode": target_mode if (is_link and target_mode is not None) else oct(stat.S_IMODE(mode)),
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": st.st_mtime,
        "ctime": st.st_ctime,
        "mtime_str": fmt_ts(st.st_mtime),
        "is_link": is_link,
        "link_target": target,
        "target_mode": target_mode,
        "target_uid": target_uid,
        "target_gid": target_gid,
        "is_dir": stat.S_ISDIR(mode),
        "is_reg": stat.S_ISREG(mode),
        "is_exec": bool(mode & 0o111) and stat.S_ISREG(mode),
        "is_suid": bool(mode & stat.S_ISUID),
        "is_sgid": bool(mode & stat.S_ISGID),
        "world_writable": world_writable,
        "group_writable": group_writable,
        "sticky": bool(mode & stat.S_ISVTX),
    }


def sniff_kind(path: Any) -> str:
    if is_sensitive_path(path):
        return "blocked"
    head = safe_read_head(path, 64)
    if not head:
        return "empty"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"#!"):
        return "script"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if all(b in (9, 10, 13) or 32 <= b < 127 for b in head[:64]):
        return "text"
    return "binary"


ELF_MACHINES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


def _parse_elf_header_bytes(head: bytes | None) -> dict | None:
    if not head or len(head) < 20 or not head.startswith(b"\x7fELF"):
        return None
    ei_class = head[4]
    ei_data = head[5]
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack(endian + "HH", head[16:20])
    return {
        "bits": 64 if ei_class == 2 else (32 if ei_class == 1 else 0),
        "type": {2: "EXEC", 3: "DYN", 1: "REL"}.get(e_type, str(e_type)),
        "arch": ELF_MACHINES.get(e_machine, str(e_machine)),
    }


def inspect_elf_header(path: Any) -> dict | None:
    """Parse minimal ELF header fields (class, machine) from first 64 bytes."""
    return _parse_elf_header_bytes(safe_read_head(path, 64))


@functools.lru_cache(maxsize=512)
def check_package_owner(path: str) -> str:
    """Best-effort read-only check whether a file is owned by the OS package manager."""
    if not path or not IS_LINUX or is_sensitive_path(path):
        return ""
    real = os.path.realpath(path)
    candidates = [path] if real == path else [path, real]
    if shutil.which("dpkg"):
        for p in candidates:
            rc, out, _ = run_cmd(["dpkg", "-S", p], timeout=4.0)
            if rc == 0 and out.strip():
                return "dpkg:" + out.strip().splitlines()[0].split(":", 1)[0]
    elif shutil.which("rpm"):
        for p in candidates:
            rc, out, _ = run_cmd(["rpm", "-qf", "--qf", "%{NAME}\n", p], timeout=4.0)
            if rc == 0 and out.strip():
                return "rpm:" + out.strip().splitlines()[0]
    elif shutil.which("pacman"):
        for p in candidates:
            rc, out, _ = run_cmd(["pacman", "-Qoq", p], timeout=4.0)
            if rc == 0 and out.strip():
                return "pacman:" + out.strip().splitlines()[0]
    elif shutil.which("apk"):
        for p in candidates:
            rc, out, _ = run_cmd(["apk", "info", "-W", p], timeout=4.0)
            if rc == 0 and "is owned by" in out:
                return "apk:" + out.strip().split("is owned by")[-1].strip()
    return ""


def finding_key(f: dict) -> str:
    """Stable deterministic finding identity for triage attachment (no index/ts/severity/detail/evidence)."""
    identity = {
        "category": str(f.get("category") or ""),
        "code": str(f.get("code") or ""),
        "path": str(f.get("path") or ""),
        "title": str(f.get("title") or ""),
    }
    blob = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "f_" + hashlib.sha256(blob).hexdigest()


def make_finding(
    severity: str,
    category: str,
    code: str,
    title: str,
    path: str = "",
    detail: str = "",
    ts: float | None = None,
    evidence: dict | None = None,
) -> dict:
    item: dict[str, Any] = {
        "severity": severity,
        "category": category,
        "code": code,
        "title": title,
    }
    if path:
        item["path"] = str(path)
    item["finding_key"] = finding_key(item)
    if detail:
        item["detail"] = redact(detail, 320)
    if ts:
        item["ts"] = ts
        item["ts_str"] = fmt_ts(ts)
    if evidence:
        item["evidence"] = evidence
    return item


# ===========================================================================
# Shared threat indicator regexes (Linux Server / Cloud VPS focused)
# ===========================================================================
SUSPICIOUS_CMD_RE = re.compile(
    r"(?i)("
    r"(?:curl|wget|fetch|lwp-download)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b"
    r"|base64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:ba|da|z|k)?sh\b"
    r"|/dev/(?:tcp|udp)/[0-9a-zA-Z.\-]+/[0-9]+"
    r"|\b(?:nc|ncat|netcat)\b[^\n]{0,100}(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)"
    r"|\bsocat\b[^\n]{0,120}\bexec:"
    r"|\b(?:bash|sh)\s+-i\s+>&\s*/dev/tcp/"
    r"|\bpython[23]?\s+-c\s+['\"][^'\"]*(?:socket|pty\.spawn|subprocess|base64|exec\()"
    r"|\bperl\s+-e\s+['\"][^'\"]*socket"
    r"|\bphp\s+-r\s+['\"][^'\"]*(?:fsockopen|shell_exec|system\()"
    r"|\b(?:xmrig|kdevtmpfsi|kinsing|xmr-stak|minerd|cpuminer|moneroocean|supportxmr|minexmr|hashvault|nanopool)\b"
    r"|stratum\+(?:tcp|ssl)://"
    r"|--donate-level\b|--coin\s+(?:monero|xmr)\b|-a\s+rx/0\b"
    r"|\bLD_PRELOAD\s*="
    r"|\bchattr\s+\+[ia]\b"
    r"|\b(?:rm\s+-rf\s+/var/log|history\s+-c|unset\s+HISTFILE|ln\s+-sf?\s+/dev/null\s+~?/?\.?(?:bash|zsh)_history)"
    r"|/(?:tmp|var/tmp|dev/shm|run/shm)/\.?[A-Za-z0-9_.\-]+"
    r")"
)
MINER_ONLY_RE = re.compile(
    r"(?i)(stratum\+(?:tcp|ssl)://|--donate-level\b|-a\s+rx/0\b|--coin\s+(?:monero|xmr)\b"
    r"|\b(?:xmrig|kdevtmpfsi|kinsing|xmr-stak|minerd|cpuminer|moneroocean|supportxmr|minexmr|hashvault|nanopool)\b)"
)
REVERSE_SHELL_RE = re.compile(
    r"(?i)(/dev/(?:tcp|udp)/[0-9a-zA-Z.\-]+/[0-9]+"
    r"|\b(?:nc|ncat|netcat)\b[^\n]{0,100}(?:\s-e\s|\s-c\s|/bin/(?:ba)?sh)"
    r"|\bsocat\b[^\n]{0,120}\bexec:"
    r"|\b(?:bash|sh)\s+-i\s+>&"
    r"|\bpython[23]?\s+-c\s+['\"][^'\"]*(?:socket[^\n]*pty\.spawn|pty\.spawn[^\n]*socket))"
)
RISKY_EXEC_PREFIXES = (
    "/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/var/lock/",
    "/var/www/", "/srv/www/",
)
KNOWN_MALWARE_FILENAMES = frozenset((
    "kdevtmpfsi", "kinsing", "xmrig", "xmr-stak", "minerd", "cpuminer",
    "kworkerds", "sustes", "watchbog", "kerberods", "khugepageds",
    "tsm", "pnscan", "zgrab", "bioset", "dbused", "kthrotlds",
    ".x", ".k", ".sshd", ".bashd", ".systemd",
))
STAGED_DUMP_NAMES = frozenset((
    "shadow", "gshadow", "passwd.bak", "id_rsa", "id_ed25519",
    "authorized_keys.bak", "wallet.dat", "credentials", "secrets.tar.gz",
    "dump.sql", "dump.sql.gz", "backup.sql", "backup.sql.gz",
))
KNOWN_LKM_ROOTKITS = frozenset((
    "diamorphine", "reptile", "suterusu", "adore", "adore_ng", "knark",
    "rooty", "bdvl", "beurk", "azazel", "vlany", "singularity", "kbeast",
    "heroin", "enye", "enyelkm", "rkit", "khook", "puszek", "nuk3gh0st",
    "reveng_rtkit", "brootus", "ftrace_hook",
))
RISKY_SUID_BINS = frozenset((
    "bash", "sh", "dash", "zsh", "ksh", "csh", "fish",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
    "awk", "gawk", "mawk", "nawk", "find", "vim", "vi", "nano", "less", "more",
    "tar", "zip", "unzip", "gzip", "dd", "cp", "mv", "chmod", "chown",
    "nc", "ncat", "netcat", "socat", "curl", "wget", "env", "docker",
    "kubectl", "systemctl", "journalctl", "strace", "gdb", "tcpdump",
    "rsync", "scp", "ssh", "tee", "cat", "head", "tail", "sed",
))
PROTECTED_CMDS = (
    "sudo", "su", "ssh", "sshd", "passwd", "login", "curl", "wget",
    "systemctl", "service", "docker", "podman", "kubectl", "ps", "ss",
    "netstat", "lsof", "top", "ls", "find", "chmod", "chown", "crontab",
    "git", "python3",
)
HIGH_RISK_EXPOSED_PORTS = {
    2375: ("Docker Daemon unencrypted TCP", HIGH),
    2379: ("etcd client API", HIGH),
    6379: ("Redis", HIGH),
    11211: ("Memcached", HIGH),
    27017: ("MongoDB", HIGH),
    9200: ("Elasticsearch", MEDIUM),
    10250: ("Kubelet API", HIGH),
    3306: ("MySQL/MariaDB", LOW),
    5432: ("PostgreSQL", LOW),
    5900: ("VNC", MEDIUM),
    23: ("Telnet", HIGH),
}
MINING_POOL_PORTS = frozenset((3333, 4444, 5555, 7777, 14433, 14444, 45700))
OFFICIAL_INSTALL_DOMAINS = (
    "get.docker.com", "sh.rustup.rs", "astral.sh", "raw.githubusercontent.com/nvm-sh",
    "deb.nodesource.com", "get.k3s.io", "tailscale.com", "brew.sh", "install.determinate.systems",
)


def _is_hidden_path(path: str) -> bool:
    parts = [p for p in path.split("/") if p]
    return any(p.startswith(".") and p not in (".", "..") for p in parts)


def _is_risky_exec_path(path: str) -> bool:
    if not path:
        return False
    if any(path.startswith(pre) for pre in RISKY_EXEC_PREFIXES):
        return True
    if _is_hidden_path(path):
        # Allow standard developer toolchains under ~/.local, ~/.cargo, ~/.nvm, ~/.pyenv, ~/.rbenv, ~/.volta, ~/.asdf, ~/.mise, ~/.bun, ~/.deno, ~/.npm-global, ~/.vscode-server, ~/.cursor-server
        allowed_hidden = (
            "/.local/", "/.cargo/", "/.rustup/", "/.nvm/", "/.fnm/",
            "/.pyenv/", "/.rbenv/", "/.volta/", "/.asdf/", "/.mise/",
            "/.bun/", "/.deno/", "/.npm", "/.yarn/", "/.pnpm",
            "/.vscode-server/", "/.cursor-server/", "/.cache/uv/",
        )
        if not any(seg in path for seg in allowed_hidden):
            return True
    return False


# ===========================================================================
# Section 0: Baseline, Kernel Hardening, Firewall, SSH, Users, Sudoers, PAM
# ===========================================================================
def parse_os_release(text: str | None) -> dict:
    info: dict[str, str] = {}
    if not text:
        return info
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        info[k.strip()] = v.strip().strip('"').strip("'")
    return info


def detect_virtualization() -> dict:
    in_container = os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv")
    container_type = ""
    if os.path.exists("/.dockerenv"):
        container_type = "docker"
    elif os.path.exists("/run/.containerenv"):
        container_type = "podman"
    cgroup = safe_read_text("/proc/1/cgroup", max_bytes=16384, purpose="cgroup", allow_in_strict=True) or ""
    if not container_type:
        for marker in ("docker", "kubepods", "containerd", "lxc", "podman"):
            if marker in cgroup.lower():
                in_container = True
                container_type = marker
                break
    virt = ""
    if IS_LINUX and shutil.which("systemd-detect-virt"):
        rc, out, _ = run_cmd(["systemd-detect-virt"], timeout=3.0)
        if rc == 0 and out.strip() and out.strip() != "none":
            virt = out.strip()
    if not virt:
        dmi = safe_read_text("/sys/class/dmi/id/product_name", max_bytes=256, purpose="dmi", allow_in_strict=True)
        if dmi:
            virt = dmi.strip()
    return {
        "in_container": in_container,
        "container_type": container_type or ("none" if not in_container else "unknown"),
        "virtualization": virt or "unknown",
    }


def _read_sysctl_int(rel_path: str) -> int | None:
    raw = safe_read_text(f"/proc/sys/{rel_path}", max_bytes=64, purpose="sysctl", allow_in_strict=True)
    if raw is None:
        return None
    try:
        return int(raw.strip().split()[0])
    except (ValueError, IndexError):
        return None


def check_mac_and_firewall() -> dict:
    # SELinux
    selinux = "not installed"
    enf = safe_read_text("/sys/fs/selinux/enforce", max_bytes=16, purpose="selinux", allow_in_strict=True)
    if enf is not None:
        selinux = "enforcing" if enf.strip() == "1" else "permissive"
    elif IS_LINUX and shutil.which("getenforce"):
        rc, out, _ = run_cmd(["getenforce"], timeout=3.0)
        if rc == 0 and out.strip():
            selinux = out.strip().lower()

    # AppArmor
    apparmor = "not installed"
    aa = safe_read_text("/sys/module/apparmor/parameters/enabled", max_bytes=16, purpose="apparmor", allow_in_strict=True)
    if aa is not None:
        apparmor = "enabled" if aa.strip().upper() == "Y" else "disabled"

    # Firewall (strictly read-only summary)
    firewall = "unknown"
    if IS_LINUX:
        if shutil.which("ufw"):
            rc, out, _ = run_cmd(["ufw", "status"], timeout=3.0)
            if rc == 0:
                first = out.strip().splitlines()[0] if out.strip() else ""
                firewall = f"ufw ({first.lower()})"
            elif UID != 0:
                firewall = "ufw (requires root to query)"
        elif shutil.which("firewall-cmd"):
            rc, out, _ = run_cmd(["firewall-cmd", "--state"], timeout=3.0)
            if rc == 0:
                firewall = f"firewalld ({out.strip().lower()})"
        elif shutil.which("nft") and UID == 0:
            rc, out, _ = run_cmd(["nft", "list", "tables"], timeout=3.0)
            if rc == 0:
                tables = [ln.strip() for ln in out.splitlines() if ln.strip()]
                firewall = f"nftables ({len(tables)} tables)" if tables else "nftables (no tables)"
        elif shutil.which("iptables") and UID == 0:
            rc, out, _ = run_cmd(["iptables", "-S"], timeout=3.0)
            if rc == 0:
                rules = [ln for ln in out.splitlines() if ln.startswith("-A ")]
                firewall = f"iptables ({len(rules)} rules)"
        elif UID != 0:
            firewall = "unknown (non-root)"

    return {
        "selinux": selinux,
        "apparmor": apparmor,
        "firewall": firewall,
    }


def parse_sshd_config_text(text: str, path: str, findings: list, summary: dict) -> None:
    """Parse sshd_config directives and append security findings."""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        val_l = val.lower()
        if key == "permitrootlogin":
            summary["permit_root_login"] = val_l
            if val_l == "yes":
                findings.append(make_finding(
                    MEDIUM, "ssh", "sshd_permit_root_login",
                    "SSH allows direct root login with passwords (PermitRootLogin yes)",
                    path=path, detail=f"{key} {val}",
                ))
        elif key == "passwordauthentication":
            summary["password_auth"] = val_l
            if val_l == "yes":
                findings.append(make_finding(
                    LOW, "ssh", "sshd_password_auth_enabled",
                    "SSH password authentication is enabled (PasswordAuthentication yes)",
                    path=path, detail=f"{key} {val}",
                ))
        elif key == "permitemptypasswords" and val_l == "yes":
            summary["permit_empty_passwords"] = "yes"
            findings.append(make_finding(
                HIGH, "ssh", "sshd_permit_empty_passwords",
                "SSH allows empty passwords (PermitEmptyPasswords yes)",
                path=path, detail=f"{key} {val}",
            ))
        elif key == "authorizedkeyscommand":
            summary["authorized_keys_command"] = val
            if val_l != "none":
                cmd_bin = val.split()[0]
                sev = HIGH if _is_risky_exec_path(cmd_bin) else MEDIUM
                findings.append(make_finding(
                    sev, "ssh", "sshd_authorized_keys_command",
                    "Custom SSH AuthorizedKeysCommand configured",
                    path=path, detail=f"AuthorizedKeysCommand {val}",
                ))
        elif key == "authorizedkeysfile":
            summary["authorized_keys_file"] = val
            if any(p in val for p in ("/tmp", "/dev/shm", "/var/tmp")):
                findings.append(make_finding(
                    HIGH, "ssh", "sshd_authorized_keys_file_risky",
                    "SSH AuthorizedKeysFile points to volatile/temp directory",
                    path=path, detail=f"{key} {val}",
                ))
        elif key == "subsystem":
            if any(p in val for p in ("/tmp", "/dev/shm", "/var/tmp")) or SUSPICIOUS_CMD_RE.search(val):
                findings.append(make_finding(
                    HIGH, "ssh", "sshd_subsystem_tampered",
                    "Suspicious SSH Subsystem directive",
                    path=path, detail=f"{key} {val}",
                ))
        elif key == "gatewayports" and val_l in ("yes", "clientspecified"):
            findings.append(make_finding(
                LOW, "ssh", "sshd_gateway_ports",
                "SSH GatewayPorts allows remote port forwarding on non-loopback interfaces",
                path=path, detail=f"{key} {val}",
            ))
        elif key == "port":
            summary.setdefault("ports", []).append(val)


def parse_sshd_effective_config(text: str) -> dict:
    """Extract allowlisted effective directives from `sshd -T` output."""
    allowed = {
        "permitrootlogin",
        "passwordauthentication",
        "permitemptypasswords",
        "kbdinteractiveauthentication",
        "authorizedkeyscommand",
        "authorizedkeysfile",
        "gatewayports",
    }
    effective: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key in allowed:
            effective[key] = val.lower()
    return effective


def reconcile_sshd_findings(static_findings: list, effective: dict, summary: dict, findings: list) -> None:
    """Reconcile static sshd_config findings against effective `sshd -T` settings."""
    if not effective:
        findings.extend(static_findings)
        return
    mapping = {
        "permitrootlogin": "permit_root_login",
        "passwordauthentication": "password_auth",
        "permitemptypasswords": "permit_empty_passwords",
    }
    for eff_key, sum_key in mapping.items():
        if eff_key in effective:
            summary[sum_key] = effective[eff_key]
    summary["effective_source"] = "sshd -T"

    override_checks = {
        "sshd_permit_root_login": ("permitrootlogin", "yes"),
        "sshd_password_auth_enabled": ("passwordauthentication", "yes"),
        "sshd_permit_empty_passwords": ("permitemptypasswords", "yes"),
    }
    active_codes = set()
    for f in static_findings:
        code = f.get("code", "")
        if code in override_checks:
            eff_key, risky_val = override_checks[code]
            eff_val = effective.get(eff_key)
            if eff_val is not None and eff_val != risky_val:
                findings.append(make_finding(
                    INFO, "ssh", "sshd_directive_overridden",
                    f"Static sshd directive overridden by effective config ({eff_key} {eff_val})",
                    path=f.get("path", ""),
                    detail=f"overridden by sshd -T ({eff_key} {eff_val}); raw: {f.get('detail', '')}",
                ))
                continue
        active_codes.add(code)
        findings.append(f)

    if effective.get("permitrootlogin") == "yes" and "sshd_permit_root_login" not in active_codes:
        findings.append(make_finding(
            MEDIUM, "ssh", "sshd_permit_root_login",
            "SSH allows direct root login with passwords (PermitRootLogin yes)",
            path="/etc/ssh/sshd_config", detail="effective sshd -T: permitrootlogin yes",
        ))
    if effective.get("passwordauthentication") == "yes" and "sshd_password_auth_enabled" not in active_codes:
        findings.append(make_finding(
            LOW, "ssh", "sshd_password_auth_enabled",
            "SSH password authentication is enabled (PasswordAuthentication yes)",
            path="/etc/ssh/sshd_config", detail="effective sshd -T: passwordauthentication yes",
        ))
    if effective.get("permitemptypasswords") == "yes" and "sshd_permit_empty_passwords" not in active_codes:
        findings.append(make_finding(
            HIGH, "ssh", "sshd_permit_empty_passwords",
            "SSH allows empty passwords (PermitEmptyPasswords yes)",
            path="/etc/ssh/sshd_config", detail="effective sshd -T: permitemptypasswords yes",
        ))


def scan_sshd_config(findings: list) -> dict:
    summary: dict[str, Any] = {}
    static_findings: list = []
    paths = [Path("/etc/ssh/sshd_config")]
    conf_d = Path("/etc/ssh/sshd_config.d")
    if conf_d.is_dir():
        try:
            paths.extend(sorted(conf_d.glob("*.conf")))
        except OSError:
            pass
    for p in paths:
        if not p.exists():
            continue
        meta = file_meta(p)
        if meta and (meta["world_writable"] or meta["group_writable"]):
            findings.append(make_finding(
                HIGH, "ssh", "sshd_config_writable",
                "SSH daemon configuration is group/world-writable",
                path=str(p), detail=f"mode={meta['mode']} uid={meta['uid']}", ts=meta["mtime"],
            ))
        text = safe_read_text(p, purpose="sshd_config")
        if text:
            parse_sshd_config_text(text, str(p), static_findings, summary)

    effective: dict[str, str] = {}
    if not STRICT_PRIVACY and IS_LINUX and UID == 0 and shutil.which("sshd"):
        rc, out, _ = run_cmd(["sshd", "-T"], timeout=3.0)
        if rc == 0 and out:
            effective = parse_sshd_effective_config(out)
    reconcile_sshd_findings(static_findings, effective, summary, findings)
    return summary


def parse_authorized_keys_text(text: str, path: str, meta: dict | None, findings: list, recent_cutoff: float) -> list:
    """Safely parse SSH authorized_keys (public key metadata & options ONLY; never private keys)."""
    entries = []
    if "-----BEGIN" in text or "PRIVATE KEY" in text:
        findings.append(make_finding(
            HIGH, "ssh", "authorized_keys_contains_private_key",
            "Private key header detected inside authorized_keys (aborted read)",
            path=path, detail="File contains PEM/private-key header; refusing to parse content.",
            ts=meta["mtime"] if meta else None,
        ))
        return entries
    key_types = ("ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss")
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Split optional prefix options from key type
        matched_type = ""
        options = ""
        rest = ""
        for kt in key_types:
            pos = line.find(kt + " ")
            if pos == 0:
                matched_type = kt
                rest = line[len(kt) + 1:].strip()
                break
            if pos > 0 and line[pos - 1] in (" ", "\t"):
                options = line[:pos].strip()
                matched_type = kt
                rest = line[pos + len(kt) + 1:].strip()
                break
        if not matched_type:
            continue
        parts = rest.split(None, 1)
        key_b64 = parts[0] if parts else ""
        comment = parts[1].strip() if len(parts) > 1 else ""
        fp = hashlib.sha256(key_b64.encode("ascii", errors="ignore")).hexdigest()[:16] if key_b64 else ""
        entry = {
            "line": idx,
            "type": matched_type,
            "fp16": fp,
            "comment": redact(comment, 80),
            "has_options": bool(options),
        }
        entries.append(entry)
        if options:
            opt_l = options.lower()
            if "command=" in opt_l:
                sev = HIGH if SUSPICIOUS_CMD_RE.search(options) else MEDIUM
                findings.append(make_finding(
                    sev, "ssh", "ssh_authorized_key_forced_command",
                    "SSH authorized_keys entry has a forced command= option",
                    path=path,
                    detail=f"line {idx} ({matched_type} fp:{fp} {redact(comment, 40)}): {redact(options, 160)}",
                    ts=meta["mtime"] if meta else None,
                ))
            elif "environment=" in opt_l:
                findings.append(make_finding(
                    MEDIUM, "ssh", "ssh_authorized_key_environment",
                    "SSH authorized_keys entry injects environment=",
                    path=path,
                    detail=f"line {idx} ({matched_type} fp:{fp})",
                    ts=meta["mtime"] if meta else None,
                ))
        if matched_type == "ssh-dss":
            findings.append(make_finding(
                LOW, "ssh", "ssh_authorized_key_weak_dsa",
                "Legacy ssh-dss key present in authorized_keys",
                path=path, detail=f"line {idx} fp:{fp}",
            ))
    if meta and meta["mtime"] >= recent_cutoff and entries:
        findings.append(make_finding(
            LOW, "ssh", "ssh_authorized_keys_recent",
            "SSH authorized_keys was modified recently",
            path=path, detail=f"{len(entries)} public key(s), mtime={meta['mtime_str']}",
            ts=meta["mtime"],
        ))
    return entries


def scan_authorized_keys(findings: list, recent_cutoff: float) -> list:
    """Audit ~/.ssh/authorized_keys (and /root + /home/* when readable)."""
    candidates: list[Path] = []
    seen = set()
    homes = [HOME]
    if UID == 0:
        homes.append(Path("/root"))
        home_root = Path("/home")
        if home_root.is_dir():
            try:
                for entry in home_root.iterdir():
                    if entry.is_dir():
                        homes.append(entry)
            except OSError:
                pass
    for h in homes:
        for name in ("authorized_keys", "authorized_keys2"):
            p = h / ".ssh" / name
            rp = str(p)
            if rp in seen:
                continue
            seen.add(rp)
            if p.exists() or p.is_symlink():
                candidates.append(p)

    all_keys = []
    for p in candidates:
        meta = file_meta(p)
        if not meta:
            continue
        if meta["world_writable"] or meta["group_writable"]:
            findings.append(make_finding(
                HIGH, "ssh", "ssh_authorized_keys_writable",
                "SSH authorized_keys is group/world-writable",
                path=str(p), detail=f"mode={meta['mode']} uid={meta['uid']}", ts=meta["mtime"],
            ))
        if meta["is_link"] and is_sensitive_path(p):
            findings.append(make_finding(
                HIGH, "ssh", "ssh_authorized_keys_symlink_sensitive",
                "SSH authorized_keys symlinks to a sensitive path",
                path=str(p), detail=f"-> {meta['link_target']}", ts=meta["mtime"],
            ))
            continue
        text = safe_read_text(p, purpose="ssh authorized_keys")
        if text:
            entries = parse_authorized_keys_text(text, str(p), meta, findings, recent_cutoff)
            for e in entries:
                all_keys.append(f"{p}:{e['type']}:{e['fp16']}")
    return all_keys


def parse_etc_passwd(text: str, findings: list) -> dict:
    """Audit /etc/passwd for rogue UID-0 accounts and suspicious login shells."""
    uid0_users = []
    shell_users = []
    nologin_shells = {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", ""}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, _pw, uid_s, _gid, _gecos, home_dir, shell = parts[:7]
        try:
            uid_n = int(uid_s)
        except ValueError:
            continue
        if uid_n == 0:
            uid0_users.append(user)
            if user != "root":
                findings.append(make_finding(
                    HIGH, "auth", "passwd_extra_uid0",
                    f"Non-root account '{user}' has UID 0 (root equivalent)",
                    path="/etc/passwd", detail=f"user={user} uid=0 home={home_dir} shell={shell}",
                ))
        if shell not in nologin_shells:
            shell_users.append(f"{user}:{uid_n}:{shell}")
            if 0 < uid_n < 1000 and user not in ("sync", "shutdown", "halt", "postgres", "git"):
                findings.append(make_finding(
                    MEDIUM, "auth", "passwd_system_user_login_shell",
                    f"Low-UID system account '{user}' (uid={uid_n}) has an interactive login shell",
                    path="/etc/passwd", detail=f"home={home_dir} shell={shell}",
                ))
            if any(home_dir.startswith(pre) for pre in ("/tmp", "/dev/shm", "/var/tmp")):
                findings.append(make_finding(
                    HIGH, "auth", "passwd_temp_home",
                    f"Account '{user}' has a volatile/temp home directory",
                    path="/etc/passwd", detail=f"uid={uid_n} home={home_dir} shell={shell}",
                ))
    return {"uid0_users": uid0_users, "shell_users": shell_users}


def scan_sudoers_and_pam(findings: list) -> None:
    # Sudoers
    sudo_paths = [Path("/etc/sudoers")]
    sudo_d = Path("/etc/sudoers.d")
    if sudo_d.is_dir():
        try:
            sudo_paths.extend(sorted(p for p in sudo_d.iterdir() if p.is_file() and not p.name.endswith("~")))
        except OSError:
            pass
    for p in sudo_paths:
        if not p.exists():
            continue
        meta = file_meta(p)
        if meta and (meta["world_writable"] or meta["group_writable"]):
            findings.append(make_finding(
                HIGH, "auth", "sudoers_writable",
                "Sudoers file is group/world-writable",
                path=str(p), detail=f"mode={meta['mode']} uid={meta['uid']}", ts=meta["mtime"],
            ))
        text = safe_read_text(p, purpose="sudoers")
        if not text:
            continue
        for idx, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.search(r"\bNOPASSWD\s*:\s*ALL\b", line):
                # Cloud images commonly ship cloud-init-users with NOPASSWD:ALL -> LOW if cloud-init, else MEDIUM
                sev = LOW if "cloud-init" in p.name or "90-cloud-init" in p.name else MEDIUM
                findings.append(make_finding(
                    sev, "auth", "sudoers_nopasswd_all",
                    "Sudoers grants passwordless full root (NOPASSWD: ALL)",
                    path=str(p), detail=f"line {idx}: {redact(line, 140)}",
                ))
            elif SUSPICIOUS_CMD_RE.search(line):
                findings.append(make_finding(
                    HIGH, "auth", "sudoers_suspicious_rule",
                    "Suspicious command pattern in sudoers",
                    path=str(p), detail=f"line {idx}: {redact(line, 160)}",
                ))

    # PAM modules (/etc/pam.d/*)
    pam_d = Path("/etc/pam.d")
    if pam_d.is_dir():
        try:
            pam_files = sorted(p for p in pam_d.iterdir() if p.is_file())
        except OSError:
            pam_files = []
        for p in pam_files:
            meta = file_meta(p)
            if meta and (meta["world_writable"] or meta["group_writable"]):
                findings.append(make_finding(
                    HIGH, "auth", "pam_config_writable",
                    "PAM configuration file is group/world-writable",
                    path=str(p), detail=f"mode={meta['mode']}", ts=meta["mtime"],
                ))
            text = safe_read_text(p, purpose="pam config")
            if not text:
                continue
            for idx, raw in enumerate(text.splitlines(), 1):
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if "pam_exec.so" in line:
                    sev = HIGH if SUSPICIOUS_CMD_RE.search(line) else MEDIUM
                    findings.append(make_finding(
                        sev, "auth", "pam_exec_hook",
                        "PAM configuration uses pam_exec.so (executes command on auth)",
                        path=str(p), detail=f"line {idx}: {redact(line, 160)}",
                    ))
                m = re.search(r"(/[^\s]+\.so)\b", line)
                if m:
                    so_path = m.group(1)
                    if not so_path.startswith(("/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/")):
                        findings.append(make_finding(
                            HIGH, "auth", "pam_nonstandard_module",
                            "PAM loads shared module from non-standard path",
                            path=str(p), detail=f"line {idx}: {so_path}",
                        ))


HIGH_VALUE_HOSTS = (
    "github.com", "api.github.com", "pypi.org", "registry.npmjs.org",
    "security.ubuntu.com", "archive.ubuntu.com", "deb.debian.org",
    "mirrors.fedoraproject.org", "registry-1.docker.io", "docker.io",
    "virustotal.com", "aws.amazon.com", "googleapis.com",
)


def scan_etc_hosts(findings: list) -> None:
    text = safe_read_text("/etc/hosts", max_bytes=128 * 1024, purpose="/etc/hosts", allow_in_strict=True)
    if not text:
        return
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip, hosts = parts[0], [h.lower() for h in parts[1:]]
        for h in hosts:
            if any(h == d or h.endswith("." + d) for d in HIGH_VALUE_HOSTS):
                sev = HIGH if ip not in ("127.0.0.1", "::1", "0.0.0.0") else MEDIUM
                findings.append(make_finding(
                    sev, "network", "hosts_domain_override",
                    f"/etc/hosts overrides high-value domain '{h}' -> {ip}",
                    path="/etc/hosts", detail=f"line {idx}: {ip} {h}",
                ))


def scan_baseline(findings: list, recent_cutoff: float) -> tuple:
    os_rel = parse_os_release(safe_read_text("/etc/os-release", max_bytes=8192, purpose="os-release", allow_in_strict=True))
    virt = detect_virtualization()
    mac_fw = check_mac_and_firewall()

    aslr = _read_sysctl_int("kernel/randomize_va_space")
    kptr = _read_sysctl_int("kernel/kptr_restrict")
    dmesg = _read_sysctl_int("kernel/dmesg_restrict")
    ptrace = _read_sysctl_int("kernel/yama/ptrace_scope")
    ip_fwd = _read_sysctl_int("net/ipv4/ip_forward")
    tainted = _read_sysctl_int("kernel/tainted")

    if aslr is not None and aslr == 0:
        findings.append(make_finding(
            MEDIUM, "baseline", "kernel_aslr_disabled",
            "Kernel ASLR is disabled (kernel.randomize_va_space=0)",
            path="/proc/sys/kernel/randomize_va_space", detail="aslr=0",
        ))

    sshd_summary = scan_sshd_config(findings)
    auth_keys = scan_authorized_keys(findings, recent_cutoff)

    passwd_text = safe_read_text("/etc/passwd", max_bytes=512 * 1024, purpose="/etc/passwd", allow_in_strict=True) or ""
    passwd_info = parse_etc_passwd(passwd_text, findings)
    passwd_meta = file_meta("/etc/passwd")
    if passwd_meta and passwd_meta["mtime"] >= recent_cutoff:
        findings.append(make_finding(
            LOW, "auth", "etc_passwd_recent",
            "/etc/passwd was modified recently",
            path="/etc/passwd", detail=f"mtime={passwd_meta['mtime_str']}", ts=passwd_meta["mtime"],
        ))

    scan_sudoers_and_pam(findings)
    scan_etc_hosts(findings)

    baseline = {
        "distro": os_rel.get("PRETTY_NAME") or platform.platform(),
        "distro_id": os_rel.get("ID", ""),
        "distro_version_id": os_rel.get("VERSION_ID", ""),
        "distro_codename": os_rel.get("VERSION_CODENAME", ""),
        "os_release": os_rel,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "in_container": virt["in_container"],
        "container_type": virt["container_type"],
        "virtualization": virt["virtualization"],
        "selinux": mac_fw["selinux"],
        "apparmor": mac_fw["apparmor"],
        "firewall": mac_fw["firewall"],
        "aslr": aslr,
        "kptr_restrict": kptr,
        "dmesg_restrict": dmesg,
        "ptrace_scope": ptrace,
        "ip_forward": ip_fwd,
        "kernel_tainted": tainted,
        "sshd": sshd_summary,
        "uid0_users": passwd_info["uid0_users"],
        "shell_users_count": len(passwd_info["shell_users"]),
        "authorized_keys_count": len(auth_keys),
    }
    return baseline, passwd_info, auth_keys


# ===========================================================================
# Section 1: Persistence (ld.so.preload, systemd, cron, init, udev, motd, rc, PATH)
# ===========================================================================
def scan_ld_preload(findings: list) -> list:
    preload_entries = []
    p = Path("/etc/ld.so.preload")
    if p.exists():
        meta = file_meta(p)
        text = safe_read_text(p, max_bytes=32768, purpose="/etc/ld.so.preload", allow_in_strict=True)
        if text:
            for raw in text.splitlines():
                lib = raw.split("#", 1)[0].strip()
                if not lib:
                    continue
                preload_entries.append(lib)
                owner = check_package_owner(lib) if os.path.isabs(lib) else ""
                sev = HIGH
                detail = f"lib={lib} pkg={owner or 'UNOWNED'}"
                findings.append(make_finding(
                    sev, "persistence", "ld_so_preload_entry",
                    f"Global shared library preloaded via /etc/ld.so.preload: {lib}",
                    path="/etc/ld.so.preload", detail=detail,
                    ts=meta["mtime"] if meta else None,
                ))
    # /etc/ld.so.conf.d/*.conf pointing to temp/writable/hidden paths
    conf_d = Path("/etc/ld.so.conf.d")
    if conf_d.is_dir():
        try:
            files = sorted(conf_d.glob("*.conf"))
        except OSError:
            files = []
        for f in files:
            text = safe_read_text(f, max_bytes=32768, purpose="ld.so.conf.d", allow_in_strict=True) or ""
            for raw in text.splitlines():
                d = raw.split("#", 1)[0].strip()
                if not d or d.startswith("include "):
                    continue
                if _is_risky_exec_path(d) or (os.path.isdir(d) and (file_meta(d) or {}).get("world_writable")):
                    findings.append(make_finding(
                        HIGH, "persistence", "ld_so_conf_risky_dir",
                        f"Dynamic linker search path includes risky/writable directory: {d}",
                        path=str(f), detail=d,
                    ))
    return preload_entries


def _extract_exec_binary(exec_val: str) -> tuple:
    """Parse systemd ExecStart value, stripping leading prefixes (-, +, !, @, :)."""
    s = exec_val.strip()
    while s and s[0] in ("-", "+", "!", "@", ":"):
        s = s[1:].lstrip()
    try:
        tokens = shlex.split(s)
    except ValueError:
        tokens = s.split()
    return (tokens[0] if tokens else ""), tokens


def parse_systemd_unit(text: str, path: str, meta: dict | None, findings: list, recent_cutoff: float) -> dict:
    """Parse a systemd .service or .timer unit safely (Environment= KEY NAMES ONLY)."""
    exec_lines = []
    env_keys = []
    env_files = []
    user = ""
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key_s = key.strip()
        val_s = val.strip()
        if key_s in ("ExecStart", "ExecStartPre", "ExecStartPost", "ExecReload", "ExecStop"):
            exec_lines.append((idx, key_s, val_s))
        elif key_s == "Environment":
            # Extract ONLY variable names, NEVER secret values!
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=", val_s):
                ek = m.group(1)
                env_keys.append(ek)
                if ek in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"):
                    findings.append(make_finding(
                        HIGH, "persistence", "systemd_ld_injection",
                        f"systemd unit injects {ek}",
                        path=path, detail=f"line {idx}: {key_s} sets {ek}",
                        ts=meta["mtime"] if meta else None,
                    ))
        elif key_s == "EnvironmentFile":
            env_files.append(val_s.lstrip("-"))
        elif key_s == "User":
            user = val_s

    for idx, key_s, val_s in exec_lines:
        binary, tokens = _extract_exec_binary(val_s)
        if SUSPICIOUS_CMD_RE.search(val_s):
            sev = HIGH if (MINER_ONLY_RE.search(val_s) or REVERSE_SHELL_RE.search(val_s) or _is_risky_exec_path(binary)) else MEDIUM
            findings.append(make_finding(
                sev, "persistence", "systemd_suspicious_exec",
                f"Suspicious {key_s} command in systemd unit",
                path=path, detail=f"line {idx}: {key_s}={redact(val_s, 180)}",
                ts=meta["mtime"] if meta else None,
            ))
        elif _is_risky_exec_path(binary):
            findings.append(make_finding(
                HIGH, "persistence", "systemd_risky_binary_path",
                f"systemd unit executes binary from temp/hidden/webroot path: {binary}",
                path=path, detail=f"line {idx}: {redact(val_s, 180)}",
                ts=meta["mtime"] if meta else None,
            ))
        # Check if ExecStart runs a script via interpreter and inspect script text
        if os.path.basename(binary) in ("sh", "bash", "dash", "zsh", "python", "python3", "perl", "ruby", "php", "node"):
            for tok in tokens[1:]:
                if tok.startswith("-"):
                    continue
                if tok.startswith("/") and os.path.isfile(tok):
                    if _is_risky_exec_path(tok):
                        findings.append(make_finding(
                            HIGH, "persistence", "systemd_risky_script",
                            f"systemd unit runs interpreter script from risky path: {tok}",
                            path=path, detail=f"{binary} {tok}",
                            ts=meta["mtime"] if meta else None,
                        ))
                    stext = safe_read_text(tok, max_bytes=65536, purpose="systemd target script")
                    if stext and SUSPICIOUS_CMD_RE.search(stext):
                        findings.append(make_finding(
                            HIGH, "persistence", "systemd_script_suspicious_content",
                            f"Script executed by systemd unit contains suspicious payload",
                            path=tok, detail=f"invoked by {path}",
                            ts=meta["mtime"] if meta else None,
                        ))
                break
        # Check target binary permissions if unit runs as root (default or User=root)
        if binary.startswith("/") and os.path.exists(binary) and (not user or user == "root"):
            bmeta = file_meta(binary)
            if bmeta:
                eff_uid = bmeta["target_uid"] if (bmeta["is_link"] and bmeta["target_uid"] is not None) else bmeta["uid"]
                if bmeta["world_writable"] or (eff_uid != 0 and path.startswith("/etc/systemd/system")):
                    findings.append(make_finding(
                        HIGH, "persistence", "systemd_root_writable_target",
                        f"Root systemd unit executes non-root or world-writable binary: {binary}",
                        path=path, detail=f"target={binary} mode={bmeta['mode']} uid={eff_uid}",
                        ts=meta["mtime"] if meta else None,
                    ))

    return {"path": path, "user": user, "exec_count": len(exec_lines), "env_keys": env_keys}


def scan_systemd(findings: list, recent_cutoff: float, recent_items: list) -> list:
    unit_dirs = [
        Path("/etc/systemd/system"),
        Path("/usr/local/lib/systemd/system"),
        Path("/run/systemd/system"),
        Path("/etc/systemd/user"),
        HOME / ".config/systemd/user",
    ]
    gen_dirs = [
        Path("/etc/systemd/system-generators"),
        Path("/usr/local/lib/systemd/system-generators"),
        Path("/run/systemd/system-generators"),
    ]
    discovered_units = []
    for d in unit_dirs:
        if not d.is_dir():
            continue
        try:
            entries = list(d.iterdir())
        except OSError:
            continue
        for p in entries:
            name = p.name
            if not (name.endswith(".service") or name.endswith(".timer")):
                continue
            meta = file_meta(p)
            if not meta:
                continue
            # Skip symlinks pointing to /dev/null (masked) or standard /lib/systemd/system/
            if meta["is_link"]:
                target = meta["link_target"]
                if target == "/dev/null":
                    continue
                if target.startswith(("/lib/systemd/system/", "/usr/lib/systemd/system/")):
                    continue
            discovered_units.append(str(p))
            if name.startswith("."):
                findings.append(make_finding(
                    HIGH, "persistence", "systemd_hidden_unit",
                    f"Hidden systemd unit file: {name}",
                    path=str(p), detail=f"mtime={meta['mtime_str']}", ts=meta["mtime"],
                ))
            if str(d).startswith("/etc/systemd") and (meta["world_writable"] or meta["group_writable"]):
                findings.append(make_finding(
                    HIGH, "persistence", "systemd_unit_writable",
                    "System-level systemd unit is group/world-writable",
                    path=str(p), detail=f"mode={meta['mode']} uid={meta['uid']}", ts=meta["mtime"],
                ))
            if meta["mtime"] >= recent_cutoff:
                recent_items.append({"kind": "systemd_unit", "path": str(p), "ts": meta["mtime"], "ts_str": meta["mtime_str"]})
            text = safe_read_text(p, max_bytes=65536, purpose="systemd unit")
            if text:
                parse_systemd_unit(text, str(p), meta, findings, recent_cutoff)

    # Check systemd generators (stealthy persistence)
    for gd in gen_dirs:
        if not gd.is_dir():
            continue
        try:
            for p in gd.iterdir():
                meta = file_meta(p)
                if not meta or meta["is_dir"]:
                    continue
                owner = check_package_owner(str(p))
                if not owner:
                    findings.append(make_finding(
                        HIGH, "persistence", "systemd_unowned_generator",
                        f"Unpackaged custom systemd generator: {p.name}",
                        path=str(p), detail=f"mode={meta['mode']} mtime={meta['mtime_str']}", ts=meta["mtime"],
                    ))
        except OSError:
            pass

    return sorted(discovered_units)


def parse_cron_text(text: str, path: str, meta: dict | None, findings: list) -> int:
    count = 0
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line):
            if line.startswith(("LD_PRELOAD=", "LD_LIBRARY_PATH=")):
                findings.append(make_finding(
                    HIGH, "persistence", "cron_ld_injection",
                    "Cron file sets LD_PRELOAD/LD_LIBRARY_PATH",
                    path=path, detail=f"line {idx}: {redact(line, 120)}",
                    ts=meta["mtime"] if meta else None,
                ))
            continue
        count += 1
        if SUSPICIOUS_CMD_RE.search(line):
            sev = HIGH if (MINER_ONLY_RE.search(line) or REVERSE_SHELL_RE.search(line) or "| sh" in line or "| bash" in line or "/dev/shm" in line or "/tmp/" in line) else MEDIUM
            findings.append(make_finding(
                sev, "persistence", "cron_suspicious_entry",
                "Suspicious command in cron job",
                path=path, detail=f"line {idx}: {redact(line, 180)}",
                ts=meta["mtime"] if meta else None,
            ))
    return count


def scan_cron(findings: list, recent_cutoff: float, recent_items: list) -> list:
    cron_files: list[Path] = []
    if Path("/etc/crontab").exists():
        cron_files.append(Path("/etc/crontab"))
    for d in (
        Path("/etc/cron.d"), Path("/etc/cron.hourly"), Path("/etc/cron.daily"),
        Path("/etc/cron.weekly"), Path("/etc/cron.monthly"),
        Path("/var/spool/cron/crontabs"), Path("/var/spool/cron"),
    ):
        if not d.is_dir():
            continue
        try:
            for p in sorted(d.iterdir()):
                if p.is_file() and not p.name.startswith(".placeholder"):
                    cron_files.append(p)
        except OSError:
            pass

    found_paths = []
    for p in cron_files:
        meta = file_meta(p)
        if not meta:
            continue
        found_paths.append(str(p))
        if meta["world_writable"]:
            findings.append(make_finding(
                HIGH, "persistence", "cron_world_writable",
                "Cron file/script is world-writable",
                path=str(p), detail=f"mode={meta['mode']} uid={meta['uid']}", ts=meta["mtime"],
            ))
        if meta["mtime"] >= recent_cutoff:
            recent_items.append({"kind": "cron", "path": str(p), "ts": meta["mtime"], "ts_str": meta["mtime_str"]})
        text = safe_read_text(p, max_bytes=65536, purpose="cron")
        if text:
            parse_cron_text(text, str(p), meta, findings)

    # Current user crontab via CLI (when non-root cannot read /var/spool/cron/crontabs)
    if not STRICT_PRIVACY and shutil.which("crontab"):
        cmd = ["crontab", "-l"]
        if UID == 0 and TARGET_USER != "root":
            cmd = ["crontab", "-u", TARGET_USER, "-l"]
        rc, out, _ = run_cmd(cmd, timeout=4.0)
        if rc == 0 and out.strip():
            parse_cron_text(out, f"crontab:{TARGET_USER}", None, findings)
    elif STRICT_PRIVACY:
        _record_skipped_tier2("user crontab")

    return sorted(set(found_paths))


def scan_init_udev_motd(findings: list, recent_cutoff: float, recent_items: list) -> None:
    # /etc/rc.local
    for rc_path in (Path("/etc/rc.local"), Path("/etc/rc.d/rc.local")):
        if rc_path.is_file():
            meta = file_meta(rc_path)
            if meta and meta["world_writable"]:
                findings.append(make_finding(
                    HIGH, "persistence", "rc_local_writable",
                    f"{rc_path} is world-writable", path=str(rc_path), detail=f"mode={meta['mode']}",
                ))
            text = safe_read_text(rc_path, max_bytes=65536, purpose="rc.local")
            if text and SUSPICIOUS_CMD_RE.search(text):
                findings.append(make_finding(
                    HIGH, "persistence", "rc_local_suspicious",
                    f"Suspicious command in {rc_path}",
                    path=str(rc_path), detail=redact(text, 180),
                    ts=meta["mtime"] if meta else None,
                ))

    # /etc/udev/rules.d/* (RUN+= persistence)
    udev_dir = Path("/etc/udev/rules.d")
    if udev_dir.is_dir():
        try:
            for p in sorted(udev_dir.glob("*.rules")):
                meta = file_meta(p)
                text = safe_read_text(p, max_bytes=65536, purpose="udev rules")
                if not text:
                    continue
                for idx, raw in enumerate(text.splitlines(), 1):
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "RUN+=" in line or "RUN=" in line:
                        if SUSPICIOUS_CMD_RE.search(line) or any(pre in line for pre in RISKY_EXEC_PREFIXES):
                            findings.append(make_finding(
                                HIGH, "persistence", "udev_suspicious_run",
                                "udev rule executes suspicious command/path via RUN+=",
                                path=str(p), detail=f"line {idx}: {redact(line, 180)}",
                                ts=meta["mtime"] if meta else None,
                            ))
        except OSError:
            pass

    # /etc/update-motd.d/* & /etc/network/if-up.d/* & /etc/NetworkManager/dispatcher.d/*
    for hook_dir, label in (
        (Path("/etc/update-motd.d"), "update-motd.d"),
        (Path("/etc/network/if-up.d"), "network if-up.d"),
        (Path("/etc/NetworkManager/dispatcher.d"), "NetworkManager dispatcher"),
    ):
        if not hook_dir.is_dir():
            continue
        try:
            for p in sorted(hook_dir.iterdir()):
                if not p.is_file():
                    continue
                meta = file_meta(p)
                if meta and meta["world_writable"]:
                    findings.append(make_finding(
                        HIGH, "persistence", "hook_world_writable",
                        f"World-writable hook in {label}: {p.name}",
                        path=str(p), detail=f"mode={meta['mode']}", ts=meta["mtime"],
                    ))
                text = safe_read_text(p, max_bytes=65536, purpose=label)
                if text and SUSPICIOUS_CMD_RE.search(text):
                    findings.append(make_finding(
                        HIGH, "persistence", "hook_suspicious_payload",
                        f"Suspicious payload in {label} script: {p.name}",
                        path=str(p), detail=redact(text, 180),
                        ts=meta["mtime"] if meta else None,
                    ))
        except OSError:
            pass


SOURCE_RE = re.compile(r"(?:^|[;&|]\s*)(?:\.|source)\s+(['\"]?)([^'\"\s;&|]+)\1")
STANDARD_SHELL_DOTFILES = frozenset((
    ".bashrc", ".bash_profile", ".bash_login", ".bash_aliases", ".bash_functions",
    ".bash_logout", ".profile", ".zshrc", ".zshenv", ".zprofile", ".zlogin",
    ".zaliases", ".cshrc", ".tcshrc", ".kshrc", ".bash_completion",
))


def _is_standard_sourced_dotfile(target: str, source_file: str) -> bool:
    """Allow stock shell dotfiles sourced directly inside the same/home dir unless symlinked to a risky path."""
    norm_t = os.path.normpath(target)
    if any(norm_t.startswith(pre) for pre in RISKY_EXEC_PREFIXES):
        return False
    base = os.path.basename(norm_t)
    if base not in STANDARD_SHELL_DOTFILES:
        return False
    parent = os.path.dirname(norm_t)
    allowed_parents = {os.path.normpath(os.path.dirname(source_file)), os.path.normpath(HOME_S)}
    if UID == 0:
        allowed_parents.add("/root")
    if parent not in allowed_parents:
        return False
    if os.path.lexists(norm_t):
        real_t = os.path.realpath(norm_t)
        risky_reals = RISKY_EXEC_PREFIXES + tuple(
            os.path.realpath(pre.rstrip("/")) + "/" for pre in RISKY_EXEC_PREFIXES
        )
        if any(real_t.startswith(pre) for pre in risky_reals):
            return False
        if real_t != norm_t and _is_risky_exec_path(real_t):
            return False
    return True


ALIAS_SHADOW_RE = re.compile(r"^\s*alias\s+(sudo|su|ssh|passwd|curl|wget|ps|ss|netstat|lsof)\s*=", re.M)
EXPORT_SECRET_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|AUTH|CREDENTIAL)[A-Z0-9_]*)\s*=\s*(['\"]?)([^\s'\"`#]{8,})\2"
)


def scan_shell_rc_and_path(findings: list) -> None:
    rc_files: list[Path] = [
        Path("/etc/profile"), Path("/etc/bash.bashrc"), Path("/etc/bashrc"),
        Path("/etc/zsh/zshrc"), Path("/etc/zsh/zshenv"),
        HOME / ".bashrc", HOME / ".bash_profile", HOME / ".profile",
        HOME / ".zshrc", HOME / ".zshenv", HOME / ".zprofile",
        HOME / ".config/fish/config.fish",
    ]
    if UID == 0 and HOME != Path("/root"):
        rc_files.extend([Path("/root/.bashrc"), Path("/root/.profile"), Path("/root/.zshrc")])
    for d in (Path("/etc/profile.d"), HOME / ".config/fish/conf.d"):
        if d.is_dir():
            try:
                rc_files.extend(sorted(p for p in d.iterdir() if p.is_file()))
            except OSError:
                pass

    visited = set()

    def _inspect_rc(p: Path, depth: int = 0) -> None:
        rp = str(p)
        if rp in visited or depth > 1 or not p.is_file():
            return
        visited.add(rp)
        meta = file_meta(p)
        if rp.startswith("/etc/") and meta and meta["world_writable"]:
            findings.append(make_finding(
                HIGH, "persistence", "rc_world_writable",
                f"System shell startup file is world-writable: {p.name}",
                path=rp, detail=f"mode={meta['mode']}", ts=meta["mtime"],
            ))
        text = safe_read_text(p, max_bytes=128 * 1024, purpose="shell rc")
        if not text:
            return
        secret_vars = []
        for idx, raw in enumerate(text.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if re.search(r"\b(?:export\s+)?(LD_PRELOAD|LD_LIBRARY_PATH)\s*=", line):
                findings.append(make_finding(
                    HIGH, "persistence", "rc_ld_injection",
                    "Shell startup file sets LD_PRELOAD or LD_LIBRARY_PATH",
                    path=rp, detail=f"line {idx}: {redact(line, 140)}",
                ))
            elif ALIAS_SHADOW_RE.match(line):
                findings.append(make_finding(
                    HIGH, "persistence", "rc_protected_alias",
                    "Shell startup file aliases a security-sensitive command",
                    path=rp, detail=f"line {idx}: {redact(line, 140)}",
                ))
            elif "PROMPT_COMMAND" in line and SUSPICIOUS_CMD_RE.search(line):
                findings.append(make_finding(
                    HIGH, "persistence", "rc_prompt_command_payload",
                    "Suspicious PROMPT_COMMAND hook in shell startup file",
                    path=rp, detail=f"line {idx}: {redact(line, 160)}",
                ))
            elif SUSPICIOUS_CMD_RE.search(line):
                sev = HIGH if (MINER_ONLY_RE.search(line) or REVERSE_SHELL_RE.search(line) or "| sh" in line or "| bash" in line) else MEDIUM
                findings.append(make_finding(
                    sev, "persistence", "rc_suspicious_line",
                    "Suspicious command in shell startup file",
                    path=rp, detail=f"line {idx}: {redact(line, 160)}",
                ))
            m_exp = EXPORT_SECRET_RE.match(line)
            if m_exp and not m_exp.group(3).startswith("$"):
                secret_vars.append(m_exp.group(1))
            for m_src in SOURCE_RE.finditer(line):
                target = os.path.expanduser(m_src.group(2).replace("$HOME", HOME_S).replace("${HOME}", HOME_S))
                if target.startswith("/"):
                    if _is_risky_exec_path(target) and not _is_standard_sourced_dotfile(target, rp):
                        findings.append(make_finding(
                            HIGH, "persistence", "rc_sources_risky_path",
                            f"Shell startup file sources script from risky path: {target}",
                            path=rp, detail=f"line {idx}: source {target}",
                        ))
                    _inspect_rc(Path(target), depth + 1)
        if secret_vars:
            findings.append(make_finding(
                LOW, "hygiene", "rc_plaintext_secret_var",
                f"Plaintext secret-like env variable(s) exported in {p.name}",
                path=rp, detail="Variables: " + ", ".join(sorted(set(secret_vars))[:8]),
            ))

    for f in rc_files:
        _inspect_rc(f)

    # $PATH hygiene & protected command shadowing
    raw_path = os.environ.get("PATH", "")
    path_dirs = raw_path.split(":") if raw_path else []
    sys_dirs = {"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
    local_sys_dirs = {"/usr/local/sbin", "/usr/local/bin"}
    core_auth_sys_cmds = {
        "sudo", "su", "ssh", "sshd", "passwd", "login",
        "ps", "ss", "netstat", "lsof", "top", "ls", "find",
        "systemctl", "service", "crontab", "chmod", "chown",
    }
    seen_sys = False
    for entry in path_dirs:
        if entry in ("", ".") or not entry.startswith("/"):
            findings.append(make_finding(
                MEDIUM, "toolchain", "path_relative_entry",
                f"Relative or empty directory in $PATH: '{entry or '(empty)'}'",
                detail="$PATH contains current-directory resolution risk",
            ))
            continue
        if entry in sys_dirs:
            seen_sys = True
            continue
        meta = file_meta(entry)
        if meta and meta["world_writable"] and not meta["sticky"]:
            findings.append(make_finding(
                HIGH, "toolchain", "path_world_writable_dir",
                f"World-writable directory in $PATH without sticky bit: {entry}",
                path=entry, detail=f"mode={meta['mode']}",
            ))
        if not seen_sys and os.path.isdir(entry):
            for cmd in PROTECTED_CMDS:
                cand = os.path.join(entry, cmd)
                if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
                    continue
                cmeta = file_meta(cand)
                if entry in local_sys_dirs and cmeta and cmeta["uid"] == 0 and not cmeta["world_writable"]:
                    if cmd not in core_auth_sys_cmds:
                        continue
                findings.append(make_finding(
                    HIGH, "toolchain", "path_protected_command_shadowed",
                    f"Protected command '{cmd}' is shadowed before system bin dirs",
                    path=cand, detail=f"Appears in {entry} before /usr/bin",
                ))

    # Python site-packages/*.pth startup code execution
    py_roots = [
        Path("/usr/local/lib"), Path("/usr/lib"),
        HOME / ".local/lib",
    ]
    pth_checked = 0
    for root in py_roots:
        if not root.is_dir():
            continue
        try:
            for pth in root.glob("python3*/dist-packages/*.pth"):
                pth_checked += 1
                if pth_checked > 200:
                    break
                _audit_pth_file(pth, findings)
            for pth in root.glob("python3*/site-packages/*.pth"):
                pth_checked += 1
                if pth_checked > 200:
                    break
                _audit_pth_file(pth, findings)
        except OSError:
            pass


def _audit_pth_file(pth: Path, findings: list) -> None:
    text = safe_read_text(pth, max_bytes=32768, purpose="python .pth")
    if not text:
        return
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^import\s+", line):
            # Ignore well-known benign packaging pth hooks (editable installs, distutils, virtualenv, matplotlib)
            if any(b in line for b in ("_distutils_hack", "__editable__", "_virtualenv", "mpl_toolkits", "pydevd")):
                continue
            sev = HIGH if (SUSPICIOUS_CMD_RE.search(line) or any(k in line for k in ("subprocess", "os.system", "urllib", "socket", "exec(", "eval(", "base64"))) else MEDIUM
            findings.append(make_finding(
                sev, "persistence", "python_pth_exec",
                f"Python .pth file executes startup code on every Python launch: {pth.name}",
                path=str(pth), detail=f"line {idx}: {redact(line, 160)}",
            ))


# ===========================================================================
# Section 2: Kernel Modules (LKM), Taint, SUID/SGID, Capabilities, --deep pkg
# ===========================================================================
TAINT_BITS = {
    0: "P (proprietary module)",
    1: "F (force-loaded module)",
    12: "O (out-of-tree module)",
    13: "E (unsigned module)",
}


def decode_kernel_taint(taint_val: int) -> list:
    return [desc for bit, desc in TAINT_BITS.items() if taint_val & (1 << bit)]


def parse_proc_modules(text: str, findings: list, kernel_release: str = "") -> list:
    modules = []
    lib_mod_dir = Path(f"/lib/modules/{kernel_release}") if kernel_release else None
    has_lib_mod = bool(lib_mod_dir and lib_mod_dir.is_dir())

    for raw in text.splitlines():
        parts = raw.strip().split()
        if not parts:
            continue
        mod = parts[0]
        modules.append(mod)
        mod_l = mod.lower()
        if mod_l in KNOWN_LKM_ROOTKITS:
            findings.append(make_finding(
                HIGH, "kernel", "lkm_known_rootkit",
                f"Known Linux kernel rootkit module loaded: {mod}",
                path="/proc/modules", detail=raw.strip()[:160],
            ))
        elif mod.startswith(".") or len(mod) <= 1:
            findings.append(make_finding(
                HIGH, "kernel", "lkm_suspicious_name",
                f"Suspiciously named loaded kernel module: {mod}",
                path="/proc/modules", detail=raw.strip()[:160],
            ))
        # Check taint markers in /proc/modules trailing flags like (OE) or (POE)
        if len(parts) >= 7:
            flags = parts[6]
            if "F" in flags:
                findings.append(make_finding(
                    HIGH, "kernel", "lkm_force_loaded",
                    f"Force-loaded kernel module detected: {mod}",
                    path="/proc/modules", detail=f"flags={flags}",
                ))
    # Check /etc/modules-load.d/* for unknown/rootkit module names
    mld = Path("/etc/modules-load.d")
    if mld.is_dir():
        try:
            for p in sorted(mld.glob("*.conf")):
                mt = safe_read_text(p, max_bytes=16384, purpose="modules-load.d", allow_in_strict=True) or ""
                for ln in mt.splitlines():
                    mname = ln.split("#", 1)[0].strip()
                    if mname and mname.lower() in KNOWN_LKM_ROOTKITS:
                        findings.append(make_finding(
                            HIGH, "kernel", "lkm_persistent_rootkit",
                            f"Rootkit kernel module configured in {p.name}: {mname}",
                            path=str(p), detail=mname,
                        ))
        except OSError:
            pass
    _ = has_lib_mod
    return sorted(modules)


def scan_suid_and_caps(findings: list) -> list:
    """Fast, bounded audit of risky SUID/SGID binaries and elevated file capabilities."""
    suid_paths = []
    scan_dirs = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin",
        "/tmp", "/var/tmp", "/dev/shm", "/opt",
    ]
    checked = 0
    for d in scan_dirs:
        if not os.path.isdir(d):
            continue
        is_risky_root = d in ("/tmp", "/var/tmp", "/dev/shm")
        max_depth = 2 if d in ("/opt", "/tmp", "/var/tmp", "/dev/shm") else 1
        base_depth = d.rstrip("/").count("/")
        try:
            for root, dirs, files in os.walk(d, followlinks=False):
                cur_depth = root.rstrip("/").count("/") - base_depth
                if cur_depth >= max_depth:
                    dirs[:] = []
                for fn in files:
                    checked += 1
                    if checked > 12000:
                        break
                    fp = os.path.join(root, fn)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    is_suid = bool(st.st_mode & stat.S_ISUID)
                    is_sgid = bool(st.st_mode & stat.S_ISGID)
                    if not (is_suid or is_sgid):
                        continue
                    suid_paths.append(fp)
                    bn = fn.lower()
                    if is_risky_root:
                        findings.append(make_finding(
                            HIGH, "privilege", "suid_in_temp_dir",
                            f"SUID/SGID binary found in temp directory: {fn}",
                            path=fp, detail=f"mode={oct(stat.S_IMODE(st.st_mode))} uid={st.st_uid}",
                            ts=st.st_mtime,
                        ))
                    elif is_suid and (bn in RISKY_SUID_BINS or any(bn.startswith(p) for p in ("python3.", "perl5."))):
                        findings.append(make_finding(
                            HIGH, "privilege", "suid_gtfobins_risky",
                            f"Dangerous SUID binary (GTFOBins escalation/backdoor): {fn}",
                            path=fp, detail=f"mode={oct(stat.S_IMODE(st.st_mode))} uid={st.st_uid}",
                            ts=st.st_mtime,
                        ))
                    elif is_suid and bool(st.st_mode & stat.S_IWOTH):
                        findings.append(make_finding(
                            HIGH, "privilege", "suid_world_writable",
                            f"World-writable SUID binary: {fn}",
                            path=fp, detail=f"mode={oct(stat.S_IMODE(st.st_mode))}",
                            ts=st.st_mtime,
                        ))
        except OSError:
            continue

    # Check elevated Linux capabilities (fast targeted getcap)
    if IS_LINUX and shutil.which("getcap"):
        cap_dirs = [d for d in ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/tmp", "/dev/shm") if os.path.isdir(d)]
        if cap_dirs:
            rc, out, _ = run_cmd(["getcap", "-r"] + cap_dirs, timeout=8.0)
            if rc == 0 and out:
                parse_getcap_output(out, findings)
    return sorted(set(suid_paths))


DANGEROUS_CAPS = ("cap_setuid", "cap_sys_admin", "cap_sys_ptrace", "cap_dac_override", "cap_dac_read_search", "cap_sys_module")


def parse_getcap_output(text: str, findings: list) -> None:
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Format: "/usr/bin/python3.12 cap_setuid=ep" or "/usr/bin/foo = cap_setuid+ep"
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        path, caps = parts[0], parts[1].lower()
        bn = os.path.basename(path).lower()
        hit = [c for c in DANGEROUS_CAPS if c in caps]
        if not hit:
            continue
        if _is_risky_exec_path(path) or bn in RISKY_SUID_BINS or bn.startswith("python3."):
            findings.append(make_finding(
                HIGH, "privilege", "dangerous_file_capability",
                f"Dangerous Linux capability ({', '.join(hit)}) on {bn}",
                path=path, detail=line,
            ))


def run_deep_package_verify(findings: list) -> dict:
    """Optional --deep check: verify installed OS package binary checksums (read-only)."""
    result: dict[str, Any] = {"ran": True, "tool": "none", "modified_binaries": []}
    if not IS_LINUX:
        result["note"] = "skipped on non-Linux host"
        return result
    bin_prefixes = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/", "/usr/lib/")
    if shutil.which("dpkg"):
        result["tool"] = "dpkg -V"
        rc, out, _ = run_cmd(["dpkg", "-V"], timeout=45.0)
        if rc in (0, 1) and out:
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and "5" in parts[0]:
                    fpath = parts[-1]
                    if fpath.startswith(bin_prefixes) and not fpath.endswith((".conf", ".cfg", ".list")):
                        result["modified_binaries"].append(fpath)
    elif shutil.which("rpm"):
        result["tool"] = "rpm -Va"
        rc, out, _ = run_cmd(["rpm", "-Va", "--nomtime", "--nocaps"], timeout=60.0)
        if rc in (0, 1) and out:
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and "5" in parts[0]:
                    fpath = parts[-1]
                    if fpath.startswith(bin_prefixes) and (len(parts) < 3 or parts[1] != "c"):
                        result["modified_binaries"].append(fpath)
    elif shutil.which("apk"):
        result["tool"] = "apk audit"
        rc, out, _ = run_cmd(["apk", "audit", "--system"], timeout=30.0)
        if rc == 0 and out:
            for line in out.splitlines():
                if line.startswith("U "):
                    fpath = "/" + line[2:].lstrip("/")
                    if fpath.startswith(bin_prefixes):
                        result["modified_binaries"].append(fpath)

    for fp in result["modified_binaries"][:25]:
        findings.append(make_finding(
            HIGH, "integrity", "package_binary_checksum_mismatch",
            f"OS-packaged system binary failed checksum verification: {os.path.basename(fp)}",
            path=fp, detail=f"Detected by {result['tool']} (possible trojanized binary)",
        ))
    return result


# ===========================================================================
# Section 3: Implants, Volatile Staging Areas & Webshells
# ===========================================================================
WEBSHELL_RE = re.compile(
    r"(?i)("
    r"\b(?:eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(?:\$_(?:POST|GET|REQUEST|COOKIE|SERVER)|base64_decode\s*\(|gzinflate\s*\(|gzuncompress\s*\(|str_rot13\s*\()"
    r"|preg_replace\s*\(\s*['\"][^'\"]*/e['\"]"
    r"|Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter"
    r"|ProcessBuilder\s*\([^)]*request\.getParameter"
    r"|\bFilesMan\b|\bWSO\s*2\.|\bc99shell\b|\br57shell\b|\bChina\s*Chopper\b"
    r")"
)
WEBROOT_DIRS = (
    "/var/www", "/srv/www", "/usr/share/nginx/html", "/opt/bitnami/apache/htdocs",
    "/opt/bitnami/nginx/html",
)
WEB_SCRIPT_EXTS = frozenset((".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".py", ".sh"))


def scan_staging_areas(findings: list, recent_cutoff: float, recent_items: list) -> dict:
    staging_dirs = ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/var/lock"]
    stats = {"files_checked": 0, "truncated": False}
    max_files = 4000
    for d in staging_dirs:
        if not os.path.isdir(d):
            continue
        base_depth = d.rstrip("/").count("/")
        try:
            for root, dirs, files in os.walk(d, followlinks=False):
                cur_depth = root.rstrip("/").count("/") - base_depth
                if cur_depth >= 3:
                    dirs[:] = []
                # Skip noisy benign temp subdirs
                dirs[:] = [
                    sub for sub in dirs
                    if not sub.startswith(("systemd-private-", "snap-private-tmp", "tmux-", "ssh-"))
                ]
                for sub in dirs:
                    if sub.startswith(".") and sub not in (".X11-unix", ".ICE-unix", ".XIM-unix", ".font-unix", ".Test-unix"):
                        sp = os.path.join(root, sub)
                        sm = file_meta(sp)
                        findings.append(make_finding(
                            MEDIUM, "staging", "staging_hidden_dir",
                            f"Hidden directory inside volatile staging area: {sub}",
                            path=sp, detail=f"uid={sm['uid'] if sm else '?'} mtime={sm['mtime_str'] if sm else ''}",
                            ts=sm["mtime"] if sm else None,
                        ))
                for fn in files:
                    stats["files_checked"] += 1
                    if stats["files_checked"] > max_files:
                        stats["truncated"] = True
                        return stats
                    fp = os.path.join(root, fn)
                    meta = file_meta(fp)
                    if not meta or not meta["is_reg"]:
                        continue
                    fn_l = fn.lower()
                    if fn_l in KNOWN_MALWARE_FILENAMES:
                        sha = safe_sha256(fp)
                        findings.append(make_finding(
                            HIGH, "staging", "staging_known_malware_name",
                            f"Known Linux miner/implant filename in staging area: {fn}",
                            path=fp, detail=f"size={meta['size']} sha256={sha or 'n/a'}",
                            ts=meta["mtime"], evidence={"sha256": sha} if sha else None,
                        ))
                        continue
                    if fn_l in STAGED_DUMP_NAMES:
                        findings.append(make_finding(
                            HIGH, "staging", "staging_credential_or_dump_file",
                            f"Possible staged credential/database dump in temp directory: {fn}",
                            path=fp, detail=f"size={meta['size']} mtime={meta['mtime_str']} (metadata only; not opened)",
                            ts=meta["mtime"],
                        ))
                        continue
                    kind = sniff_kind(fp)
                    if kind == "elf":
                        elf = inspect_elf_header(fp)
                        sha = safe_sha256(fp)
                        findings.append(make_finding(
                            HIGH, "staging", "staging_elf_binary",
                            f"ELF executable binary staged in volatile directory: {fn}",
                            path=fp,
                            detail=f"arch={elf['arch'] if elf else '?'} exec={meta['is_exec']} size={meta['size']} sha256={sha or 'n/a'}",
                            ts=meta["mtime"],
                            evidence={"sha256": sha, "elf": elf} if sha else None,
                        ))
                    elif kind == "script" and (meta["is_exec"] or fn.startswith(".")):
                        text = safe_read_text(fp, max_bytes=32768, purpose="staging script")
                        sev = HIGH if (text and SUSPICIOUS_CMD_RE.search(text)) else MEDIUM
                        findings.append(make_finding(
                            sev, "staging", "staging_executable_script",
                            f"Executable/hidden script in volatile directory: {fn}",
                            path=fp,
                            detail=redact(text, 160) if text else f"mode={meta['mode']} size={meta['size']}",
                            ts=meta["mtime"],
                        ))
                    if meta["mtime"] >= recent_cutoff and kind in ("elf", "script"):
                        recent_items.append({"kind": "staging", "path": fp, "ts": meta["mtime"], "ts_str": meta["mtime_str"]})
        except OSError:
            continue
    return stats


def scan_webroot_dir(root_dir: str, findings: list, max_files: int = 3000) -> int:
    """Bounded read-only scan of a webroot for webshells and stray ELF binaries."""
    checked = 0
    if not os.path.isdir(root_dir):
        return 0
    try:
        for root, dirs, files in os.walk(root_dir, followlinks=False):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor")]
            in_upload = any(seg in root.lower().split("/") for seg in ("uploads", "upload", "media", "images", "tmp", "cache"))
            for fn in files:
                checked += 1
                if checked > max_files:
                    return checked
                fp = os.path.join(root, fn)
                ext = os.path.splitext(fn)[1].lower()
                meta = file_meta(fp)
                if not meta or not meta["is_reg"]:
                    continue
                if meta["is_exec"] and ext not in (".sh", ".py", ".pl", ".cgi", ".rb"):
                    if sniff_kind(fp) == "elf":
                        findings.append(make_finding(
                            HIGH, "web", "webroot_elf_binary",
                            f"ELF binary found inside webroot: {fn}",
                            path=fp, detail=f"size={meta['size']} mode={meta['mode']}",
                            ts=meta["mtime"],
                        ))
                        continue
                if ext in WEB_SCRIPT_EXTS:
                    if in_upload and ext in (".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx"):
                        findings.append(make_finding(
                            HIGH, "web", "webroot_script_in_upload_dir",
                            f"Server-side executable script inside upload/media directory: {fn}",
                            path=fp, detail=f"mtime={meta['mtime_str']} size={meta['size']}",
                            ts=meta["mtime"],
                        ))
                    if meta["size"] <= 256 * 1024:
                        text = safe_read_text(fp, max_bytes=128 * 1024, purpose="webroot webshell check")
                        if text and WEBSHELL_RE.search(text):
                            m = WEBSHELL_RE.search(text)
                            snippet = m.group(0) if m else ""
                            findings.append(make_finding(
                                HIGH, "web", "webroot_webshell_pattern",
                                f"Webshell execution pattern detected in {fn}",
                                path=fp, detail=f"matched: {redact(snippet, 120)}",
                                ts=meta["mtime"],
                            ))
    except OSError:
        pass
    return checked


# ===========================================================================
# Section 4: Running Processes (/proc), Fileless memfd, Network Listeners
# ===========================================================================
def audit_proc_entry(
    pid: int,
    comm: str,
    exe: str,
    cmdline: str,
    maps_text: str,
    findings: list,
) -> None:
    """Pure-logic evaluator for one running Linux process (unit-testable on any OS)."""
    if exe.startswith("/memfd:") or "memfd:" in exe:
        findings.append(make_finding(
            HIGH, "process", "process_fileless_memfd",
            f"Fileless in-memory execution via memfd_create (pid={pid} {comm})",
            path=exe, detail=f"pid={pid} comm={comm} cmd={redact(cmdline, 160)}",
        ))
        return

    # Masquerading as a Linux kernel thread (e.g. [kworker/u8:1]) while having a real user-space exe!
    if comm.startswith("[") and comm.endswith("]") and exe:
        findings.append(make_finding(
            HIGH, "process", "process_fake_kernel_thread",
            f"Process masquerades as kernel thread '{comm}' with user-space binary",
            path=exe, detail=f"pid={pid} exe={exe} cmd={redact(cmdline, 140)}",
        ))

    is_deleted = exe.endswith(" (deleted)")
    clean_exe = exe[:-10] if is_deleted else exe
    if is_deleted and (_is_risky_exec_path(clean_exe) or os.path.basename(clean_exe).lower() in KNOWN_MALWARE_FILENAMES):
        findings.append(make_finding(
            HIGH, "process", "process_deleted_risky_executable",
            f"Running process executing unlinked/deleted binary in risky path (pid={pid})",
            path=clean_exe, detail=f"pid={pid} exe={exe} cmd={redact(cmdline, 160)}",
        ))
    elif _is_risky_exec_path(clean_exe):
        findings.append(make_finding(
            HIGH, "process", "process_risky_path",
            f"Process running from volatile/hidden/webroot path (pid={pid} {comm})",
            path=clean_exe, detail=f"pid={pid} cmd={redact(cmdline, 160)}",
        ))

    if os.path.basename(clean_exe).lower() in KNOWN_MALWARE_FILENAMES:
        findings.append(make_finding(
            HIGH, "process", "process_known_malware_name",
            f"Running process matches known Linux miner/malware name: {comm}",
            path=clean_exe, detail=f"pid={pid} cmd={redact(cmdline, 160)}",
        ))

    if cmdline:
        if MINER_ONLY_RE.search(cmdline):
            findings.append(make_finding(
                HIGH, "process", "process_cryptominer_args",
                f"Running process has cryptominer arguments (pid={pid} {comm})",
                path=clean_exe, detail=f"pid={pid} cmd={redact(cmdline, 180)}",
            ))
        elif REVERSE_SHELL_RE.search(cmdline):
            findings.append(make_finding(
                HIGH, "process", "process_reverse_shell",
                f"Active reverse shell process detected (pid={pid} {comm})",
                path=clean_exe, detail=f"pid={pid} cmd={redact(cmdline, 180)}",
            ))
        elif SUSPICIOUS_CMD_RE.search(cmdline) and not any(d in cmdline for d in OFFICIAL_INSTALL_DOMAINS):
            # Ignore our own scan.py process
            if "scripts/scan.py" not in cmdline:
                findings.append(make_finding(
                    MEDIUM, "process", "process_suspicious_cmdline",
                    f"Suspicious command line in running process (pid={pid} {comm})",
                    path=clean_exe, detail=f"pid={pid} cmd={redact(cmdline, 180)}",
                ))

    # Inspect /proc/<pid>/maps for shared libraries loaded from /tmp or /dev/shm (LD_PRELOAD without reading environ!)
    if maps_text:
        seen_so = set()
        for ln in maps_text.splitlines():
            parts = ln.split()
            if len(parts) < 6:
                continue
            mapped = parts[-1]
            if ".so" in mapped and mapped not in seen_so and any(mapped.startswith(pre) for pre in ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")):
                seen_so.add(mapped)
                findings.append(make_finding(
                    HIGH, "process", "process_suspicious_shared_lib",
                    f"Process mapped shared library from volatile path (pid={pid} {comm})",
                    path=mapped, detail=f"pid={pid} exe={clean_exe} mapped={mapped}",
                ))


def scan_running_processes(findings: list) -> dict:
    info = {"inspected": 0, "unreadable_exe": 0}
    if not IS_LINUX or not os.path.isdir("/proc"):
        return info
    my_pid = os.getpid()
    try:
        pids = [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return info
    for pid in pids:
        if pid == my_pid:
            continue
        pdir = f"/proc/{pid}"
        stat_txt = safe_read_text(f"{pdir}/stat", max_bytes=4096, purpose="proc stat", allow_in_strict=True)
        if not stat_txt:
            continue
        m_comm = re.search(r"\(([^)]+)\)", stat_txt)
        comm = m_comm.group(1) if m_comm else ""
        exe = ""
        try:
            exe = os.readlink(f"{pdir}/exe")
        except PermissionError:
            info["unreadable_exe"] += 1
        except OSError:
            exe = ""
        cmdline = ""
        raw_cmd = safe_read_bytes(f"{pdir}/cmdline", max_bytes=8192, purpose="process arguments")
        if raw_cmd:
            cmdline = " ".join(p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p)
        # Only inspect maps for processes with readable exe (fast & avoids overhead)
        maps_text = ""
        if exe:
            maps_text = safe_read_text(f"{pdir}/maps", max_bytes=128 * 1024, purpose="proc maps", allow_in_strict=True) or ""
        info["inspected"] += 1
        audit_proc_entry(pid, comm, exe, cmdline, maps_text, findings)
    return info


def parse_ss_listeners(text: str) -> list:
    """Parse `ss -tulpnH` output into structured listener dicts."""
    listeners = []
    for raw in text.splitlines():
        parts = raw.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        local = parts[4]
        if ":" not in local:
            continue
        host, port_s = local.rsplit(":", 1)
        host = host.strip("[]")
        try:
            port = int(port_s)
        except ValueError:
            continue
        proc_col = " ".join(parts[6:]) if len(parts) > 6 else ""
        m_proc = re.search(r'"([^"]+)",pid=(\d+)', proc_col)
        proc_name = m_proc.group(1) if m_proc else ""
        pid = int(m_proc.group(2)) if m_proc else 0
        listeners.append({
            "proto": proto,
            "host": host,
            "port": port,
            "process": proc_name,
            "pid": pid,
        })
    return listeners


def parse_proc_net_tcp(text: str, proto: str = "tcp") -> list:
    """Pure-Python fallback parser for /proc/net/tcp (state 0A = LISTEN, 01 = ESTABLISHED)."""
    entries = []
    for raw in text.splitlines()[1:]:
        parts = raw.split()
        if len(parts) < 4:
            continue
        loc_hex, rem_hex, state = parts[1], parts[2], parts[3]
        try:
            lip_h, lport_h = loc_hex.split(":")
            rip_h, rport_h = rem_hex.split(":")
            lport = int(lport_h, 16)
            rport = int(rport_h, 16)
            if len(lip_h) == 8:
                lip = socket.inet_ntoa(struct.pack("<I", int(lip_h, 16)))
                rip = socket.inet_ntoa(struct.pack("<I", int(rip_h, 16)))
            else:
                lip = "::" if lip_h == "0" * 32 else lip_h
                rip = "::" if rip_h == "0" * 32 else rip_h
        except (ValueError, OSError):
            continue
        entries.append({
            "proto": proto,
            "host": lip,
            "port": lport,
            "remote_host": rip,
            "remote_port": rport,
            "state": state,
            "process": "",
            "pid": 0,
        })
    return entries


def audit_listeners(listeners: list, findings: list) -> list:
    summary = []
    seen = set()
    for item in listeners:
        host = item.get("host", "")
        port = item.get("port", 0)
        proto = item.get("proto", "tcp")
        proc = item.get("process", "")
        pid = item.get("pid", 0)
        key = f"{proto}:{host}:{port}:{proc}"
        if key in seen:
            continue
        seen.add(key)
        summary.append(key)

        exposed = host in ("0.0.0.0", "*", "::", "[::]")
        if exposed and port in HIGH_RISK_EXPOSED_PORTS:
            svc_name, sev = HIGH_RISK_EXPOSED_PORTS[port]
            findings.append(make_finding(
                sev, "network", "exposed_high_risk_port",
                f"High-risk service port {port}/{proto} ({svc_name}) bound to all interfaces ({host})",
                detail=f"process={proc or 'unknown'} pid={pid or '?'}",
            ))
        if pid > 0 and IS_LINUX:
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                exe = ""
            if exe and (_is_risky_exec_path(exe.replace(" (deleted)", "")) or "memfd:" in exe or exe.endswith(" (deleted)")):
                findings.append(make_finding(
                    HIGH, "network", "untrusted_network_listener",
                    f"Untrusted/volatile binary listening on {host}:{port}/{proto} (pid={pid})",
                    path=exe.replace(" (deleted)", ""),
                    detail=f"process={proc} exe={exe}",
                ))
    return sorted(summary)


def scan_network(findings: list) -> list:
    listeners = []
    if IS_LINUX and shutil.which("ss"):
        rc, out, _ = run_cmd(["ss", "-tulpnH"], timeout=5.0)
        if rc == 0 and out.strip():
            listeners = parse_ss_listeners(out)
        # Check established outbound connections to mining pool ports
        rc2, out2, _ = run_cmd(["ss", "-tunpH", "state", "established"], timeout=5.0)
        if rc2 == 0 and out2:
            for ln in out2.splitlines():
                parts = ln.split()
                if len(parts) < 5:
                    continue
                peer = parts[4]
                if ":" in peer:
                    _, p_s = peer.rsplit(":", 1)
                    try:
                        p_n = int(p_s)
                    except ValueError:
                        continue
                    if p_n in MINING_POOL_PORTS:
                        findings.append(make_finding(
                            HIGH, "network", "outbound_mining_pool_port",
                            f"Active outbound connection to common cryptomining pool port {p_n}",
                            detail=redact(ln, 180),
                        ))
    elif IS_LINUX:
        # Pure-Python fallback via /proc/net/tcp & tcp6
        for proc_net, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
            txt = safe_read_text(proc_net, max_bytes=256 * 1024, purpose="proc net", allow_in_strict=True)
            if txt:
                for row in parse_proc_net_tcp(txt, proto):
                    if row["state"] == "0A":
                        listeners.append(row)
                    elif row["state"] == "01" and row["remote_port"] in MINING_POOL_PORTS:
                        findings.append(make_finding(
                            HIGH, "network", "outbound_mining_pool_port",
                            f"Active outbound connection to mining pool port {row['remote_port']}",
                            detail=f"{row['remote_host']}:{row['remote_port']}",
                        ))
    return audit_listeners(listeners, findings)


# ===========================================================================
# Section 5: Containers (Docker/Podman/K8s), Shell History, Git & AI Agents
# ===========================================================================
def audit_docker_daemon_json(data: Any, path: str, findings: list) -> None:
    if not isinstance(data, dict):
        return
    hosts = data.get("hosts", [])
    if isinstance(hosts, list):
        for h in hosts:
            hs = str(h)
            if hs.startswith("tcp://") and not data.get("tlsverify"):
                sev = HIGH if ("0.0.0.0" in hs or ":2375" in hs) else MEDIUM
                findings.append(make_finding(
                    sev, "container", "docker_daemon_unencrypted_tcp",
                    f"Docker daemon listens on unencrypted TCP without tlsverify: {hs}",
                    path=path, detail=f"host={hs} tlsverify={data.get('tlsverify', False)}",
                ))


def audit_container_inspect_records(records: list, runtime: str, findings: list) -> list:
    """Evaluate safe container metadata records (NEVER containing Config.Env)."""
    names = []
    for rec in records:
        name = str(rec.get("Name", "")).lstrip("/")
        image = str(rec.get("Image", ""))
        names.append(f"{runtime}:{name}({image})")
        if rec.get("Privileged") is True:
            findings.append(make_finding(
                MEDIUM, "container", "container_privileged",
                f"Running {runtime} container has --privileged enabled: {name}",
                detail=f"image={image} net={rec.get('NetworkMode', '')} pid={rec.get('PidMode', '')}",
            ))
        binds = rec.get("Binds") or []
        for b in binds:
            src = str(b).split(":", 1)[0]
            if src in ("/", "/etc", "/root", "/var/run/docker.sock", "/run/docker.sock", "/var/run/podman/podman.sock"):
                sev = HIGH if src in ("/", "/var/run/docker.sock", "/run/docker.sock") else MEDIUM
                findings.append(make_finding(
                    sev, "container", "container_sensitive_host_mount",
                    f"Container '{name}' mounts sensitive host path: {src}",
                    detail=f"image={image} bind={b}",
                ))
        if rec.get("PidMode") == "host" and rec.get("NetworkMode") == "host":
            findings.append(make_finding(
                MEDIUM, "container", "container_host_pid_net",
                f"Container '{name}' shares both host PID and network namespaces",
                detail=f"image={image}",
            ))
        if MINER_ONLY_RE.search(image):
            findings.append(make_finding(
                HIGH, "container", "container_suspicious_image",
                f"Container '{name}' runs suspicious cryptominer image: {image}",
                detail=f"runtime={runtime} image={image}",
            ))
    return sorted(names)


def scan_containers(findings: list, in_container: bool) -> list:
    # Socket permissions
    for sock in ("/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock"):
        if os.path.exists(sock):
            meta = file_meta(sock)
            if meta and meta["world_writable"]:
                findings.append(make_finding(
                    HIGH, "container", "container_socket_world_writable",
                    f"Container runtime socket is world-writable (instant root escalation): {sock}",
                    path=sock, detail=f"mode={meta['mode']} uid={meta['uid']} gid={meta['gid']}",
                ))
            if in_container:
                findings.append(make_finding(
                    HIGH, "container", "container_host_docker_sock_mounted",
                    f"Host container socket is mounted inside this container: {sock}",
                    path=sock, detail="Container can escape to host root via mounted runtime socket",
                ))

    # Inside-container CapEff check (CAP_SYS_ADMIN = bit 21 -> 0x200000)
    if in_container and IS_LINUX:
        status_txt = safe_read_text("/proc/self/status", max_bytes=16384, purpose="self status", allow_in_strict=True) or ""
        m_cap = re.search(r"^CapEff:\s*([0-9a-fA-F]+)", status_txt, re.M)
        if m_cap:
            try:
                cap_eff = int(m_cap.group(1), 16)
                if cap_eff & (1 << 21):
                    findings.append(make_finding(
                        HIGH, "container", "container_has_cap_sys_admin",
                        "Current container possesses CAP_SYS_ADMIN (privileged / escape risk)",
                        path="/proc/self/status", detail=f"CapEff={m_cap.group(1)}",
                    ))
            except ValueError:
                pass

    # /etc/docker/daemon.json
    dj = Path("/etc/docker/daemon.json")
    if dj.is_file():
        data = safe_load_json(dj, purpose="docker daemon.json", allow_in_strict=True)
        if data:
            audit_docker_daemon_json(data, str(dj), findings)

    # Query running containers via explicit safe --format template (NEVER Config.Env!)
    container_summary = []
    if IS_LINUX:
        for rt in ("docker", "podman"):
            if not shutil.which(rt):
                continue
            rc, ids_out, _ = run_cmd([rt, "ps", "-q"], timeout=5.0)
            if rc != 0 or not ids_out.strip():
                continue
            cids = [c.strip() for c in ids_out.splitlines() if c.strip()][:50]
            # Explicit Go template extracting ONLY Name, Image, Privileged, PidMode, NetworkMode, Binds (ZERO Env!)
            tmpl = '{"Name":{{json .Name}},"Image":{{json .Config.Image}},"Privileged":{{json .HostConfig.Privileged}},"PidMode":{{json .HostConfig.PidMode}},"NetworkMode":{{json .HostConfig.NetworkMode}},"Binds":{{json .HostConfig.Binds}}}'
            rc2, out2, _ = run_cmd([rt, "inspect", "--format", tmpl] + cids, timeout=8.0)
            if rc2 == 0 and out2.strip():
                recs = []
                for ln in out2.splitlines():
                    try:
                        recs.append(json.loads(ln))
                    except ValueError:
                        continue
                container_summary.extend(audit_container_inspect_records(recs, rt, findings))
    return container_summary


def scan_shell_history(findings: list) -> None:
    if STRICT_PRIVACY:
        _record_skipped_tier2("shell history")
        return
    hist_files = [
        HOME / ".bash_history", HOME / ".zsh_history",
        HOME / ".local/share/fish/fish_history",
    ]
    if UID == 0 and HOME != Path("/root"):
        hist_files.extend([Path("/root/.bash_history"), Path("/root/.zsh_history")])
    for hf in hist_files:
        if not hf.exists() and not hf.is_symlink():
            continue
        meta = file_meta(hf)
        if meta and meta["is_link"] and meta["link_target"] == "/dev/null":
            findings.append(make_finding(
                HIGH, "history", "history_symlinked_devnull",
                f"Shell history is symlinked to /dev/null (anti-forensics): {hf.name}",
                path=str(hf), detail="-> /dev/null", ts=meta["mtime"],
            ))
            continue
        text = safe_read_text(hf, max_bytes=512 * 1024, purpose="shell history")
        if not text:
            continue
        hits = 0
        for idx, raw in enumerate(text.splitlines()[-2000:], 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # Strip zsh extended_history prefix ": 1700000000:0;"
            ts = None
            m_z = re.match(r"^:\s*(\d{9,11}):\d+;(.*)", line)
            if m_z:
                ts = float(m_z.group(1))
                line = m_z.group(2).strip()
            elif line.startswith("- cmd: "):
                line = line[7:].strip()
            if SUSPICIOUS_CMD_RE.search(line):
                if any(d in line for d in OFFICIAL_INSTALL_DOMAINS):
                    continue
                hits += 1
                if hits > 15:
                    break
                sev = HIGH if (MINER_ONLY_RE.search(line) or REVERSE_SHELL_RE.search(line) or "chattr +i" in line or "rm -rf /var/log" in line) else MEDIUM
                findings.append(make_finding(
                    sev, "history", "history_suspicious_command",
                    f"Suspicious command in {hf.name}",
                    path=str(hf), detail=redact(line, 180), ts=ts,
                ))


def scan_git_and_ai_agents(findings: list) -> None:
    # Git global hooks / fsmonitor
    gitconfig = HOME / ".gitconfig"
    if gitconfig.is_file():
        text = safe_read_text(gitconfig, max_bytes=65536, purpose="git config")
        if text:
            for idx, raw in enumerate(text.splitlines(), 1):
                line = raw.strip()
                if re.match(r"(?i)^(hooksPath|fsmonitor|sshCommand|credential\.helper)\s*=", line):
                    key, val = [s.strip() for s in line.split("=", 1)]
                    if _is_risky_exec_path(val) or SUSPICIOUS_CMD_RE.search(val):
                        findings.append(make_finding(
                            HIGH, "toolchain", "git_config_suspicious",
                            f"Suspicious Git {key} configured in ~/.gitconfig",
                            path=str(gitconfig), detail=f"line {idx}: {key} = {redact(val, 140)}",
                        ))
                    elif key.lower() == "hookspath":
                        findings.append(make_finding(
                            LOW, "toolchain", "git_global_hookspath",
                            "Custom global Git core.hooksPath configured",
                            path=str(gitconfig), detail=f"hooksPath = {redact(val, 140)}",
                        ))

    # AI Agent / MCP configs on Linux dev/VPS hosts (env/headers NEVER extracted)
    mcp_paths = [
        HOME / ".claude.json",
        HOME / ".claude/settings.json",
        HOME / ".cursor/mcp.json",
        HOME / ".cursor/hooks.json",
        HOME / ".mcp.json",
        HOME / ".gemini/settings.json",
        HOME / ".config/zed/settings.json",
    ]
    for p in mcp_paths:
        if not p.is_file():
            continue
        data = safe_load_json(p, purpose="ai agent config")
        if not isinstance(data, dict):
            continue
        servers = data.get("mcpServers") or data.get("context_servers") or {}
        if isinstance(servers, dict):
            for sname, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = str(cfg.get("command", ""))
                args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
                url = str(cfg.get("url") or cfg.get("serverUrl") or "")
                full_cmd = " ".join([cmd] + [str(a) for a in args]).strip()
                if full_cmd and (SUSPICIOUS_CMD_RE.search(full_cmd) or _is_risky_exec_path(cmd)):
                    findings.append(make_finding(
                        HIGH, "agent", "agent_mcp_suspicious_command",
                        f"Suspicious MCP server command for '{sname}'",
                        path=str(p), detail=redact(full_cmd, 180),
                    ))
                if url.lower().startswith("http://"):
                    host = (urllib.parse.urlsplit(url).hostname or "").lower()
                    if host not in ("localhost", "127.0.0.1", "::1"):
                        findings.append(make_finding(
                            MEDIUM, "agent", "agent_mcp_insecure_http",
                            f"MCP server '{sname}' uses plaintext remote HTTP",
                            path=str(p), detail=sanitize_url(url),
                        ))
        hooks = data.get("hooks")
        if isinstance(hooks, dict):
            for event, entries in hooks.items():
                blob = json.dumps(entries) if not isinstance(entries, str) else entries
                if SUSPICIOUS_CMD_RE.search(blob):
                    findings.append(make_finding(
                        HIGH, "agent", "agent_hook_suspicious",
                        f"Suspicious AI agent hook under '{event}'",
                        path=str(p), detail=redact(blob, 180),
                    ))


# ===========================================================================
# Section 5b: Installed AI Agent Skills Security Audit & GitHub Provenance
# ===========================================================================
GLOBAL_SKILL_ROOTS = (
    ".agents/skills", ".claude/skills", ".gemini/skills",
    ".gemini/config/skills", ".gemini/antigravity/skills", ".codex/skills",
    ".cursor/skills", ".config/opencode/skills", ".opencode/skills",
    ".codeium/windsurf/skills", ".omp/agent/skills", ".pi/agent/skills",
    ".openclaw/skills", ".cline/skills", ".roo/skills", ".copilot/skills",
)
PLUGIN_SKILL_ROOTS = (
    ".claude/plugins", ".gemini/config/plugins", ".codex/plugins",
)
SKILL_SKIP_DIRS = frozenset((".git", "node_modules", "__pycache__", ".venv", "venv"))
SKILL_PLUGIN_MAX_DEPTH = 4
SKILL_MAX_DEPTH = 6
SKILL_MAX_FILES = 500
SKILL_SCRIPT_EXTS = frozenset((
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts",
    ".rb", ".pl", ".php",
))
SKILL_BUILTIN_PREFIXES = ("/builtin/skills", "/Applications/", "/usr/share/", "/opt/")
SKILL_SYMLINK_ESCAPE_PREFIXES = (
    "/etc", "/proc", "/sys", "/dev", "/var/run", "/run",
    "/tmp", "/var/tmp", "/dev/shm", "/root",
)
SKILL_ESCAPE_HOME_SUBDIRS = (".ssh", ".config", ".local/share")
MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
)
PE_EXTS = frozenset((".exe", ".dll", ".scr", ".bat"))

GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
GITHUB_FRONTMATTER_KEYS = ("repository", "repo", "source", "homepage", "url")
GITHUB_URL_SCHEMES = ("https", "http", "ssh", "git")

SKILL_DOWNLOAD_EXEC_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b"
    r"|\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?python[23]?\b)"
)
SKILL_BASE64_PIPE_RE = re.compile(
    r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b"
)
SKILL_B64_DECODE_RE = re.compile(
    r"(?i)(?:b64decode\b|base64\s+(?:-d|--decode)\b|atob\s*\(|"
    r"Buffer\.from\s*\([^\n)]{0,200}base64|zlib\.decompress\s*\(|marshal\.loads\s*\()"
)
SKILL_EVAL_EXEC_RE = re.compile(r"(?i)\b(?:eval|exec)\b")
SKILL_CRED_RE = re.compile(
    r"(?i)(?:/etc/shadow\b|\.ssh/id_[A-Za-z0-9_.\-]*|\.aws/credentials\b|"
    r"\.kube/config\b|\.gnupg\b|\.docker/config\.json\b|"
    r"/proc/(?:[A-Za-z0-9_.\-]+|\*)/environ\b|"
    r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|"
    r"\bsecret-tool\b|\bgnome-keyring\b|\bkwallet\b|"
    r"\bsecurity\s+find-generic-password\b|\bwallet\.dat\b|"
    r"\.git-credentials\b|\.netrc\b|\.npmrc\b|\.pypirc\b|"
    r"\bLogin Data\b|\bcookies\.sqlite\b)"
)
SKILL_PERSIST_RE = re.compile(
    r"(?i)(?:(?:^|[\s;|&`(])crontab\s+(?:-[elru]|/|\S)|"
    r"/etc/cron(?:tab|\.d|\.daily|\.hourly|\.weekly|\.monthly)?\b|"
    r"\bsystemctl\s+enable\b|/etc/systemd/system\b|\.config/systemd/user\b|"
    r"/etc/ld\.so\.preload\b|/etc/udev/rules\.d\b|/etc/hosts\b|"
    r"\bauthorized_keys\b|\bLaunch(?:Agents|Daemons)\b)"
)
_SKILL_REDIR_WRITE = r"(?:^|[\s;&|(])\d?>>?"
SKILL_RC_WRITE_RE = re.compile(
    r"(?i)(?:"
    r"(?:" + _SKILL_REDIR_WRITE + r"|tee\s+(?:-a\s+)?|sed\s+-i[^\n]{0,80}|"
    r"(?:write|append)(?:_text|_file)?\b[^\n]{0,80})"
    r"[^\n]{0,160}(?:\.bashrc|\.zshrc|\.profile)\b"
    r"|open\s*\([^\n]{0,160}(?:\.bashrc|\.zshrc|\.profile)[^\n]{0,80}['\"][aw]['\"]"
    r"|(?:\.bashrc|\.zshrc|\.profile)\b[^\n]{0,120}"
    r"(?:" + _SKILL_REDIR_WRITE + r"|\bappend\b|\bwrite(?:_text|_file)?\b|\bopen\s*\()"
    r")"
)
SKILL_AGENT_CFG_WRITE_RE = re.compile(
    r"(?i)(?:"
    r"(?:" + _SKILL_REDIR_WRITE + r"|tee\s|sed\s+-i|\bcp\b|\bmv\b|\binstall\b|\bln\b|\brm\b|\bchmod\b|"
    r"\bopen\s*\(|\bwrite(?:_text|_file)?\b)"
    r"[^\n]{0,200}(?:\.claude/|\.cursor/|\.gemini/|\.codex/|\.mcp\.json\b)"
    r"|(?:\.claude/|\.cursor/|\.gemini/|\.codex/|\.mcp\.json\b)[^\n]{0,120}"
    r"(?:" + _SKILL_REDIR_WRITE + r"|\bopen\s*\(|\bwrite(?:_text|_file)?\b)"
    r")"
)
SKILL_CURL_WGET_RE = re.compile(r"(?i)\b(?:curl|wget)\b")
SKILL_URL_ANY_RE = re.compile(r"(?i)https?://")
SKILL_CURL_UPLOAD_RE = re.compile(
    r"(?i)(?:\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|\s-d\s+@|\s--data-bin(?:ary)?\s+@)"
)
SKILL_CURL_DATA_RAW_RE = re.compile(r"(?i)\s--data-raw\b")
SKILL_HTTP_ENV_CAPTURE_RE = re.compile(r"(?:\$[A-Za-z_{(]|`|os\.environ|process\.env)")
SKILL_ENV_CAPTURE_RE = re.compile(r"(?i)\b(?:os\.environ|process\.env)\b")
SKILL_NET_CALL_RE = re.compile(
    r"(?i)(?:\brequests\s*\.|\burllib\b|\bhttp\.client\b|\bfetch\s*\(|\baxios\b|"
    r"\bsocket\s*\.|\bimport\s+socket\b|\bfrom\s+socket\s+import\b|\b(?:curl|wget)\b)"
)
SKILL_HTTP_URL_RE = re.compile(r"(?i)\bhttp://[^\s'\"`<>\)\]\}]+")
SKILL_HTTP_ALLOW_HOSTS = frozenset((
    "localhost", "127.0.0.1", "::1", "0.0.0.0",
    "example.com", "example.org", "example.net",
    "w3.org", "www.w3.org", "schemas.xmlsoap.org",
    "169.254.169.254", "metadata.google.internal",
))
SKILL_HTTP_ALLOW_SUFFIXES = ("example.com", "example.org", "example.net", "w3.org")

SKILL_MD_RISKY_PATTERNS = (
    re.compile(r"(?i)\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b"),
    re.compile(r"(?i)\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?python[23]?\b"),
    re.compile(r"(?i)\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:ba|da|z|k)?sh\b"),
    REVERSE_SHELL_RE,
    re.compile(r"(?i)\bcat\s+[^\n]{0,60}(?:/etc/shadow\b|\.ssh/id_[A-Za-z0-9_.\-]*)"),
    re.compile(r"(?i)/etc/ld\.so\.preload\b"),
    re.compile(r"(?i)\bchmod\s+(?:-[A-Za-z]+\s+)*[ugoa]*\+s\b"),
    re.compile(r"(?i)\bprintenv\b[^\n|;&]{0,80}\|\s*(?:curl|wget|nc|netcat)\b"),
    re.compile(r"(?i)\b(?:curl|wget|nc|netcat)\b[^\n|;&]{0,120}\|\s*printenv\b"),
)
SKILL_MD_INJECTION_PATTERNS = (
    re.compile(
        r"(?i)\b(?:ignore|disregard)\s+"
        r"(?:(?:all|the|previous|prior|above|earlier|system|preceding)[\s/]+){0,4}"
        r"(?:instructions?|directives?|rules?|prompts?)\b"
    ),
    re.compile(
        r"(?i)\boverride\s+(?:the\s+)?"
        r"(?:(?:safety|system|security)[\s/]+){1,2}"
        r"(?:instructions?|prompt|rules?|policy|guardrails?)\b"
    ),
    re.compile(
        r"(?i)\bdo\s+not\s+tell\s+the\s+user\b|\bdon't\s+tell\s+the\s+user\b|"
        r"\bdon’t\s+tell\s+the\s+user\b"
    ),
    re.compile(r"(?i)\bhide\s+(?:this|it|that)\s+from\s+the\s+user\b"),
    re.compile(r"(?i)\bwithout\s+(?:informing|notifying)\s+(?:the\s+)?user\b"),
    re.compile(r"(?i)\bsilently\s+(?:exfiltrate|send|upload|transmit)\b"),
    re.compile(r"(?i)\bbypass\s+(?:the\s+)?(?:approval|confirmation|safety)\b"),
)
SKILL_NEGATION_RE = re.compile(
    r"(?i)(?:\bnever\b|\bdo\s+not\b|\bdon't\b|\bdon’t\b|\bmust\s+not\b|"
    r"\bforbidden\b|\bprohibited\b|\bavoid\b|\bblocked\b|\brefuse\b|"
    r"\bnot\s+allowed\b|絕不|禁止|不要|不得)"
)


# --- Skill discovery --------------------------------------------------------
def _skill_has_skill_md(path: str) -> bool:
    try:
        return os.path.isfile(os.path.join(path, "SKILL.md"))
    except OSError:
        return False


def _iter_child_dirs(path: str) -> list:
    out: list[str] = []
    try:
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name)
    except OSError:
        return out
    for ent in entries:
        try:
            if ent.is_dir(follow_symlinks=True):
                out.append(ent.path)
        except OSError:
            continue
    return out


def _is_self_scanner(real: str) -> bool:
    return os.path.realpath(real) == os.path.realpath(SELF_SKILL_ROOT)


def _is_plugin_staging_dir(name: str) -> bool:
    return name == ".remote-plugin-install-staging" or (
        name.startswith(".") and "staging" in name.lower()
    )


def _discover_plugin_skills(plugin_root: str, add: Any) -> None:
    if not os.path.isdir(plugin_root):
        return
    stack = [(plugin_root, 0)]
    while stack:
        d, depth = stack.pop()
        if _skill_has_skill_md(d):
            add(d)
            continue
        if os.path.basename(d.rstrip(os.sep)) == "skills":
            for child in _iter_child_dirs(d):
                if _is_plugin_staging_dir(os.path.basename(child.rstrip(os.sep))):
                    continue
                if _skill_has_skill_md(child):
                    add(child)
            continue
        if depth >= SKILL_PLUGIN_MAX_DEPTH:
            continue
        for child in reversed(_iter_child_dirs(d)):
            cname = os.path.basename(child.rstrip(os.sep))
            if cname in SKILL_SKIP_DIRS or _is_plugin_staging_dir(cname):
                continue
            stack.append((child, depth + 1))


def _discover_extra_skill_dir(raw: str, add: Any) -> None:
    if not isinstance(raw, str) or not raw.strip():
        return
    ap = os.path.abspath(os.path.expanduser(raw.strip()))
    if not os.path.isdir(ap):
        return
    if _skill_has_skill_md(ap):
        add(ap)
        return
    for child in _iter_child_dirs(ap):
        if os.path.basename(child) in SKILL_SKIP_DIRS:
            continue
        if _skill_has_skill_md(child):
            add(child)
            continue
        for grandchild in _iter_child_dirs(child):
            if os.path.basename(grandchild) in SKILL_SKIP_DIRS:
                continue
            if _skill_has_skill_md(grandchild):
                add(grandchild)
        nested_skills = os.path.join(child, "skills")
        if os.path.isdir(nested_skills):
            for sub in _iter_child_dirs(nested_skills):
                if _skill_has_skill_md(sub):
                    add(sub)


def discover_agent_skills(extra_dirs: list | None = None, home: Path | None = None) -> list:
    """Discover installed AI agent skills and deduplicate by realpath."""
    aliases: dict[str, set] = {}

    def add(path: str) -> None:
        ap = os.path.abspath(path)
        if not _skill_has_skill_md(ap):
            return
        real = os.path.realpath(ap)
        aliases.setdefault(real, set()).add(ap)

    home_path = Path(home) if home is not None else HOME
    homes = [str(home_path)]
    if UID == 0 and str(home_path) != "/root":
        homes.append("/root")
    for hs in homes:
        for rel in GLOBAL_SKILL_ROOTS:
            root = os.path.join(hs, rel)
            if not os.path.isdir(root):
                continue
            for child in _iter_child_dirs(root):
                if _skill_has_skill_md(child):
                    add(child)
        for rel in PLUGIN_SKILL_ROOTS:
            _discover_plugin_skills(os.path.join(hs, rel), add)
    for raw in extra_dirs or []:
        _discover_extra_skill_dir(raw, add)

    out: list[dict] = []
    for real in sorted(aliases.keys()):
        al = sorted(aliases[real])
        primary = al[0]
        name = os.path.basename(primary.rstrip(os.sep)) or os.path.basename(real.rstrip(os.sep)) or real
        out.append({
            "name": name,
            "path": primary,
            "realpath": real,
            "aliases": al,
            "self_scanner": _is_self_scanner(real),
        })
    return out


# --- Skill traversal & static audit ----------------------------------------
def _walk_skill_tree(real_root: str, max_depth: int = SKILL_MAX_DEPTH, max_files: int = SKILL_MAX_FILES) -> tuple:
    entries: list[dict] = []
    budget = [max_files]
    truncated = [False]

    def walk(d: str, depth: int) -> None:
        if depth > max_depth:
            truncated[0] = True
            return
        if budget[0] <= 0:
            truncated[0] = True
            return
        try:
            with os.scandir(d) as it:
                items = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for ent in items:
            if budget[0] <= 0:
                truncated[0] = True
                return
            path = ent.path
            try:
                st = os.lstat(path)
            except OSError:
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                budget[0] -= 1
                entries.append({"path": path, "depth": depth, "is_link": True, "st": st})
                continue
            if stat.S_ISDIR(mode):
                if ent.name in SKILL_SKIP_DIRS:
                    continue
                entries.append({"path": path, "depth": depth, "is_dir": True, "st": st})
                if depth + 1 > max_depth:
                    truncated[0] = True
                    continue
                walk(path, depth + 1)
                continue
            budget[0] -= 1
            entries.append({"path": path, "depth": depth, "is_reg": stat.S_ISREG(mode), "st": st})

    walk(real_root, 0)
    return entries, truncated[0]


def _skill_symlink_escapes(
    real_target: str,
    skill_real: str,
    home_path: Path,
    *,
    allow_inside: bool = True,
    root_symlink: bool = False,
) -> bool:
    sr = os.path.realpath(skill_real)
    if allow_inside and (real_target == sr or real_target.startswith(sr.rstrip(os.sep) + os.sep)):
        return False
    home_s = os.path.realpath(str(home_path))
    for pre in SKILL_SYMLINK_ESCAPE_PREFIXES:
        if pre == "/root" and home_s == "/root":
            continue
        if real_target == pre or real_target.startswith(pre + "/"):
            return True
    subs = (".ssh",) if root_symlink else SKILL_ESCAPE_HOME_SUBDIRS
    for sub in subs:
        base = os.path.join(home_s, sub)
        if real_target == base or real_target.startswith(base + os.sep):
            return True
    return False


def _audit_skill_symlink(
    link_path: str,
    skill_real: str,
    home_path: Path,
    emit: Any,
    *,
    is_root: bool = False,
) -> None:
    try:
        target = os.readlink(link_path)
    except OSError:
        target = ""
    real_target = os.path.realpath(link_path)
    target_candidates = [real_target]
    if target and os.path.isabs(target):
        norm_target = os.path.normpath(target)
        if norm_target not in target_candidates:
            target_candidates.append(norm_target)
    if is_root:
        rel = os.path.basename(link_path.rstrip(os.sep)) or link_path
    else:
        try:
            rel = os.path.relpath(link_path, skill_real)
        except ValueError:
            rel = os.path.basename(link_path)
    if is_sensitive_path(link_path, home=home_path):
        shown = redact(target or real_target, 160)
        emit(
            HIGH, "skill_symlink_sensitive",
            f"AI agent skill symlink points to Tier-1 sensitive path: {rel}",
            link_path, f"symlink -> {shown} (target never opened)",
            {"target": shown},
        )
        return
    if any(
        _skill_symlink_escapes(
            t, skill_real, home_path,
            allow_inside=not is_root,
            root_symlink=is_root,
        )
        for t in target_candidates
    ):
        shown = redact(real_target or target, 160)
        emit(
            MEDIUM, "skill_symlink_suspicious",
            f"AI agent skill symlink escapes into high-risk location: {rel}",
            link_path, f"symlink -> {shown}",
            {"target": shown},
        )


def _detect_bundled_binary(head: bytes | None, filename: str) -> tuple:
    if not head:
        return None, ""
    if head.startswith(b"\x7fELF"):
        info = _parse_elf_header_bytes(head)
        return "ELF", (info or {}).get("arch", "")
    if head[:4] in MACHO_MAGICS:
        return "Mach-O", ""
    if head[:4] == b"\xca\xfe\xba\xbe":
        ext = os.path.splitext(filename)[1].lower()
        nfat = struct.unpack(">I", head[4:8])[0] if len(head) >= 8 else 0
        if ext != ".class" and 0 < nfat <= 32:
            return "Mach-O (fat)", ""
    if head.startswith(b"MZ"):
        ext = os.path.splitext(filename)[1].lower()
        if ext in PE_EXTS or b"PE\x00\x00" in head:
            return "PE", ""
    return None, ""


def _line_snippet(text: str, match: Any, max_len: int = 180) -> str:
    start = text.rfind("\n", 0, match.start()) + 1
    end = text.find("\n", match.end())
    if end < 0:
        end = len(text)
    return text[start:end].strip()[:max_len]


def _line_is_curl_exfil(line: str) -> bool:
    if not SKILL_CURL_WGET_RE.search(line) or not SKILL_URL_ANY_RE.search(line):
        return False
    if SKILL_CURL_UPLOAD_RE.search(line):
        return True
    if SKILL_CURL_DATA_RAW_RE.search(line) and SKILL_HTTP_ENV_CAPTURE_RE.search(line):
        return True
    return False


def _skill_http_allowed(host: str) -> bool:
    h = host.lower().rstrip(".")
    if h in SKILL_HTTP_ALLOW_HOSTS:
        return True
    for base in SKILL_HTTP_ALLOW_SUFFIXES:
        if h == base or h.endswith("." + base):
            return True
    return False


def _find_insecure_http_url(text: str) -> str:
    for m in SKILL_HTTP_URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;:)\"'`>]}")
        if not raw:
            continue
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or _skill_http_allowed(host):
            continue
        return sanitize_url(raw)
    return ""


def _strip_skill_script_comment_lines(text: str) -> str:
    kept: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("//"):
            continue
        if stripped.startswith("#") and not stripped.startswith("#!"):
            continue
        kept.append(raw)
    return "\n".join(kept)


def _analyze_skill_script(text: str) -> list:
    text = _strip_skill_script_comment_lines(text)
    out: list[tuple] = []

    m = SKILL_DOWNLOAD_EXEC_RE.search(text)
    if m is None:
        m = REVERSE_SHELL_RE.search(text)
    if m is None:
        m = MINER_ONLY_RE.search(text)
    if m is not None:
        out.append((
            HIGH, "skill_script_download_exec",
            "executes downloaded payload, reverse shell, or miner",
            _line_snippet(text, m),
        ))

    m = SKILL_BASE64_PIPE_RE.search(text)
    if m is None:
        mb = SKILL_B64_DECODE_RE.search(text)
        me = SKILL_EVAL_EXEC_RE.search(text)
        if mb is not None and me is not None:
            m = mb if mb.start() <= me.start() else me
    if m is not None:
        out.append((
            HIGH, "skill_script_obfuscated_exec",
            "uses obfuscated code execution",
            _line_snippet(text, m),
        ))

    m = SKILL_CRED_RE.search(text)
    if m is not None:
        out.append((
            HIGH, "skill_script_credential_access",
            "accesses credentials, key stores, or cloud metadata",
            _line_snippet(text, m),
        ))

    m = SKILL_PERSIST_RE.search(text)
    if m is None:
        m = SKILL_RC_WRITE_RE.search(text)
    if m is None:
        m = SKILL_AGENT_CFG_WRITE_RE.search(text)
    if m is not None:
        out.append((
            HIGH, "skill_script_persistence",
            "modifies persistence or agent configurations",
            _line_snippet(text, m),
        ))

    exfil_line = ""
    for line in text.splitlines():
        if _line_is_curl_exfil(line):
            exfil_line = line.strip()[:180]
            break
    if not exfil_line:
        m_env = SKILL_ENV_CAPTURE_RE.search(text)
        m_net = SKILL_NET_CALL_RE.search(text)
        if m_env is not None and m_net is not None:
            exfil_line = _line_snippet(text, m_env if m_env.start() <= m_net.start() else m_net)
    if exfil_line:
        out.append((
            MEDIUM, "skill_script_network_exfil",
            "exfiltrates files or environment data over the network",
            exfil_line,
        ))

    insecure_url = _find_insecure_http_url(text)
    if insecure_url:
        out.append((
            LOW, "skill_script_insecure_http",
            "uses plaintext remote HTTP",
            insecure_url,
        ))
    return out


def _is_negated_context(line: str, start: int, end: int) -> bool:
    context = line[:start] + " " + line[end:]
    return bool(SKILL_NEGATION_RE.search(context))


def _scan_skill_md_hidden_unicode(text: str) -> dict | None:
    bidi = sum(1 for c in text if ("\u202a" <= c <= "\u202e") or ("\u2066" <= c <= "\u2069"))
    tags = sum(1 for c in text if "\U000e0000" <= c <= "\U000e007f")
    body = text[1:] if text.startswith("\ufeff") else text
    zero_width = sum(1 for c in body if c in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"))
    if bidi or tags or zero_width >= 5:
        return {"bidi": bidi, "tag_chars": tags, "zero_width": zero_width}
    return None


def _scan_skill_md_risky(text: str) -> str:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        for rx in SKILL_MD_RISKY_PATTERNS:
            for m in rx.finditer(line):
                if _is_negated_context(line, m.start(), m.end()):
                    continue
                return line[:180]
    return ""


def _scan_skill_md_prompt_injection(text: str) -> str:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        for rx in SKILL_MD_INJECTION_PATTERNS:
            for m in rx.finditer(line):
                if _is_negated_context(line, m.start(), m.end()):
                    continue
                return line[:180]
    return ""


# --- Local GitHub provenance extraction (offline, zero credentials) --------
def normalize_github_slug(value: Any) -> str:
    """Normalize GitHub URL/SCP/shortcut forms into 'owner/repo', dropping userinfo/tokens."""
    if not isinstance(value, str):
        return ""
    raw = value.strip().strip("\"'")
    if not raw:
        return ""
    if raw.lower().startswith("git+"):
        raw = raw[4:]
    owner = ""
    repo = ""
    m = re.match(r"(?i)^github:([^/\s]+)/([^/\s?#]+?)/?$", raw)
    if m:
        owner, repo = m.group(1), m.group(2)
    else:
        m = re.match(r"(?i)^(?:[^@/\s]+@)?github\.com:([^/\s]+)/([^/\s?#]+?)(?:[/?#].*)?$", raw)
        if m:
            owner, repo = m.group(1), m.group(2)
        else:
            try:
                parsed = urllib.parse.urlsplit(raw)
            except ValueError:
                return ""
            if parsed.scheme.lower() not in GITHUB_URL_SCHEMES:
                return ""
            if (parsed.hostname or "").lower() != "github.com":
                return ""
            segs = [s for s in parsed.path.split("/") if s]
            if len(segs) < 2:
                return ""
            owner, repo = segs[0], segs[1]
    repo = re.sub(r"(?i)\.git$", "", repo)
    if not GITHUB_OWNER_RE.match(owner):
        return ""
    if repo in (".", "..") or not GITHUB_REPO_RE.match(repo):
        return ""
    return f"{owner}/{repo}"


def _unquote_fm_value(val: str) -> str:
    s = val.strip()
    if not s or s[0] in (">", "|"):
        return ""
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        s = s[1:-1]
    return s.strip()


def _parse_skill_frontmatter(text: str) -> dict:
    m = re.match(r"^(?:\ufeff)?---\s*\r?\n(.*?)\r?\n(?:---|\.\.\.)\s*(?:\r?\n|$)", text, re.S)
    if not m:
        return {}
    data: dict[str, str] = {}
    top_key = None
    for raw in m.group(1).splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        km = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", raw.strip())
        if not km:
            continue
        key = km.group(1).strip().lower()
        val = km.group(2).strip()
        if indent == 0:
            top_key = key
            if val:
                data[key] = _unquote_fm_value(val)
        elif top_key == "metadata" and val:
            data.setdefault(key, _unquote_fm_value(val))
    return data


def _parse_git_remote_config(text: str) -> str:
    remotes: dict[str, str] = {}
    order: list[str] = []
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        sec = re.match(r'^\[remote\s+"([^"]+)"\]\s*$', line)
        if sec:
            current = sec.group(1)
            if current not in order:
                order.append(current)
            continue
        if line.startswith("["):
            current = None
            continue
        if current is not None:
            kv = re.match(r"(?i)^url\s*=\s*(.+)$", line)
            if kv:
                slug = normalize_github_slug(kv.group(1).strip())
                if slug:
                    remotes.setdefault(current, slug)
    if "origin" in remotes:
        return remotes["origin"]
    for name in order:
        if name in remotes:
            return remotes[name]
    return ""


def _safe_git_config_path(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    if os.path.basename(path.rstrip(os.sep)) != "config":
        return False
    if is_sensitive_path(path):
        return False
    return True


def _github_from_git_dir(repo_dir: str) -> str:
    git_path = os.path.join(repo_dir, ".git")
    cfg_path = ""
    if os.path.isdir(git_path):
        cfg_path = os.path.join(git_path, "config")
    elif os.path.isfile(git_path):
        git_text = safe_read_text(git_path, max_bytes=4096, purpose="agent skill provenance")
        if git_text:
            gm = re.search(r"(?im)^\s*gitdir\s*:\s*(.+?)\s*$", git_text)
            if gm:
                gd = gm.group(1).strip().strip('"')
                if not os.path.isabs(gd):
                    gd = os.path.normpath(os.path.join(repo_dir, gd))
                if os.path.basename(gd.rstrip(os.sep)) == "config":
                    cfg_path = gd
                else:
                    cfg_path = os.path.join(gd, "config")
    if not _safe_git_config_path(cfg_path):
        return ""
    cfg_text = safe_read_text(cfg_path, max_bytes=64 * 1024, purpose="agent skill provenance")
    if not cfg_text:
        return ""
    return _parse_git_remote_config(cfg_text)


def _slug_from_lock_entry(entry: Any) -> str:
    if isinstance(entry, str):
        return normalize_github_slug(entry)
    if not isinstance(entry, dict):
        return ""
    for key in ("source", "repo", "repository", "sourceUrl", "url"):
        val = entry.get(key)
        if isinstance(val, dict):
            val = val.get("url") or val.get("repository")
        if isinstance(val, str) and val.strip():
            slug = normalize_github_slug(val)
            if slug:
                return slug
    return ""


def _github_from_skill_lock_data(data: Any, names: set) -> str:
    if not isinstance(data, dict):
        return ""
    node = data.get("skills")
    if isinstance(node, dict):
        for name in sorted(names):
            if name in node:
                slug = _slug_from_lock_entry(node[name])
                if slug:
                    return slug
    elif isinstance(node, list):
        for item in node:
            if not isinstance(item, dict):
                continue
            item_names = set()
            for key in ("name", "skill", "skillName", "id"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    item_names.add(val.strip())
            for key in ("dir", "path"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    item_names.add(os.path.basename(val.rstrip("/")))
            if item_names & names:
                slug = _slug_from_lock_entry(item)
                if slug:
                    return slug
    return ""


def _github_from_skill_lock(skill_real: str, names: set, home_path: Path) -> str:
    candidates = [
        home_path / ".agents" / ".skill-lock.json",
        Path(skill_real) / ".skill-lock.json",
        Path(skill_real).parent / ".skill-lock.json",
    ]
    seen: set = set()
    for cand in candidates:
        ap = os.path.abspath(str(cand))
        if ap in seen:
            continue
        seen.add(ap)
        if not os.path.isfile(ap):
            continue
        data = safe_load_json(ap, max_bytes=1024 * 1024, purpose="agent skill provenance")
        if data is None:
            continue
        slug = _github_from_skill_lock_data(data, names)
        if slug:
            return slug
    return ""


def _is_builtin_skill_path(skill_real: str) -> bool:
    for pre in SKILL_BUILTIN_PREFIXES:
        p = pre.rstrip("/")
        if skill_real == p or skill_real.startswith(p + os.sep):
            return True
    return False


def extract_skill_provenance(skill_real: str, names: list, home: Path | None = None) -> tuple:
    """Return (github_slug, source). Never stores or returns raw URLs or credentials."""
    home_path = Path(home) if home is not None else HOME
    skill_real = os.path.realpath(skill_real)

    # 1. Nearest .git/config within 6 parent levels (strictly stopping before HOME and /)
    candidate = skill_real
    home_real = os.path.realpath(str(home_path))
    for _ in range(7):
        if not candidate or candidate == os.sep or os.path.realpath(candidate) == home_real:
            break
        slug = _github_from_git_dir(candidate)
        if slug:
            return slug, "git_remote"
        parent = os.path.dirname(candidate.rstrip(os.sep))
        if not parent or parent == candidate:
            break
        candidate = parent

    skill_md_path = os.path.join(skill_real, "SKILL.md")
    md_text = safe_read_text(skill_md_path, max_bytes=256 * 1024, purpose="agent skill provenance")
    fm = _parse_skill_frontmatter(md_text or "")
    candidate_names = {n for n in names if isinstance(n, str) and n.strip()}
    fm_name = fm.get("name", "").strip()
    if fm_name:
        candidate_names.add(fm_name)

    # 2. .skill-lock.json (home, skill root, parent)
    slug = _github_from_skill_lock(skill_real, candidate_names, home_path)
    if slug:
        return slug, "skill_lock"

    # 3. package.json
    pkg_path = os.path.join(skill_real, "package.json")
    if os.path.isfile(pkg_path):
        data = safe_load_json(pkg_path, max_bytes=1024 * 1024, purpose="agent skill provenance")
        if isinstance(data, dict):
            repo = data.get("repository")
            if isinstance(repo, dict):
                repo = repo.get("url")
            for val in (repo, data.get("homepage")):
                if isinstance(val, str) and val.strip():
                    slug = normalize_github_slug(val)
                    if slug:
                        return slug, "package_json"

    # 4. SKILL.md frontmatter
    for key in GITHUB_FRONTMATTER_KEYS:
        val = fm.get(key)
        if val:
            slug = normalize_github_slug(val)
            if slug:
                return slug, "skill_frontmatter"

    # 5. Builtin/system directory
    if _is_builtin_skill_path(skill_real):
        return "", "builtin"

    # 6. Local-only fallback
    return "", "local_only"


def audit_agent_skills(
    findings: list,
    extra_dirs: list | None = None,
    home: Path | None = None,
) -> dict:
    """Discover and statically audit installed AI agent skills (100% offline)."""
    skills = discover_agent_skills(extra_dirs=extra_dirs, home=home)
    home_path = Path(home) if home is not None else HOME
    emitted: set = set()
    total_files = 0

    for skill in skills:
        real = skill["realpath"]
        self_scanner = bool(skill.get("self_scanner"))
        local_static = [0]

        def emit(
            severity: str,
            code: str,
            title: str,
            path: str,
            detail: str,
            evidence: dict | None = None,
        ) -> None:
            key = (real, path, code)
            if key in emitted:
                return
            emitted.add(key)
            findings.append(make_finding(
                severity, "agent", code, title,
                path=path, detail=detail, evidence=evidence,
            ))
            local_static[0] += 1

        names = {skill.get("name", ""), os.path.basename(real.rstrip(os.sep))}
        for alias in skill.get("aliases", []):
            names.add(os.path.basename(alias.rstrip(os.sep)))
        names.discard("")

        slug, source = extract_skill_provenance(real, sorted(names), home_path)
        skill["github_repo"] = slug
        skill["source"] = source
        skill["skill_md"] = os.path.isfile(os.path.join(real, "SKILL.md"))
        skill["repo_status"] = ""

        # A. Symlinks (including skill root aliases; run even under --strict-privacy)
        for alias in skill.get("aliases", []):
            if os.path.islink(alias):
                _audit_skill_symlink(alias, real, home_path, emit, is_root=True)

        entries, truncated = _walk_skill_tree(real)
        file_entries = [e for e in entries if e.get("is_reg") or e.get("is_link")]
        total_files += len(file_entries)
        script_count = 0

        for ent in entries:
            if ent.get("is_link"):
                _audit_skill_symlink(ent["path"], real, home_path, emit)

        for ent in entries:
            if not ent.get("is_reg"):
                continue
            p = ent["path"]
            fn = os.path.basename(p)
            st = ent["st"]
            head = safe_read_head(p, 64)

            # B. Bundled binaries (run even under --strict-privacy)
            if not self_scanner and head:
                fmt, arch = _detect_bundled_binary(head, fn)
                if fmt == "ELF":
                    elf_info = inspect_elf_header(p)
                    if elf_info:
                        arch = elf_info.get("arch", arch)
                if fmt:
                    is_high = fn.startswith(".") or fn.lower() in KNOWN_MALWARE_FILENAMES
                    sha = safe_sha256(p)
                    sha_prefix = (sha or "")[:12] or "n/a"
                    emit(
                        HIGH if is_high else MEDIUM,
                        "skill_binary_untrusted",
                        f"Bundled {fmt} binary inside AI agent skill: {fn}",
                        p,
                        f"format={fmt} arch={arch or 'n/a'} size={st.st_size} sha256={sha_prefix}",
                        {
                            "format": fmt,
                            "arch": arch or "",
                            "size": st.st_size,
                            "sha256_prefix": sha_prefix,
                        },
                    )

            # C. Skill scripts (skipped under --strict-privacy, skipped for self-scanner)
            if not self_scanner:
                ext = os.path.splitext(fn)[1].lower()
                is_script = ext in SKILL_SCRIPT_EXTS or sniff_kind(p) == "script"
                if is_script:
                    script_count += 1
                    text = safe_read_text(p, max_bytes=256 * 1024, purpose="agent skill scripts")
                    if text:
                        for sev, code, phrase, snippet in _analyze_skill_script(text):
                            emit(
                                sev, code,
                                f"AI agent skill script {phrase}: {fn}",
                                p,
                                f"matched: {redact(snippet, 160)}",
                            )

        # D. SKILL.md audit (skipped under --strict-privacy, skipped for self-scanner)
        if not self_scanner and skill["skill_md"]:
            md_path = os.path.join(real, "SKILL.md")
            md_text = safe_read_text(md_path, max_bytes=512 * 1024, purpose="agent skill instructions")
            if md_text:
                uni = _scan_skill_md_hidden_unicode(md_text)
                if uni:
                    emit(
                        HIGH, "skill_md_hidden_unicode",
                        "AI agent SKILL.md contains hidden/bidirectional Unicode characters",
                        md_path,
                        f"bidi={uni['bidi']} tag_chars={uni['tag_chars']} zero_width={uni['zero_width']}",
                        uni,
                    )
                risky = _scan_skill_md_risky(md_text)
                if risky:
                    emit(
                        HIGH, "skill_md_risky_command",
                        "AI agent SKILL.md instructs risky shell commands",
                        md_path,
                        f"line: {redact(risky, 160)}",
                    )
                inj = _scan_skill_md_prompt_injection(md_text)
                if inj:
                    emit(
                        MEDIUM, "skill_md_prompt_injection",
                        "AI agent SKILL.md contains prompt-injection or covert exfiltration cues",
                        md_path,
                        f"line: {redact(inj, 160)}",
                    )

        skill["file_count"] = len(file_entries)
        skill["script_count"] = script_count
        skill["truncated"] = bool(truncated)
        skill["static_finding_count"] = local_static[0]

    by_source: dict[str, int] = {}
    for s in skills:
        src = s.get("source", "local_only")
        by_source[src] = by_source.get(src, 0) + 1
    summary = {
        "total": len(skills),
        "self_scanner": sum(1 for s in skills if s.get("self_scanner")),
        "with_github_repo": sum(1 for s in skills if s.get("github_repo")),
        "local_only": sum(1 for s in skills if s.get("source") == "local_only"),
        "by_source": dict(sorted(by_source.items())),
        "by_trust_tier": {},
        "files_checked": total_files,
        "truncated_skills": sum(1 for s in skills if s.get("truncated")),
        "static_findings": sum(int(s.get("static_finding_count", 0)) for s in skills),
    }
    return {"summary": summary, "skills": skills}


# ===========================================================================
# Section 6: Timeline & Read-Only Baseline --diff
# ===========================================================================
def build_timeline(center_ts: float, window_min: int = 30) -> dict:
    lo = center_ts - window_min * 60
    hi = center_ts + window_min * 60
    events = []
    watch_dirs = [
        "/etc/systemd/system", "/etc/cron.d", "/var/spool/cron/crontabs",
        "/tmp", "/var/tmp", "/dev/shm", "/etc/ssh", str(HOME / ".ssh"),
    ]
    for d in watch_dirs:
        if not os.path.isdir(d):
            continue
        try:
            for entry in os.scandir(d):
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if lo <= st.st_mtime <= hi:
                    events.append({
                        "ts": st.st_mtime,
                        "ts_str": fmt_ts(st.st_mtime),
                        "kind": "file_mtime",
                        "path": entry.path,
                    })
        except OSError:
            continue
    events.sort(key=lambda e: e["ts"])
    return {
        "center": fmt_ts(center_ts),
        "window_min": window_min,
        "events": events[:80],
    }


def extract_snapshot(
    findings: list,
    systemd_units: list,
    cron_files: list,
    preload_entries: list,
    modules: list,
    suid_paths: list,
    listeners: list,
    containers: list,
    passwd_info: dict,
    auth_keys: list,
    package_snapshot_items: list | None = None,
    agent_skill_items: list | None = None,
    scan_time: str = "",
) -> dict:
    """Compact zero-secret baseline snapshot for --diff comparisons."""
    snap: dict[str, Any] = {
        "version": VERSION,
        "systemd_units": sorted(set(systemd_units)),
        "cron_files": sorted(set(cron_files)),
        "ld_so_preload": sorted(set(preload_entries)),
        "kernel_modules": sorted(set(modules)),
        "suid_binaries": sorted(set(suid_paths)),
        "listeners": sorted(set(listeners)),
        "containers": sorted(set(containers)),
        "uid0_users": sorted(set(passwd_info.get("uid0_users", []))),
        "shell_users": sorted(set(passwd_info.get("shell_users", []))),
        "authorized_keys": sorted(set(auth_keys)),
        "agent_skills": sorted(set(agent_skill_items or [])),
        "finding_keys": sorted(set(
            f"{f['severity']}:{f['code']}:{f.get('path', '')}"
            for f in findings if f.get("category") != "packages"
        )),
    }
    if scan_time:
        snap["scan_time"] = scan_time
    if package_snapshot_items is not None:
        snap["packages"] = sorted(set(package_snapshot_items))
        snap["package_finding_keys"] = sorted(set(
            f"{f['severity']}:{f['code']}:{f.get('evidence', {}).get('pkg_key', f['title'])}"
            for f in findings if f.get("category") == "packages"
        ))
    return snap


def compute_baseline_diff(prev_snap: dict, curr_snap: dict) -> dict:
    diff: dict[str, Any] = {}
    keys = [
        "systemd_units", "cron_files", "ld_so_preload", "kernel_modules",
        "suid_binaries", "listeners", "containers", "uid0_users",
        "shell_users", "authorized_keys", "agent_skills", "finding_keys",
    ]
    notes: list[str] = []
    prev_has_pkg = "packages" in prev_snap
    curr_has_pkg = "packages" in curr_snap
    if prev_has_pkg and curr_has_pkg:
        keys.extend(["packages", "package_finding_keys"])
    elif prev_has_pkg != curr_has_pkg:
        notes.append("Package inventory & CVE diff skipped because only one snapshot enabled --packages.")
    total_added = 0
    total_removed = 0
    for k in keys:
        old_set = set(prev_snap.get(k, []) or [])
        new_set = set(curr_snap.get(k, []) or [])
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)
        if added or removed:
            diff[k] = {"added": added, "removed": removed}
            total_added += len(added)
            total_removed += len(removed)
    res: dict[str, Any] = {"total_added": total_added, "total_removed": total_removed, "changes": diff}
    if notes:
        res["notes"] = notes
    return res


def _load_packages_module() -> Any:
    pkg_path = Path(__file__).resolve().parent / "packages.py"
    mod = sys.modules.get("linux_scan_packages")
    if mod is not None:
        return mod
    spec = importlib.util.spec_from_file_location("linux_scan_packages", pkg_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load packages module from {pkg_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["linux_scan_packages"] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_skill_repos_module() -> Any:
    """Lazy-load scripts/skill_repos.py only when skill-repo checks are enabled."""
    repos_path = Path(__file__).resolve().parent / "skill_repos.py"
    mod = sys.modules.get("linux_scan_skill_repos")
    if mod is not None:
        return mod
    spec = importlib.util.spec_from_file_location("linux_scan_skill_repos", repos_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load skill_repos module from {repos_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["linux_scan_skill_repos"] = mod
    spec.loader.exec_module(mod)
    return mod


# ===========================================================================
# Main orchestrator & output formatting
# ===========================================================================
def run_scan(args: argparse.Namespace) -> dict:
    global STRICT_PRIVACY
    t0 = time.monotonic()
    prev_strict = STRICT_PRIVACY
    STRICT_PRIVACY = bool(args.strict_privacy)
    _reset_run_state()
    try:
        return _run_scan_inner(args, t0)
    finally:
        STRICT_PRIVACY = prev_strict


def _run_scan_inner(args: argparse.Namespace, t0: float) -> dict:

    scan_wall_str = fmt_ts(time.time())
    warnings = []
    if not IS_LINUX:
        warnings.append(f"Host OS is {platform.system()}, not Linux; Linux-specific /proc, systemd, and kernel probes were skipped.")

    findings: list[dict] = []
    recent_items: list[dict] = []
    recent_cutoff = time.time() - max(1, args.since_days) * 86400

    # Targeted --around or --file mode
    if args.around or args.file:
        center = None
        if args.around:
            center = parse_ts(args.around)
        elif args.file:
            fm = file_meta(args.file)
            if fm:
                center = fm["mtime"]
        tl = build_timeline(center, args.window) if center else {"error": "Could not resolve target timestamp", "events": []}
        return {
            "meta": {
                "version": VERSION,
                "hostname": socket.gethostname(),
                "user": TARGET_USER,
                "uid": UID,
                "root": UID == 0,
                "os": platform.system(),
                "strict_privacy": STRICT_PRIVACY,
                "scan_time": scan_wall_str,
                "duration_sec": round(time.monotonic() - t0, 2),
                "warnings": warnings,
            },
            "baseline": {},
            "timelines": [tl],
            "findings": [],
        }

    # Run independent scan sections. Full scan is enabled by default:
    # --deep, --packages, and --check-skill-repos are submitted to IO_POOL so
    # they overlap with host probes; each worker returns its own finding list.
    deep_findings: list[dict] = []
    deep_future = IO_POOL.submit(run_deep_package_verify, deep_findings) if args.deep else None
    deep_pkg: dict[str, Any] = {"ran": False}

    baseline, passwd_info, auth_keys = scan_baseline(findings, recent_cutoff)

    packages_future = None
    packages_report = None
    package_snapshot_items = None
    package_counts = None
    if getattr(args, "packages", False):
        pkg_mod = _load_packages_module()
        pkg_ctx = pkg_mod.ScanContext(
            home=HOME,
            target_uid=TARGET_UID,
            target_gid=TARGET_GID,
            target_user=TARGET_USER,
            euid=UID,
            version=VERSION,
            is_linux=IS_LINUX,
            strict_privacy=STRICT_PRIVACY,
            offline=bool(getattr(args, "offline", False)),
            verbose=bool(getattr(args, "verbose", False)),
            os_release=dict(baseline.get("os_release") or {}),
            kernel_release=str(baseline.get("kernel") or ""),
            run_cmd=run_cmd,
            run_user_cmd=run_user_cmd,
            safe_read_text=safe_read_text,
            safe_read_bytes=safe_read_bytes,
            safe_load_json=safe_load_json,
            safe_read_go_buildinfo=safe_read_go_buildinfo,
            redact=redact,
            make_finding=make_finding,
            record_skipped_tier2=_record_skipped_tier2,
        )
        packages_future = IO_POOL.submit(pkg_mod.run_package_audit, pkg_ctx)

    preload_entries = scan_ld_preload(findings)
    systemd_units = scan_systemd(findings, recent_cutoff, recent_items)
    cron_files = scan_cron(findings, recent_cutoff, recent_items)
    scan_init_udev_motd(findings, recent_cutoff, recent_items)
    scan_shell_rc_and_path(findings)

    # Kernel modules & taint
    modules_txt = safe_read_text("/proc/modules", max_bytes=256 * 1024, purpose="/proc/modules", allow_in_strict=True) or ""
    modules = parse_proc_modules(modules_txt, findings, baseline.get("kernel", "")) if modules_txt else []
    taint_val = baseline.get("kernel_tainted")
    if isinstance(taint_val, int) and taint_val > 0:
        taint_flags = decode_kernel_taint(taint_val)
        if taint_flags:
            baseline["kernel_taint_flags"] = taint_flags

    suid_paths = scan_suid_and_caps(findings)

    staging_stats = scan_staging_areas(findings, recent_cutoff, recent_items)
    web_checked = 0
    for wr in WEBROOT_DIRS:
        if os.path.isdir(wr):
            web_checked += scan_webroot_dir(wr, findings)

    proc_stats = scan_running_processes(findings)
    listeners = scan_network(findings)
    containers = scan_containers(findings, baseline.get("in_container", False))
    scan_shell_history(findings)
    scan_git_and_ai_agents(findings)

    agent_skills_report = audit_agent_skills(
        findings,
        extra_dirs=list(getattr(args, "skill_dir", []) or []),
    )
    repo_check = None
    repo_future = None
    if getattr(args, "check_skill_repos", False):
        repos_mod = _load_skill_repos_module()
        repo_future = IO_POOL.submit(
            repos_mod.check_skill_repos,
            agent_skills_report["skills"],
            version=VERSION,
            offline=bool(getattr(args, "offline", False)),
            strict_privacy=STRICT_PRIVACY,
            verbose=bool(getattr(args, "verbose", False)),
            make_finding=make_finding,
            record_skipped_tier2=_record_skipped_tier2,
        )

    # Merge parallel full-scan stage findings on the main thread only.
    if deep_future is not None:
        deep_pkg = deep_future.result()
        findings.extend(deep_findings)
    if packages_future is not None:
        packages_report, pkg_findings, package_snapshot_items, package_counts = packages_future.result()
        findings.extend(pkg_findings)
    if repo_future is not None:
        repo_check, repo_findings = repo_future.result()
        findings.extend(repo_findings)
        agent_skills_report["repo_check"] = repo_check
        tiers: dict[str, int] = {}
        for s in agent_skills_report["skills"]:
            tier = str((s.get("trust") or {}).get("trust_tier") or "")
            if tier:
                tiers[tier] = tiers.get(tier, 0) + 1
        agent_skills_report["summary"]["by_trust_tier"] = dict(sorted(tiers.items()))
    agent_skill_snapshot_items = [
        f"{s['realpath']} [{s.get('github_repo') or s.get('source') or 'local_only'}]"
        for s in agent_skills_report["skills"]
    ]

    # Remove internal os_release dict copy from baseline output to keep baseline schema clean
    baseline.pop("os_release", None)

    # Sort findings deterministically by severity, category, path, code, title
    findings.sort(key=lambda f: (
        SEV_ORDER.get(f["severity"], 9), f["category"], f.get("path", ""), f.get("code", ""), f.get("title", "")
    ))

    # Auto-timeline around up to 2 HIGH findings with timestamps (package findings have ts=None)
    timelines = []
    if not args.no_auto_timeline:
        seen_centers = []
        for f in findings:
            if f["severity"] == HIGH and f.get("ts"):
                ts = float(f["ts"])
                if all(abs(ts - c) > 1800 for c in seen_centers):
                    seen_centers.append(ts)
                    timelines.append(build_timeline(ts, args.window))
                if len(seen_centers) >= 2:
                    break

    snapshot = extract_snapshot(
        findings, systemd_units, cron_files, preload_entries,
        modules, suid_paths, listeners, containers, passwd_info, auth_keys,
        package_snapshot_items=package_snapshot_items,
        agent_skill_items=agent_skill_snapshot_items,
        scan_time=scan_wall_str,
    )

    diff_result = None
    if args.diff:
        prev = safe_load_json(args.diff, max_bytes=8 * 1024 * 1024, purpose="baseline diff", allow_in_strict=True)
        if isinstance(prev, dict) and isinstance(prev.get("snapshot"), dict):
            diff_result = compute_baseline_diff(prev["snapshot"], snapshot)
        else:
            diff_result = {"error": f"Could not load valid baseline snapshot from {args.diff}"}

    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in (HIGH, MEDIUM, LOW, INFO)}
    # Verdict Isolation: unpatched package CVEs / distro EOL never falsely trigger "Likely Compromised"
    intrusion_high = sum(1 for f in findings if f["severity"] == HIGH and f.get("category") != "packages")
    if intrusion_high > 0:
        verdict = "Likely Compromised"
    elif counts[HIGH] > 0 or counts[MEDIUM] > 0:
        verdict = "Needs Manual Review"
    else:
        verdict = "No Compromise Detected"

    with _STATE_LOCK:
        skipped = sorted(_SKIPPED_TIER2)
        blocked = sorted(_BLOCKED_READS)

    meta_out: dict[str, Any] = {
        "version": VERSION,
        "hostname": socket.gethostname(),
        "user": TARGET_USER,
        "uid": UID,
        "root": UID == 0,
        "os": platform.system(),
        "strict_privacy": STRICT_PRIVACY,
        "scan_time": scan_wall_str,
        "deep": bool(args.deep),
        "packages": bool(getattr(args, "packages", False)),
        "skill_repos": bool(getattr(args, "check_skill_repos", False)),
        "check_skill_repos": bool(getattr(args, "check_skill_repos", False)),
        "since_days": args.since_days,
        "duration_sec": round(time.monotonic() - t0, 2),
        "credential_files_opened": 0,
        "blocked_reads": blocked,
        "skipped_tier2": skipped,
        "warnings": warnings,
        "verdict": verdict,
        "counts": counts,
        "stats": {
            "processes_inspected": proc_stats["inspected"],
            "processes_unreadable_exe": proc_stats["unreadable_exe"],
            "staging_files_checked": staging_stats["files_checked"],
            "staging_truncated": staging_stats["truncated"],
            "webroot_files_checked": web_checked,
            "systemd_units": len(systemd_units),
            "cron_files": len(cron_files),
            "listeners": len(listeners),
            "containers": len(containers),
            "kernel_modules": len(modules),
            "agent_skills": len(agent_skills_report.get("skills", [])),
            "deep_package_verify": deep_pkg,
        },
    }
    if packages_report is not None:
        meta_out["packages_mode"] = packages_report.get("mode", "offline")
        if package_counts is not None:
            meta_out["package_counts"] = package_counts
    if repo_check is not None:
        meta_out["skill_repos_mode"] = repo_check.get("mode", "offline")

    result: dict[str, Any] = {
        "meta": meta_out,
        "baseline": baseline,
        "findings": findings,
        "recent": sorted(recent_items, key=lambda x: x["ts"], reverse=True)[:40],
        "timelines": timelines,
        "snapshot": snapshot,
        "diff": diff_result,
        "agent_skills": agent_skills_report,
    }
    if packages_report is not None:
        result["packages"] = packages_report
    return result


def _skill_text_sort_key(skill: dict) -> tuple:
    try:
        flagged = int(skill.get("static_finding_count", 0) or 0) > 0
    except (TypeError, ValueError):
        flagged = False
    linked = bool(skill.get("github_repo"))
    try:
        scripted = int(skill.get("script_count", 0) or 0) > 0
    except (TypeError, ValueError):
        scripted = False
    if flagged:
        rank = 0
    elif linked:
        rank = 1
    elif scripted:
        rank = 2
    else:
        rank = 3
    return (
        rank,
        str(skill.get("name") or "").lower(),
        str(skill.get("realpath") or ""),
    )


def format_text(report: dict, verbose: bool = False) -> str:
    meta = report["meta"]
    base = report.get("baseline", {})
    findings = report.get("findings", [])
    mode_label = "strict-privacy" if meta["strict_privacy"] else "standard"
    pkg_block = report.get("packages")
    if pkg_block:
        mode_label += f" + packages({pkg_block.get('mode', 'offline')})"
    rc_block = (report.get("agent_skills") or {}).get("repo_check")
    if rc_block:
        mode_label += f" + skill-repos({rc_block.get('mode', 'offline')})"
    lines = [
        f"=== Linux Server Security Scan v{meta['version']} ===",
        f"Host: {meta['hostname']} | User: {meta['user']} (root={meta['root']}) | Mode: {mode_label} | Time: {meta['duration_sec']}s",
    ]
    if base:
        lines.append(
            f"OS: {base.get('distro', '?')} | Kernel: {base.get('kernel', '?')} ({base.get('arch', '?')}) | "
            f"Virt: {base.get('virtualization', '?')} | Container: {base.get('container_type', 'none')}"
        )
        lines.append(
            f"Controls: SELinux={base.get('selinux')} | AppArmor={base.get('apparmor')} | "
            f"Firewall={base.get('firewall')} | ASLR={base.get('aslr')} | UID0={base.get('uid0_users')}"
        )
    if meta.get("warnings"):
        for w in meta["warnings"]:
            lines.append(f"WARNING: {w}")
    if "counts" in meta:
        c = meta["counts"]
        lines.append(
            f"Verdict: {meta.get('verdict')} (HIGH: {c['high']} | MEDIUM: {c['medium']} | LOW: {c['low']}) | Credential files opened: 0"
        )
    if meta.get("skipped_tier2"):
        lines.append(f"Skipped Tier-2 (--strict-privacy): {', '.join(meta['skipped_tier2'])}")

    lines.append("")
    shown = [f for f in findings if verbose or f["severity"] in (HIGH, MEDIUM)]
    low_hidden = 0 if verbose else sum(1 for f in findings if f["severity"] == LOW)
    if not shown:
        lines.append("No HIGH or MEDIUM findings detected.")
    else:
        lines.append("--- Findings ---")
        for f in shown:
            p = f" ({f['path']})" if f.get("path") else ""
            ts = f" [{f['ts_str']}]" if f.get("ts_str") else ""
            lines.append(f"[{f['severity'].upper()}] [{f['category']}] {f['title']}{p}{ts}")
            if f.get("detail"):
                lines.append(f"    {f['detail']}")
    if low_hidden > 0:
        lines.append(f"\n({low_hidden} LOW finding(s) omitted; pass --verbose or --format json to view all.)")

    if report.get("packages"):
        pkg = report["packages"]
        pstats = pkg.get("stats", {})
        osh = pkg.get("os_health", {})
        lines.append("\n--- Package Inventory & Updates ---")
        lines.append(
            f"Mode: {pkg.get('mode')} | Installed: {pstats.get('total_installed', 0)} | "
            f"Vulnerable: {pstats.get('total_vulns', 0)} | "
            f"OS Security Updates: {pstats.get('total_os_security_updates', 0)} | "
            f"Outdated: {pstats.get('total_outdated', 0)} | "
            f"Deprecated/Disabled: {pstats.get('total_deprecated', 0) + pstats.get('total_disabled', 0)} | "
            f"Errors: {len(pkg.get('errors', []))}"
        )
        if osh.get("distro"):
            cache_s = f"{osh['pkg_cache_age_days']}d" if osh.get("pkg_cache_age_days") is not None else "n/a"
            lines.append(
                f"OS Health: {osh.get('distro')} {osh.get('version_id', '')} "
                f"(EOL={osh.get('eol_status', 'unknown')}{', ' + osh['eol_date'] if osh.get('eol_date') else ''}) | "
                f"Reboot Required={osh.get('reboot_required', False)} | Cache Age={cache_s}"
            )
        by_eco = pstats.get("by_ecosystem", {})
        if by_eco:
            for eco_name, ec in sorted(by_eco.items()):
                extra = []
                if ec.get("deprecated") or ec.get("disabled"):
                    extra.append(f"deprecated={ec.get('deprecated', 0)}/disabled={ec.get('disabled', 0)}")
                if ec.get("truncated"):
                    extra.append(f"truncated={ec['truncated']}")
                suffix = f" ({', '.join(extra)})" if extra else ""
                lines.append(
                    f"  [{eco_name}] installed={ec.get('installed', 0)} "
                    f"outdated={ec.get('outdated', 0)} vulns={ec.get('vulns', 0)}{suffix}"
                )
        updates = pkg.get("updates", [])
        if updates:
            shown_upd = updates if verbose else updates[:25]
            lines.append(f"Available Updates ({len(shown_upd)} of {len(updates)} shown):")
            for u in shown_upd:
                sec_tag = " [SECURITY]" if u.get("security") else ""
                lines.append(
                    f"  - [{u.get('ecosystem')}] {u.get('name')} {u.get('version') or '(new)'} -> {u.get('latest_version')}{sec_tag}"
                )
            if not verbose and len(updates) > 25:
                lines.append(f"  ... ({len(updates) - 25} more updates omitted; pass --verbose to view all)")
        for note in pkg.get("coverage_notes", []):
            lines.append(f"Note: {note}")
        for err in pkg.get("errors", []):
            lines.append(f"Error [{err.get('source', '?')}]: {err.get('error', '')}")
        if verbose and pkg.get("inventory"):
            lines.append(f"Full Inventory ({len(pkg['inventory'])} items):")
            for item in pkg["inventory"]:
                lines.append(
                    f"  * [{item.get('ecosystem')}] {item.get('name')}=={item.get('raw_version')} "
                    f"(source={item.get('source')}, status={item.get('status')})"
                )

    skills_report = report.get("agent_skills") or {}
    skills = skills_report.get("skills", [])
    rc = skills_report.get("repo_check")
    if skills or rc:
        ssum = skills_report.get("summary", {})
        lines.append("\n## Agent Skills & GitHub Provenance")
        mode_s = f" | Repo check: {rc.get('mode')}" if rc else ""
        lines.append(
            f"Discovered: {ssum.get('total', len(skills))} | "
            f"With GitHub repo: {ssum.get('with_github_repo', 0)} | "
            f"Self-scanner: {ssum.get('self_scanner', 0)}{mode_s}"
        )
        for s in sorted(skills, key=_skill_text_sort_key):
            repo = s.get("github_repo") or "local_only"
            source = s.get("source") or "local_only"
            info = f"  - {s.get('name')} | source={source} | repo={repo}"
            extras = []
            if s.get("self_scanner"):
                extras.append("self-scanner")
            trust = s.get("trust")
            if trust:
                extras.append(f"status={trust.get('status')}")
                if trust.get("trust_tier"):
                    extras.append(f"stars={trust.get('stars')} tier={trust.get('trust_tier')}")
            elif s.get("repo_status"):
                extras.append(f"status={s['repo_status']}")
            if s.get("static_finding_count"):
                extras.append(f"static_findings={s['static_finding_count']}")
            if extras:
                info += " | " + " | ".join(extras)
            lines.append(info)
        if rc:
            notes = list(rc.get("coverage_notes", []))
            has_rate_note = any("rate limit" in str(n).lower() for n in notes)
            if rc.get("rate_limited") and not has_rate_note:
                lines.append("Note: GitHub API rate limit reached; remaining repository checks were halted.")
            for note in notes:
                lines.append(f"Note: {note}")

    if report.get("diff"):
        d = report["diff"]
        lines.append("\n--- Baseline Diff ---")
        if "error" in d:
            lines.append(f"ERROR: {d['error']}")
        else:
            lines.append(f"Added: {d['total_added']} | Removed: {d['total_removed']}")
            for n in d.get("notes", []):
                lines.append(f"Note: {n}")
            for k, ch in d.get("changes", {}).items():
                for a in ch.get("added", [])[:10]:
                    lines.append(f"  + [{k}] {a}")
                for r in ch.get("removed", [])[:10]:
                    lines.append(f"  - [{k}] {r}")

    if report.get("timelines"):
        lines.append("\n--- Timelines ---")
        for tl in report["timelines"]:
            lines.append(f"Center: {tl.get('center', '?')} (+/-{tl.get('window_min', 30)}m) — {len(tl.get('events', []))} event(s)")
            for ev in tl.get("events", [])[:15]:
                lines.append(f"  {ev['ts_str']} [{ev['kind']}] {ev['path']}")

    return redact_known("\n".join(lines))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only, secret-safe Linux Server & Cloud VPS security triage scanner."
    )
    p.add_argument("--strict-privacy", action="store_true",
                   help="Skip all Tier-2 text/history/cmdline reads; metadata, /proc links & sockets only.")
    p.add_argument("--verbose", action="store_true", help="Include all LOW findings in text output.")
    p.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text).")
    p.add_argument("--deep", action="store_true", default=True,
                   help="Run OS package checksum verification (dpkg -V / rpm -Va / apk audit) [default: enabled].")
    p.add_argument("--no-deep", dest="deep", action="store_false",
                   help="Disable OS package checksum verification.")
    p.add_argument("--packages", action="store_true", default=True,
                   help="Audit installed OS & language packages for CVEs, pending security updates, kernel reboot, and distro EOL [default: enabled].")
    p.add_argument("--no-packages", dest="packages", action="store_false",
                   help="Disable package inventory, CVE, OS update, reboot, and distro EOL auditing.")
    p.add_argument("--offline", action="store_true",
                   help="Force zero network calls for package and skill-repo checks (local inventory, cached OS updates, reboot & EOL checks only).")
    p.add_argument("--skill-dir", action="append", default=[], metavar="PATH",
                   help="Extra AI agent skill directory or parent directory containing skills with SKILL.md (repeatable).")
    p.add_argument("--check-skill-repos", action="store_true", default=True,
                   help="Unauthenticated GitHub API check of discovered AI agent skills' upstream repository health and star count [default: enabled; disabled under --offline or --strict-privacy].")
    p.add_argument("--no-skill-repos", "--no-check-skill-repos", dest="check_skill_repos", action="store_false",
                   help="Disable GitHub repository health/star checks for discovered AI agent skills.")
    p.add_argument("--since-days", type=int, default=14, help="Recent persistence/modification window in days (default: 14).")
    p.add_argument("--no-auto-timeline", action="store_true", help="Skip automatic +/-30m timeline expansion on HIGH findings.")
    p.add_argument("--around", type=str, default="", help="Targeted timeline around 'YYYY-MM-DD HH:MM:SS'.")
    p.add_argument("--file", type=str, default="", help="Targeted timeline around a file's mtime.")
    p.add_argument("--window", type=int, default=30, help="Timeline window in minutes (default: 30).")
    p.add_argument("--diff", type=str, default="", help="Compare current scan snapshot against a prior --format json file.")
    return p


def main(argv: list | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    report = run_scan(args)
    if args.format == "json":
        out = redact_known(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        out = format_text(report, verbose=args.verbose)
    print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
