"""Offline unit tests for scripts/packages.py and --packages integration in scripts/scan.py.

Run: python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import datetime
import importlib.util
import io
import json
import os
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCAN_PATH = ROOT / "scripts" / "scan.py"
PACKAGES_PATH = ROOT / "scripts" / "packages.py"

if "scan" in sys.modules:
    scan = sys.modules["scan"]
else:
    _s_spec = importlib.util.spec_from_file_location("scan", SCAN_PATH)
    scan = importlib.util.module_from_spec(_s_spec)
    sys.modules["scan"] = scan
    _s_spec.loader.exec_module(scan)

_p_spec = importlib.util.spec_from_file_location("linux_scan_packages", PACKAGES_PATH)
packages = importlib.util.module_from_spec(_p_spec)
sys.modules["linux_scan_packages"] = packages
_p_spec.loader.exec_module(packages)


def _encode_uvarint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_go_buildinfo_payload(go_ver: str, mod_info: str, inline: bool = True) -> bytes:
    flags = 0x02 if inline else 0x00
    hdr = packages.GO_BUILDINFO_MAGIC + bytes([8, flags]) + (b"\x00" * 16)
    if not inline:
        return hdr + (b"\x00" * 32)
    gv_b = go_ver.encode("utf-8")
    framed_mod = (
        packages.GO_MODINFO_SENTINEL_START
        + mod_info.encode("utf-8")
        + packages.GO_MODINFO_SENTINEL_END
    )
    return hdr + _encode_uvarint(len(gv_b)) + gv_b + _encode_uvarint(len(framed_mod)) + framed_mod


def _build_elf64_with_go_section(buildinfo_blob: bytes) -> bytes:
    """Construct a minimal valid 64-bit little-endian ELF with a .go.buildinfo section."""
    shstrtab = b"\x00.shstrtab\x00.go.buildinfo\x00"
    ehdr_size = 64
    sec1_off = ehdr_size
    sec1_sz = len(shstrtab)
    # Align sec2 to 16 bytes
    sec2_off = (sec1_off + sec1_sz + 15) & ~15
    pad1 = b"\x00" * (sec2_off - (sec1_off + sec1_sz))
    sec2_sz = len(buildinfo_blob)
    shoff = (sec2_off + sec2_sz + 15) & ~15
    pad2 = b"\x00" * (shoff - (sec2_off + sec2_sz))

    e_ident = b"\x7fELF" + bytes([2, 1, 1]) + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,       # ET_EXEC
        62,      # EM_X86_64
        1,       # EV_CURRENT
        0,       # e_entry
        0,       # e_phoff
        shoff,   # e_shoff
        0,       # e_flags
        64,      # e_ehsize
        56,      # e_phentsize
        0,       # e_phnum
        64,      # e_shentsize
        3,       # e_shnum (null, .shstrtab, .go.buildinfo)
        1,       # e_shstrndx
    )

    def _sh64(name_idx: int, sh_type: int, sh_off: int, sh_sz: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_idx, sh_type, 0, 0, sh_off, sh_sz, 0, 0, 1, 0)

    sh_null = _sh64(0, 0, 0, 0)
    sh_str = _sh64(1, 3, sec1_off, sec1_sz)        # .shstrtab at offset 1
    sh_go = _sh64(11, 1, sec2_off, sec2_sz)        # .go.buildinfo at offset 11
    return ehdr + shstrtab + pad1 + buildinfo_blob + pad2 + sh_null + sh_str + sh_go


def _build_stripped_elf64_with_pt_load(buildinfo_blob: bytes) -> bytes:
    """Construct a GNU-stripped 64-bit ELF (e_shnum=0, e_shoff=0) with a writable PT_LOAD segment."""
    ehdr_size = 64
    phent_size = 56
    phoff = ehdr_size
    seg_off = 128
    pad = b"\x00" * (seg_off - (ehdr_size + phent_size))
    seg_data = (b"\x00" * 32) + buildinfo_blob + (b"\x00" * 32)

    e_ident = b"\x7fELF" + bytes([2, 1, 1]) + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2, 62, 1, 0,
        phoff,   # e_phoff
        0,       # e_shoff = 0 (stripped!)
        0, 64, phent_size,
        1,       # e_phnum = 1
        64,
        0,       # e_shnum = 0 (stripped!)
        0,
    )
    # Elf64_Phdr: p_type=1 (PT_LOAD), p_flags=0x6 (PF_R|PF_W), p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
    phdr = struct.pack("<IIQQQQQQ", 1, 0x6, seg_off, 0x400000, 0x400000, len(seg_data), len(seg_data), 0x1000)
    return ehdr + phdr + pad + seg_data


def _make_ctx(
    home: Path,
    *,
    os_release: dict | None = None,
    kernel_release: str = "6.8.0-51-generic",
    strict_privacy: bool = False,
    offline: bool = False,
    verbose: bool = False,
    run_cmd_fn=None,
    run_user_cmd_fn=None,
) -> packages.ScanContext:
    default_cmd = lambda cmd, timeout=15.0: (-1, "", "mocked")
    return packages.ScanContext(
        home=home,
        target_uid=os.getuid(),
        target_gid=os.getgid(),
        target_user="tester",
        euid=os.getuid(),
        version="1.1.1",
        is_linux=True,
        strict_privacy=strict_privacy,
        offline=offline,
        verbose=verbose,
        os_release=os_release or {"ID": "ubuntu", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04.1 LTS"},
        kernel_release=kernel_release,
        run_cmd=run_cmd_fn or default_cmd,
        run_user_cmd=run_user_cmd_fn or default_cmd,
        safe_read_text=scan.safe_read_text,
        safe_read_bytes=scan.safe_read_bytes,
        safe_load_json=scan.safe_load_json,
        safe_read_go_buildinfo=scan.safe_read_go_buildinfo,
        redact=scan.redact,
        make_finding=scan.make_finding,
        record_skipped_tier2=scan._record_skipped_tier2,
    )


class TestHttpsAllowlistAndVersionMath(unittest.TestCase):
    def test_https_allowlist_and_redirect_validation(self):
        for host in packages.ALLOWED_HTTPS_HOSTS:
            url = f"https://{host}/test"
            self.assertEqual(packages._validate_https_url(url), url)

        for bad in (
            "http://api.osv.dev/v1/querybatch",
            "file:///etc/passwd",
            "https://evil.example.com/api",
            "https://api.osv.dev.evil.com/v1",
            "https://user:secret@api.osv.dev/v1",
            "https://api.osv.dev:8443/v1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                packages._validate_https_url(bad)

        handler = packages._AllowlistRedirectHandler()
        orig_req = urllib.request.Request("https://pypi.org/pypi/requests/json")
        # Valid redirect on allowlist passes validation
        redir_ok = handler.redirect_request(orig_req, None, 302, "Found", {}, "https://pypi.org/pypi/requests/json/")
        self.assertIsNotNone(redir_ok)
        # Cross-host or HTTP downgrade redirect MUST raise ValueError
        for bad_target in ("https://attacker.invalid/pwn", "http://pypi.org/pypi/requests/json"):
            with self.assertRaises(ValueError):
                handler.redirect_request(orig_req, None, 302, "Found", {}, bad_target)

    def test_version_comparison_and_brew_revisions(self):
        self.assertEqual(packages._compare_versions("1.2.3", "1.2.4"), -1)
        self.assertEqual(packages._compare_versions("v1.2.0", "1.2"), 0)
        self.assertEqual(packages._compare_versions("2.0.0-rc1", "2.0.0"), -1)
        self.assertEqual(packages._compare_versions("2.0.0-alpha2", "2.0.0-beta1"), -1)
        self.assertEqual(packages._compare_versions("1.5.0", "1.4.9"), 1)
        for uncomp in ("latest", "HEAD", "(devel)", "^1.2.3", "v0.0.0-20240101120000-abcdef123456"):
            self.assertIsNone(packages._compare_versions(uncomp, "1.2.3"), uncomp)

        self.assertEqual(packages._compare_brew_versions("3.1.0", "3.1.0", 1), -1)
        self.assertEqual(packages._compare_brew_versions("3.1.0_1", "3.1.0", 1), 0)
        self.assertEqual(packages._compare_brew_versions("3.1.0_2", "3.1.0", 1), 1)

    def test_cvss_v3_calculator(self):
        self.assertEqual(
            packages.compute_cvss_v3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8,
        )
        self.assertEqual(
            packages.compute_cvss_v3_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H"),
            9.9,
        )
        self.assertEqual(
            packages.compute_cvss_v3_score("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            4.6,
        )
        self.assertEqual(
            packages.compute_cvss_v3_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            0.0,
        )
        self.assertIsNone(packages.compute_cvss_v3_score("NOT_A_VECTOR"))


class TestOsCollectorsUpdatesRebootAndEol(unittest.TestCase):
    def test_dpkg_rpm_apk_pacman_parsers_and_osv_mapping(self):
        # Debian dpkg with binary != source and +b1 binNMU
        dpkg_out = (
            "install ok installed\tlibssl3\t3.0.11-1~deb12u2+b1\topenssl\t3.0.11-1~deb12u2\n"
            "deinstall ok config-files\toldpkg\t1.0-1\toldpkg\t1.0-1\n"
        )
        disp, osv_eco, note = packages.resolve_osv_distro_ecosystem({"ID": "debian", "VERSION_ID": "12"})
        self.assertEqual((disp, osv_eco, note), ("Debian", "Debian:12", ""))
        recs = packages.parse_dpkg_query_output(dpkg_out, disp, osv_eco)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["name"], "libssl3")
        self.assertEqual(recs[0]["osv_name"], "openssl")
        self.assertEqual(recs[0]["osv_version"], "3.0.11-1~deb12u2")

        # Ubuntu Pro ESM detection
        esm_recs = packages.parse_dpkg_query_output(
            "install ok installed\topenssh-server\t1:8.2p1-4ubuntu0.11+esm2\topenssh\t1:8.2p1-4ubuntu0.11+esm2\n",
            "Ubuntu", "",
        )
        self.assertTrue(packages.detect_ubuntu_esm(esm_recs, apt_sources_dir="/nonexistent"))
        _, esm_eco, _ = packages.resolve_osv_distro_ecosystem({"ID": "ubuntu", "VERSION_ID": "20.04"}, esm_active=True)
        self.assertEqual(esm_eco, "Ubuntu:Pro:20.04:LTS")

        # Derivative distro does not guess upstream ID
        _, mint_eco, mint_note = packages.resolve_osv_distro_ecosystem({"ID": "linuxmint", "VERSION_ID": "22"})
        self.assertEqual(mint_eco, "")
        self.assertIn("derivative", mint_note)

        # RPM Rocky Linux (epoch (none) vs 1, gpg-pubkey skipped, binary RPM name preserved)
        rpm_out = (
            "gpg-pubkey\t(none)\t1234abcd-5678\t\n"
            "glibc\t(none)\t2.34-100.el9\tglibc-2.34-100.el9.src.rpm\n"
            "openssl-libs\t1\t3.0.7-24.el9\topenssl-3.0.7-24.el9.src.rpm\n"
        )
        r_recs = packages.parse_rpm_qa_output(rpm_out, "Rocky Linux", "Rocky Linux:9")
        self.assertEqual(len(r_recs), 2)
        self.assertEqual(r_recs[0]["osv_name"], "glibc")
        self.assertEqual(r_recs[0]["osv_version"], "0:2.34-100.el9")
        self.assertEqual(r_recs[0]["raw_version"], "2.34-100.el9")
        self.assertEqual(r_recs[1]["osv_name"], "openssl-libs")
        self.assertEqual(r_recs[1]["osv_version"], "1:3.0.7-24.el9")

        # Alpine /lib/apk/db/installed parser
        apk_txt = "P:libcrypto3\nV:3.3.0-r0\no:openssl\n\nP:musl\nV:1.2.5-r0\n\n"
        a_recs = packages.parse_apk_installed_text(apk_txt, "Alpine", "Alpine:v3.20")
        self.assertEqual(len(a_recs), 2)
        self.assertEqual(a_recs[0]["osv_name"], "openssl")
        self.assertEqual(a_recs[1]["osv_name"], "musl")

        # Arch Linux pacman -> osv_ecosystem MUST be "" so querybatch never sends invalid "Arch Linux"
        _, arch_eco, arch_note = packages.resolve_osv_distro_ecosystem({"ID": "arch"})
        self.assertEqual(arch_eco, "")
        self.assertIn("Arch Linux", arch_note)
        p_recs = packages.parse_pacman_q_output("openssl 3.3.1-1\nbash 5.2.026-2\n")
        self.assertEqual(len(p_recs), 2)
        self.assertEqual(p_recs[0]["osv_ecosystem"], "")
        self.assertFalse(packages.is_valid_osv_ecosystem("Arch Linux"))

    def test_apt_dnf_apk_cached_updates_and_kernel_reboot_and_eol(self):
        # apt-get -s --with-new-pkgs output: existing [old] upgrade + new-ABI kernel package WITHOUT [old]
        apt_out = (
            "Inst libssl3:amd64 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n"
            "Inst linux-image-6.8.0-52-generic (6.8.0-52.53 Ubuntu:24.04/noble-security [amd64])\n"
            "Inst htop [3.3.0-4] (3.3.0-5 Ubuntu:24.04/noble-updates [amd64])\n"
        )
        upds = packages.parse_apt_sim_output(apt_out, "Ubuntu")
        self.assertEqual(len(upds), 3)
        sec = [u["name"] for u in upds if u["security"]]
        reg = [u["name"] for u in upds if not u["security"]]
        self.assertEqual(sec, ["libssl3", "linux-image-6.8.0-52-generic"])
        self.assertEqual(reg, ["htop"])

        # dnf -C check-update
        dnf_out = "openssl-libs.x86_64  1:3.0.7-28.el9_4  baseos\nvim-minimal.x86_64  2:8.2.2637-20.el9  baseos\n"
        du = packages.parse_dnf_check_update_output(dnf_out, "Rocky Linux", security_names={"openssl-libs"})
        self.assertEqual(len(du), 2)
        self.assertTrue(du[0]["security"])
        self.assertFalse(du[1]["security"])

        # apk version -l '<'
        au = packages.parse_apk_version_output("Installed:                                Available:\nmusl-1.2.4-r1                         < 1.2.4-r2\n")
        self.assertEqual(len(au), 1)
        self.assertEqual((au[0]["name"], au[0]["version"], au[0]["latest_version"]), ("musl", "1.2.4-r1", "1.2.4-r2"))

        # Same-flavor kernel reboot detection (ignores meta-package & mismatched cloud flavor)
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            ctx = _make_ctx(Path(td), kernel_release="6.8.0-51-generic")
            os_recs = [
                packages.make_record(ecosystem="Ubuntu", name="linux-image-generic", version="6.8.0.52.53", source="dpkg"),
                packages.make_record(ecosystem="Ubuntu", name="linux-image-6.8.0-1099-aws", version="6.8.0-1099.100", source="dpkg"),
                packages.make_record(ecosystem="Ubuntu", name="linux-image-6.8.0-51-generic", version="6.8.0-51.52", source="dpkg"),
            ]
            with mock.patch("shutil.which", return_value=None):
                req, latest, _ = packages.detect_pending_kernel_reboot(
                    ctx, os_recs, reboot_required_path=str(Path(td) / "none")
                )
                self.assertFalse(req)
                self.assertEqual(latest, "6.8.0-51-generic")

                # Add newer same-flavor kernel -> triggers reboot_required!
                os_recs.append(packages.make_record(
                    ecosystem="Ubuntu", name="linux-image-6.8.0-52-generic", version="6.8.0-52.53", source="dpkg"
                ))
                req2, latest2, reason2 = packages.detect_pending_kernel_reboot(
                    ctx, os_recs, reboot_required_path=str(Path(td) / "none")
                )
                self.assertTrue(req2)
                self.assertEqual(latest2, "6.8.0-52-generic")
                self.assertIn("6.8.0-52-generic", reason2)

        # Offline Distro EOL table (Ubuntu 20.04 standard EOL vs ESM active, Debian 12 LTS)
        today = datetime.date(2026, 12, 20)
        u20_std = packages.evaluate_distro_eol({"ID": "ubuntu", "VERSION_ID": "20.04"}, esm_active=False, today=today)
        self.assertEqual(u20_std["eol_status"], "eol_critical")
        u20_esm = packages.evaluate_distro_eol({"ID": "ubuntu", "VERSION_ID": "20.04"}, esm_active=True, today=today)
        self.assertEqual(u20_esm["eol_status"], "supported")
        deb12 = packages.evaluate_distro_eol({"ID": "debian", "VERSION_ID": "12"}, today=today)
        self.assertEqual(deb12["eol_status"], "supported")


class TestGoElfBuildinfoAndLanguageCollectors(unittest.TestCase):
    def test_pure_python_elf_go_buildinfo_section_and_stripped_pt_load(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            h = Path(td)
            gobin = h / "go/bin"
            gobin.mkdir(parents=True)

            # 1. Standard ELF with .go.buildinfo section
            blob1 = _build_go_buildinfo_payload(
                "go1.22.1",
                "path\tgithub.com/caddyserver/caddy/v2/cmd/caddy\nmod\tgithub.com/caddyserver/caddy/v2\tv2.8.4\th1:xyz\n",
            )
            b1 = gobin / "caddy"
            b1.write_bytes(_build_elf64_with_go_section(blob1))
            os.chmod(b1, 0o755)

            # 2. GNU-stripped ELF (e_shnum=0) with writable PT_LOAD segment sharing same Go 1.22.1 stdlib
            blob2 = _build_go_buildinfo_payload(
                "go1.22.1",
                "mod\tgithub.com/Azure/azure-sdk-for-go/sdk/azidentity\tv1.6.0\n",
            )
            b2 = gobin / "aztool"
            b2.write_bytes(_build_stripped_elf64_with_pt_load(blob2))
            os.chmod(b2, 0o755)

            ctx = _make_ctx(h)
            errors: list = []
            with mock.patch("shutil.which", return_value=None), mock.patch.dict(os.environ, {"GOPATH": ""}, clear=False):
                # Patch /usr/local/bin iteration by mocking Path.is_dir only on /usr/local/bin via collect_go_packages
                orig_is_dir = Path.is_dir
                with mock.patch.object(
                    Path, "is_dir", autospec=True,
                    side_effect=lambda p: False if str(p) == "/usr/local/bin" else orig_is_dir(p),
                ):
                    raw_recs = packages.collect_go_packages(ctx, errors)

            dedup = packages.deduplicate_records(raw_recs)
            by_name = {r["name"]: r for r in dedup}
            self.assertIn("github.com/caddyserver/caddy/v2", by_name)
            self.assertEqual(by_name["github.com/caddyserver/caddy/v2"]["osv_version"], "v2.8.4")
            self.assertIn("github.com/Azure/azure-sdk-for-go/sdk/azidentity", by_name)
            self.assertIn("stdlib", by_name)
            self.assertEqual(by_name["stdlib"]["osv_version"], "1.22.1")
            # Both embedding binaries are attributed on the shared stdlib record
            self.assertEqual(sorted(by_name["stdlib"]["sources"]), ["go-elf:aztool", "go-elf:caddy"])
            self.assertEqual(
                packages.escape_go_module_path("github.com/Azure/azure-sdk"),
                "github.com/!azure/azure-sdk",
            )

    def test_python_node_rust_ruby_composer_linuxbrew_collectors(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            h = Path(td)

            # Python dist-info + pipx + uv + conda (pypi vs conda-forge)
            di = h / ".local/lib/python3.12/site-packages/Requests_Toolbelt-1.0.0.dist-info"
            di.mkdir(parents=True)
            (di / "METADATA").write_text("Metadata-Version: 2.1\nName: Requests_Toolbelt\nVersion: 1.0.0\n")

            px = h / ".local/pipx/venvs/black"
            px.mkdir(parents=True)
            (px / "pipx_metadata.json").write_text(json.dumps({"main_package": {"package": "Black", "package_version": "24.3.0"}}))

            uvt = h / ".local/share/uv/tools/ruff"
            uvt.mkdir(parents=True)
            (uvt / "uv-receipt.toml").write_text('[tool]\nrequirements = [{ name = "ruff", version = "0.6.1" }]\n')

            cmeta = h / "miniforge3/conda-meta"
            cmeta.mkdir(parents=True)
            (cmeta / "urllib3-2.0.0.json").write_text(json.dumps({"name": "urllib3", "version": "2.0.0", "channel": "pypi"}))
            (cmeta / "numpy-1.26.4.json").write_text(json.dumps({"name": "numpy", "version": "1.26.4", "channel": "conda-forge"}))

            # Node: ~/.npm-global (@scope/pkg), ~/.local/share/pnpm, ~/.bun/install/global (resolved + range)
            npm_sc = h / ".npm-global/lib/node_modules/@anthropic-ai/claude-code"
            npm_sc.mkdir(parents=True)
            (npm_sc / "package.json").write_text(json.dumps({"name": "@anthropic-ai/claude-code", "version": "1.0.5"}))

            pnpm_pkg = h / ".local/share/pnpm/global/5/node_modules/typescript"
            pnpm_pkg.mkdir(parents=True)
            (pnpm_pkg / "package.json").write_text(json.dumps({"name": "typescript", "version": "5.5.4"}))

            bun_root = h / ".bun/install/global"
            (bun_root / "node_modules/zod").mkdir(parents=True)
            (bun_root / "package.json").write_text(json.dumps({"dependencies": {"zod": "^3.22.0", "unres": "^1.0.0"}}))
            (bun_root / "node_modules/zod/package.json").write_text(json.dumps({"name": "zod", "version": "3.22.4"}))

            # Rust .crates2.json (registry vs git)
            (h / ".cargo").mkdir()
            (h / ".cargo/.crates2.json").write_text(json.dumps({
                "installs": {
                    "ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)": {},
                    "myfork 0.1.0 (git+https://github.com/example/myfork#abcdef)": {},
                }
            }))

            # PHP Composer global composer.lock + secret auth.json next to it (auth.json MUST NOT be opened!)
            comp_dir = h / ".config/composer"
            comp_dir.mkdir(parents=True)
            (comp_dir / "auth.json").write_text('{"github-oauth":{"github.com":"ghp_secret12345678901234567890"}}')
            (comp_dir / "composer.lock").write_text(json.dumps({
                "packages": [
                    {"name": "Laravel/Installer", "version": "v5.8.0"},
                    {"name": "acme/devpkg", "version": "dev-main"},
                ]
            }))

            # Linuxbrew Cellar
            cellar_f = h / ".linuxbrew/Cellar/jq/1.7.1_1"
            cellar_f.mkdir(parents=True)
            (cellar_f / "INSTALL_RECEIPT.json").write_text(json.dumps({"source": {"tap": "homebrew/core"}}))

            def fake_user_cmd(cmd, timeout=15.0):
                if cmd[:2] == ["gem", "list"]:
                    return 0, "rails (7.1.3, 7.1.2)\njson (default: 2.7.1)\n", ""
                return -1, "", ""

            ctx = _make_ctx(h, run_user_cmd_fn=fake_user_cmd)
            errs: list = []
            notes: list = []

            orig_is_dir = Path.is_dir
            sys_skip = {"/usr/local/lib", "/usr/local/lib/node_modules", "/usr/lib/node_modules", "/home/linuxbrew/.linuxbrew/Cellar", "/opt/conda", "/opt/miniforge3", "/opt/miniconda3", "/opt/anaconda3"}
            with mock.patch.object(
                Path, "is_dir", autospec=True,
                side_effect=lambda p: False if str(p) in sys_skip else orig_is_dir(p),
            ), mock.patch("shutil.which", side_effect=lambda b: "/usr/bin/gem" if b == "gem" else None), mock.patch.dict(
                os.environ, {"CONDA_PREFIX": "", "PNPM_HOME": ""}, clear=False
            ):
                py_recs = packages.collect_python_packages(ctx, errs)
                node_recs = packages.collect_node_packages(ctx, set(), errs)
                rust_recs = packages.collect_rust_packages(ctx)
                rb_comp_recs = packages.collect_rubygems_and_composer(ctx, errs)
                brew_recs = packages.collect_linuxbrew(ctx, notes)

            py_map = {r["name"]: r for r in py_recs}
            self.assertEqual(py_map["requests-toolbelt"]["osv_ecosystem"], "PyPI")
            self.assertEqual(py_map["black"]["version"], "24.3.0")
            self.assertEqual(py_map["ruff"]["version"], "0.6.1")
            self.assertEqual(py_map["urllib3"]["osv_ecosystem"], "PyPI")
            self.assertEqual(py_map["numpy"]["ecosystem"], "Conda")
            self.assertEqual(py_map["numpy"]["status"], "unsupported")

            node_map = {r["name"]: r for r in node_recs}
            self.assertEqual(node_map["@anthropic-ai/claude-code"]["version"], "1.0.5")
            self.assertEqual(node_map["typescript"]["source"], "pnpm-global")
            self.assertEqual(node_map["zod"]["version"], "3.22.4")
            self.assertEqual(node_map["unres"]["status"], "unknown_version")

            rust_map = {r["name"]: r for r in rust_recs}
            self.assertEqual(rust_map["ripgrep"]["osv_ecosystem"], "crates.io")
            self.assertEqual(rust_map["myfork"]["status"], "unsupported")

            rc_map = {r["name"]: r for r in rb_comp_recs}
            self.assertEqual(rc_map["rails"]["version"], "7.1.3")
            self.assertEqual(rc_map["Laravel/Installer"]["osv_version"], "5.8.0")
            self.assertEqual(rc_map["acme/devpkg"]["status"], "unknown_version")

            self.assertEqual(len(brew_recs), 1)
            self.assertEqual(brew_recs[0]["raw_version"], "1.7.1_1")
            self.assertTrue(any("Linuxbrew" in n for n in notes))


class TestOsvMultiSchemaAndVerdictIsolation(unittest.TestCase):
    def test_osv_batch_chunking_priority_sorting_and_multi_distro_filtering(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            ctx = _make_ctx(Path(td))
            recs = [
                # 502 packages to force >500 batch chunking (2 POST calls)
                packages.make_record(
                    ecosystem="Debian", name="libssl3", source_pkg="openssl",
                    version="3.0.11-1~deb12u1", source="dpkg",
                    osv_ecosystem="Debian:12", osv_name="openssl", osv_version="3.0.11-1~deb12u1",
                ),
                packages.make_record(
                    ecosystem="Rocky Linux", name="openssl-libs", source_pkg="openssl",
                    version="1:3.0.7-24.el9", source="rpm",
                    osv_ecosystem="Rocky Linux:9", osv_name="openssl-libs", osv_version="1:3.0.7-24.el9",
                ),
                packages.make_record(
                    ecosystem="PyPI", name="requests", version="2.31.0", source="pip-dist-info",
                    osv_ecosystem="PyPI", osv_name="requests", osv_version="2.31.0",
                ),
            ]
            for idx in range(500):
                recs.append(packages.make_record(
                    ecosystem="PyPI", name=f"dummy-{idx}", version="1.0.0", source="pip-dist-info",
                    osv_ecosystem="PyPI", osv_name=f"dummy-{idx}", osv_version="1.0.0",
                ))

            batch_calls = []
            fetched_ids = []

            def fake_https_json(url, *, method="GET", payload=None, **kwargs):
                if url == "https://api.osv.dev/v1/querybatch":
                    batch_calls.append(len(payload["queries"]))
                    out = []
                    for q in payload["queries"]:
                        pkg = q["package"]
                        if pkg["ecosystem"] == "Debian:12" and pkg["name"] == "openssl":
                            out.append({"vulns": [
                                {"id": "DEBIAN-CVE-2010-4756", "modified": "2024-01-01T00:00:00Z"},  # unfixed + unimportant
                                {"id": "DEBIAN-CVE-2019-9999", "modified": "2024-01-01T00:00:00Z"},  # unfixed no-dsa
                                {"id": "DEBIAN-CVE-2025-1111", "modified": "2026-01-01T00:00:00Z"},  # fixable CVSS 7.5
                                {"id": "DEBIAN-CVE-2011-0001", "modified": "2020-01-01T00:00:00Z"},  # will exceed cap
                            ]})
                        elif pkg["ecosystem"] == "Rocky Linux:9":
                            out.append({"vulns": [{"id": "RLSA-2024:6783", "modified": "2025-01-01T00:00:00Z"}]})
                        elif pkg["ecosystem"] == "PyPI" and pkg["name"] == "requests":
                            out.append({"vulns": [
                                {"id": "GHSA-9wx4-h78v-vm56", "modified": "2025-05-01T00:00:00Z"},
                                {"id": "PYSEC-2099-overflow", "modified": "2025-01-01T00:00:00Z"},
                            ]})
                        else:
                            out.append({"vulns": []})
                    return {"results": out}

                vid = urllib.parse.unquote(url.rsplit("/", 1)[-1])
                fetched_ids.append(vid)
                if vid == "RLSA-2024:6783":
                    # Real Rocky Linux format: severity ONLY in summary prefix, CVE in upstream
                    return {
                        "id": vid,
                        "summary": "Important: openssl security update",
                        "upstream": ["CVE-2024-6119"],
                        "affected": [{
                            "package": {"ecosystem": "Rocky Linux:9", "name": "openssl-libs"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-28.el9_4"}]}],
                        }],
                    }
                if vid == "GHSA-9wx4-h78v-vm56":
                    return {
                        "id": vid,
                        "summary": "Requests session verify bypass",
                        "aliases": ["CVE-2024-35195"],
                        "database_specific": {"severity": "MODERATE"},
                        "affected": [{
                            "package": {"ecosystem": "PyPI", "name": "requests"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
                        }],
                    }
                if vid == "DEBIAN-CVE-2025-1111":
                    # Real Debian format: summary=None, text in details, CVE in upstream, urgency="not yet assigned" -> CVSS
                    return {
                        "id": vid,
                        "summary": None,
                        "details": "Buffer over-read in X.509 parser allows remote DoS. Extra details follow.",
                        "upstream": ["CVE-2025-1111"],
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
                        "affected": [{
                            "package": {"ecosystem": "Debian:12", "name": "openssl"},
                            "ecosystem_specific": {"urgency": "not yet assigned"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.11-1~deb12u2"}]}],
                        }],
                    }
                if vid == "DEBIAN-CVE-2019-9999":
                    # Unfixed Debian tracker item (no "fixed" event) -> filtered!
                    return {
                        "id": vid,
                        "details": "Minor issue with no DSA planned.",
                        "upstream": ["CVE-2019-9999"],
                        "affected": [{
                            "package": {"ecosystem": "Debian:12", "name": "openssl"},
                            "ecosystem_specific": {"urgency": "low"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    }
                if vid == "DEBIAN-CVE-2010-4756":
                    return {
                        "id": vid,
                        "details": "Disputed glob issue.",
                        "affected": [{
                            "package": {"ecosystem": "Debian:12", "name": "openssl"},
                            "ecosystem_specific": {"urgency": "unimportant"},
                            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
                        }],
                    }
                return {"id": vid, "withdrawn": "2025-01-01T00:00:00Z"}

            stats = {"distro_unfixed_skipped": 0, "distro_negligible_skipped": 0, "osv_detail_truncated": 0}
            notes: list = []
            errs: list = []
            # Cap MAX_OSV_DETAIL_FETCHES at 5 so 2 of our 7 unique IDs overflow (1 Tier-B 2010, or verify ordering!)
            with mock.patch.object(packages, "_https_json", side_effect=fake_https_json), mock.patch.object(
                packages, "MAX_OSV_DETAIL_FETCHES", 5
            ):
                findings = packages.query_osv_vulnerabilities(ctx, recs, stats, notes, errs)

            # 503 unique queries -> 2 batches (500 + 3)
            self.assertEqual(batch_calls, [500, 3])
            # Tier-A advisories (GHSA, PYSEC, RLSA) + newest Debian CVE (2025, 2019) MUST be fetched BEFORE 2011 & 2010!
            self.assertEqual(
                set(fetched_ids),
                {"GHSA-9wx4-h78v-vm56", "PYSEC-2099-overflow", "RLSA-2024:6783", "DEBIAN-CVE-2025-1111", "DEBIAN-CVE-2019-9999"},
            )
            # Also verify deterministic _advisory_sort_key ordering (including modified descending tie-break)
            sample_order = [
                k for k, _ in sorted([
                    ("DEBIAN-CVE-2010-4756", "2024-01-01T00:00:00Z"),
                    ("DEBIAN-CVE-2025-0001", "2025-02-01T00:00:00Z"),
                    ("DEBIAN-CVE-2025-0002", "2025-09-01T00:00:00Z"),
                    ("RLSA-2024:6783", "2025-01-01T00:00:00Z"),
                    ("GHSA-9wx4-h78v-vm56", "2025-05-01T00:00:00Z"),
                ], key=packages._advisory_sort_key)
            ]
            self.assertEqual(
                sample_order,
                ["GHSA-9wx4-h78v-vm56", "RLSA-2024:6783", "DEBIAN-CVE-2025-0002", "DEBIAN-CVE-2025-0001", "DEBIAN-CVE-2010-4756"],
            )
            self.assertEqual(stats["distro_unfixed_skipped"], 1)
            self.assertEqual(stats["osv_detail_truncated"], 2)

            by_code = {}
            for f in findings:
                by_code.setdefault(f["code"], []).append(f)
            # RLSA Important -> HIGH, DEBIAN-CVE-2025-1111 CVSS 7.5 -> HIGH
            self.assertEqual(len(by_code.get("pkg_vuln_high", [])), 2)
            # GHSA MODERATE -> MEDIUM
            self.assertEqual(len(by_code.get("pkg_vuln_medium", [])), 1)
            # 2 older Tier-B Debian tracker items truncated -> aggregated into SINGLE LOW finding!
            self.assertEqual(len(by_code.get("os_vuln_detail_truncated", [])), 1)
            self.assertEqual(by_code["os_vuln_detail_truncated"][0]["severity"], scan.LOW)

            deb_high = [f for f in by_code["pkg_vuln_high"] if "Debian" in f["title"]][0]
            self.assertIn("CVE-2025-1111", deb_high["title"])
            self.assertIn("Buffer over-read in X.509 parser", deb_high["detail"])

    def test_verdict_isolation_offline_strict_privacy_diff_and_error_degradation(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            h = Path(td)
            b1 = Path(td) / "base_no_pkg.json"
            b2 = Path(td) / "base_with_pkg.json"

            # 1. Strict-privacy + --packages makes ZERO HTTP calls and records package_network_queries
            with mock.patch.object(packages, "_https_request", side_effect=AssertionError("Network forbidden!")):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = scan.main(["--strict-privacy", "--packages", "--no-skill-repos", "--no-auto-timeline", "--format", "json"])
                self.assertEqual(rc, 0)
                rep_strict = json.loads(buf.getvalue())
                self.assertEqual(rep_strict["packages"]["mode"], "strict-privacy-offline")
                self.assertIn("package_network_queries", rep_strict["meta"]["skipped_tier2"])
                self.assertEqual(rep_strict["meta"]["credential_files_opened"], 0)

            # 2. --packages --offline makes ZERO HTTP calls
            with mock.patch.object(packages, "_https_request", side_effect=AssertionError("Network forbidden!")):
                buf_off = io.StringIO()
                with redirect_stdout(buf_off):
                    rc = scan.main(["--packages", "--offline", "--no-skill-repos", "--no-auto-timeline", "--format", "json"])
                self.assertEqual(rc, 0)
                rep_off = json.loads(buf_off.getvalue())
                self.assertEqual(rep_off["packages"]["mode"], "offline")
                self.assertIn("packages", rep_off["snapshot"])

            # 3. --diff toggle safety (comparing scan without --packages vs scan with --packages)
            buf_nopkg = io.StringIO()
            with redirect_stdout(buf_nopkg):
                scan.main(["--strict-privacy", "--no-packages", "--no-skill-repos", "--no-auto-timeline", "--format", "json"])
            rep_nopkg = json.loads(buf_nopkg.getvalue())
            b1.write_text(json.dumps(rep_nopkg), encoding="utf-8")

            diff_toggle = scan.compute_baseline_diff(rep_nopkg["snapshot"], rep_off["snapshot"])
            self.assertNotIn("packages", diff_toggle["changes"])
            self.assertTrue(any("--packages" in n for n in diff_toggle.get("notes", [])))

            # Comparing two --packages snapshots detects added package & new CVE finding
            snap_a = dict(rep_off["snapshot"])
            snap_b = dict(rep_off["snapshot"])
            snap_a["packages"] = ["PyPI:requests==2.31.0"]
            snap_a["package_finding_keys"] = ["medium:pkg_vuln_medium:PyPI:requests==2.31.0:GHSA-1"]
            snap_b["packages"] = ["PyPI:requests==2.32.3"]
            snap_b["package_finding_keys"] = []
            b2.write_text(json.dumps({"snapshot": snap_a}), encoding="utf-8")
            diff_both = scan.compute_baseline_diff(snap_a, snap_b)
            self.assertEqual(diff_both["changes"]["packages"]["added"], ["PyPI:requests==2.32.3"])
            self.assertEqual(diff_both["changes"]["packages"]["removed"], ["PyPI:requests==2.31.0"])
            self.assertEqual(len(diff_both["changes"]["package_finding_keys"]["removed"]), 1)

        # 4. Verdict Isolation: HIGH package CVE -> "Needs Manual Review" (NEVER "Likely Compromised"!)
        def _mock_audit(_ctx):
            high_cve = scan.make_finding(
                scan.HIGH, "packages", "pkg_vuln_high",
                "Vulnerable PyPI package: aiohttp 3.9.0 (CVE-2024-23334)",
                evidence={"pkg_key": "PyPI:aiohttp==3.9.0:CVE-2024-23334"},
            )
            rep = {
                "mode": "online",
                "os_health": {"distro": "ubuntu", "version_id": "24.04", "eol_status": "supported", "reboot_required": False},
                "stats": {"total_installed": 1, "total_vulns": 1, "total_outdated": 0, "total_os_security_updates": 0, "by_ecosystem": {}},
                "coverage_notes": [],
                "updates": [],
                "errors": [{"source": "PyPI:aiohttp", "error": "HTTP Error 429: Too Many Requests"}],
            }
            return rep, [high_cve], ["PyPI:aiohttp==3.9.0"], {"vulns_high": 1}

        with mock.patch.object(scan, "_load_packages_module") as m_load:
            fake_mod = mock.MagicMock()
            fake_mod.ScanContext = packages.ScanContext
            fake_mod.run_package_audit.side_effect = _mock_audit
            m_load.return_value = fake_mod

            args = scan.build_parser().parse_args(["--strict-privacy", "--packages", "--no-skill-repos", "--no-auto-timeline"])
            rep_v = scan.run_scan(args)
            pkg_highs = [f for f in rep_v["findings"] if f["category"] == "packages" and f["severity"] == scan.HIGH]
            intrusion_highs = [f for f in rep_v["findings"] if f["category"] != "packages" and f["severity"] == scan.HIGH]
            self.assertEqual(len(pkg_highs), 1)
            if not intrusion_highs:
                self.assertEqual(rep_v["meta"]["verdict"], "Needs Manual Review")
            txt_out = scan.format_text(rep_v)
            self.assertIn("--- Package Inventory & Updates ---", txt_out)
            self.assertIn("HTTP Error 429", txt_out)

    def test_run_user_cmd_strips_registry_tokens_and_pins_devnull_configs(self):
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["env"] = kwargs.get("env", {})
            proc = mock.MagicMock()
            proc.returncode = 0
            proc.stdout = "ok"
            proc.stderr = ""
            return proc

        dirty_env = {
            "NPM_CONFIG_TOKEN": "npm_SuperSecretToken1234567890",
            "PIP_INDEX_URL": "https://user:pass@private.pypi.corp/simple",
            "COMPOSER_AUTH": '{"http-basic":{}}',
            "GOPRIVATE": "corp.internal/*",
        }
        with mock.patch.dict(os.environ, dirty_env, clear=False), mock.patch("subprocess.run", side_effect=fake_run):
            rc, out, _ = scan.run_user_cmd(["npm", "--version"])
            self.assertEqual(rc, 0)
            self.assertEqual(out, "ok")
            env = captured["env"]
            self.assertNotIn("NPM_CONFIG_TOKEN", env)
            self.assertNotIn("PIP_INDEX_URL", env)
            self.assertNotIn("COMPOSER_AUTH", env)
            self.assertNotIn("GOPRIVATE", env)
            self.assertEqual(env["PIP_CONFIG_FILE"], "/dev/null")
            self.assertEqual(env["NPM_CONFIG_USERCONFIG"], "/dev/null")
            self.assertEqual(env["NPM_CONFIG_GLOBALCONFIG"], "/dev/null")

    def test_online_updates_and_linuxbrew_lifecycle_and_packagist_lowercase(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests") as td:
            ctx = _make_ctx(Path(td))
            recs = [
                packages.make_record(ecosystem="Linuxbrew", name="oldtool", version="1.0.0", raw_version="1.0.0", source="linuxbrew", tap="homebrew/core"),
                packages.make_record(ecosystem="Linuxbrew", name="deadtool", version="2.0.0", raw_version="2.0.0", source="linuxbrew", tap="homebrew/core"),
                packages.make_record(ecosystem="PyPI", name="requests", version="2.31.0", source="pip-dist-info", osv_ecosystem="PyPI"),
                packages.make_record(ecosystem="npm", name="@anthropic-ai/claude-code", version="1.0.0", source="npm-global", osv_ecosystem="npm"),
                packages.make_record(ecosystem="Go", name="github.com/Azure/sdk", version="v1.0.0", source="go-elf:tool", osv_ecosystem="Go"),
                packages.make_record(ecosystem="RubyGems", name="rails", version="7.1.0", source="rubygems", osv_ecosystem="RubyGems"),
                packages.make_record(ecosystem="Packagist", name="Laravel/Installer", version="5.1.0", source="composer-global", osv_ecosystem="Packagist"),
            ]
            for i in range(52):
                recs.append(packages.make_record(ecosystem="crates.io", name=f"crate-{i:02d}", version="0.1.0", source="cargo", osv_ecosystem="crates.io"))

            seen_urls = []

            def fake_json(url, **kwargs):
                seen_urls.append(url)
                if url == "https://formulae.brew.sh/api/formula.json":
                    return [
                        {"name": "oldtool", "versions": {"stable": "1.0.0"}, "revision": 1, "deprecated": True, "deprecation_reason": "unmaintained"},
                        {"name": "deadtool", "versions": {"stable": "2.0.0"}, "revision": 0, "disabled": True, "disable_reason": "broken"},
                    ]
                if "pypi.org" in url:
                    return {"info": {"version": "2.32.3"}}
                if "registry.npmjs.org" in url:
                    return {"version": "1.0.5"}
                if "proxy.golang.org" in url:
                    return {"Version": "v1.2.0"}
                if "rubygems.org" in url:
                    return {"version": "7.1.4"}
                if "repo.packagist.org" in url:
                    return {"packages": {"laravel/installer": [{"version": "v5.9.0-beta1"}, {"version": "v5.8.2"}]}}
                if "crates.io" in url:
                    return {"crate": {"max_stable_version": "0.2.0"}}
                return {}

            errs: list = []
            with mock.patch.object(packages, "_https_json", side_effect=fake_json):
                lc_findings = packages.check_online_updates_and_lifecycle(ctx, recs, errs)

            self.assertEqual(errs, [])
            codes = {f["code"] for f in lc_findings}
            self.assertEqual(codes, {"pkg_disabled", "pkg_deprecated"})
            # Verify Packagist URL was lowercased and Go module path uppercase was escaped
            self.assertIn("https://repo.packagist.org/p2/laravel/installer.json", seen_urls)
            self.assertIn("https://proxy.golang.org/github.com/!azure/sdk/@latest", seen_urls)
            self.assertIn("https://registry.npmjs.org/@anthropic-ai/claude-code/latest", seen_urls)
            # 52 crates -> 50 checked, 2 truncated
            trunc_crates = [r for r in recs if r["ecosystem"] == "crates.io" and r["status"] == "truncated"]
            self.assertEqual(len(trunc_crates), 2)
            by_name = {r["name"]: r for r in recs}
            self.assertTrue(by_name["oldtool"]["update_available"])  # 1.0.0 < 1.0.0_1
            self.assertEqual(by_name["Laravel/Installer"]["latest_version"], "5.8.2")  # skipped beta1!


if __name__ == "__main__":
    unittest.main()
