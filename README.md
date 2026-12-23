<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="Linux Security Scan Skill" height="56">
  </picture>
</p>

<p align="center">
  Read-only, secret-safe Linux Server &amp; Cloud VPS security audit skill for detecting SSH backdoors, cryptominers, rootkits, webshells, and container escapes.
</p>

<p align="center">
  English · <a href="README.zh-TW.md">繁體中文</a>
</p>

---

A read-only, secret-safe AI Agent Skill and standalone CLI triage script (`v1.4.0`) for auditing Linux servers and cloud VPS hosts (Debian/Ubuntu, RHEL/Fedora/Rocky/Alma, Arch, Alpine, and container hosts) against SSH backdoors, cryptominers (XMRig, Kinsing, Outlaw, TeamTNT), `systemd`/`cron`/`udev`/`ld.so.preload` persistence, LKM rootkits, fileless `memfd` execution, webshells, risky SUID/capabilities, exposed database/Docker ports, container escapes, package CVEs / pending OS security updates / kernel reboot / distro EOL (`--packages`, enabled by default), and installed AI Agent Skills security auditing with offline GitHub provenance and repository health/star evaluation (`--skill-dir`, `--check-skill-repos`, enabled by default).

Looking for macOS? See the sibling project [macos-security-scan-skill](https://github.com/edward-hsu-1994/macos-security-scan-skill).

> [!WARNING]
> **Verify trust before installing any Skill.** Always confirm that a Skill comes from a trusted source before installing or enabling it—including this repository. You can also ask your AI assistant to review its `SKILL.md` and bundled scripts read-only beforehand to inspect what commands it runs and verify there is no unexpected behavior.

## Why a Script + Skill?

Most steps in Linux server incident triage are deterministic. Running them in a zero-dependency Python 3.8+ standard-library script before handing structured findings to the AI agent:

- **Protects host & user secrets in code** — enforces a hard file-access gate (`_guard()`) so `/etc/shadow`, `/proc/*/environ`, SSH/TLS/K8s private keys, and `.env` files are never opened, drops systemd `Environment=` values and Docker `Config.Env`, and scrubs free text before stdout reaches the LLM context.
- **Runs fast & saves tokens** — inspects `/proc`, sockets, persistence directories, kernel modules, staging areas, and containers in ~1–2s, emitting severity-ranked (`HIGH` / `MEDIUM` / `LOW`) findings instead of megabytes of raw logs.
- **Lets the AI focus on judgment** — separating expected cloud-init defaults, observability containers, and post-update deleted daemon binaries from genuine cryptominers, rootkits, or unauthorized SSH backdoors, and triaging flagged agent-skill scripts against their provenance and review priority (stars/age are signals, not malware verdicts).
- **Rich, portable report delivery** — supports inline interactive HTML reports when the host UI allows it, and structures Markdown reports with native **GitHub Flavored Markdown (GFM) Alerts** (`[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) that render natively in Orca Chat and GitHub while falling back cleanly to standard blockquotes in plain terminals/SSH.

## Deterministic Report Pipeline (v1.4.0)

`scripts/scan.py` emits machine-readable JSON where every finding carries a stable `finding_key` (SHA-256 over canonical `{"category","code","path","title"}`), and [`scripts/render_report.py`](./scripts/render_report.py) is the single owner of HTML/CSS/JS and GFM Markdown presentation. The AI agent never hand-authors report layouts.

```bash
RUN_DIR="${ORCA_CHAT_SCRATCH_DIR:-/tmp}"

# 1. Deterministic scan JSON (each finding includes finding_key: f_<64 hex>)
python3 scripts/scan.py --format json > "$RUN_DIR/scan.json"

# 2. Optional AI triage overlay (schema_version: 1) written to "$RUN_DIR/triage.json"
#    - language: "en" | "zh-TW" (must match --lang)
#    - finding_assessments[].finding_key: copied verbatim from scan.json (^f_[0-9a-f]{64}$)
#    - recommended_next_steps: exactly the 4 Linux keys
#      immediate_remediation, credential_rotation, optional_hardening, agent_skill_review

# 3. Render HTML or Markdown (en / zh-TW)
python3 scripts/render_report.py \
  --scan-json "$RUN_DIR/scan.json" \
  --triage-json "$RUN_DIR/triage.json" \
  --format html --lang en \
  --output "$RUN_DIR/linux-security-scan-<unique>.html"

python3 scripts/render_report.py \
  --scan-json "$RUN_DIR/scan.json" \
  --format markdown --lang zh-TW \
  --output "$RUN_DIR/linux-security-scan-<unique>.md"
```

- **Orca inline visuals (`$ORCA_CHAT_SCRATCH_DIR`)**: write HTML to a fresh bare unique filename inside `$RUN_DIR` (matching `^[A-Za-z0-9._-]+\.html$`), then reference it from a `::orca-visual` lead-in. Do not duplicate the report in Markdown text—write only a 1–2 sentence lead-in plus 2–4 read-only-first next-step options below the embed.
- **Canonical section order (Option B)**: `Header` → `6 KPI Cards` → `Scan Coverage` → conditional `Baseline Diff` → `1. Host & Security Baseline` → `2. Findings` → `3. Timeline & Recent Context` → `4. Package Inventory, CVEs & Pending Updates` → `5. Agent Skills & GitHub Provenance` → `6. Recommended Next Steps` → conditional `7. Incident Response & Containment Guide`. Sections `1–6` are always visible in fixed slots with standardized empty/skipped messages; `Baseline Diff` appears only when `--diff` is present; Section `7` appears only when the verdict is `Likely Compromised`. This eliminates the legacy Section 5 numbering collision.
- **Unified severity notation & languages**: human-visible severity metrics, badges, and filter pills use uppercase English tokens in both `en` and `zh-TW`—canonical summary `HIGH: X | MEDIUM: Y | LOW: Z`, filter pills `All (N)` / `全部 (N)`, `HIGH (X)`, `MEDIUM (Y)`, `LOW (Z)` where `N = X + Y + Z`. GFM alert markers (`[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`) stay English in both languages while labels and body text are localized.
- **Self-contained & offline**: rendered HTML embeds zero external assets, ships a strict CSP, and stays under `500 KiB`; `render_report.py` has zero network/subprocess/dynamic-exec imports and routes all I/O through guarded, atomic writers (sensitive-path refusal, no symlink following, no multi-hardlink writes).

## Zero-Secret-Leak Privacy Architecture

All file reads in [`scripts/scan.py`](./scripts/scan.py) and [`scripts/packages.py`](./scripts/packages.py) are enforced by an AST-audited test (`TestSourceAudit`) to pass exclusively through five guarded readers (`safe_read_head`, `safe_read_text`, `safe_read_bytes`, `safe_sha256`, `safe_read_go_buildinfo`). [`scripts/skill_repos.py`](./scripts/skill_repos.py) has **zero direct file opens** and is audited for a single allowlisted HTTPS gateway and zero credential reads:

1. **Tier 1 — Credential Stores (Never Opened, Symlink- & Case-Fold-Aware)**
   `is_sensitive_path()` resolves symlinks first and blocks `open()` on `/etc/shadow*`, `/etc/gshadow*`, `/etc/security/opasswd`, `/proc/*/environ`, `/proc/*/mem`, `/proc/kcore`, `/etc/ssh/ssh_host_*_key`, `/etc/ssl/private`, `/etc/pki/tls/private`, `/etc/letsencrypt/{live,archive}`, `/etc/wireguard`, `/etc/openvpn`, `/etc/ipsec.secrets`, `/etc/kubernetes/pki`, `/etc/kubernetes/*.conf`, `/var/run/secrets`, `/run/secrets`, `/var/lib/docker/swarm`, `/var/lib/etcd`, `~/.ssh/*` (except `authorized_keys`/`authorized_keys2` public metadata via Tier 2), `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.docker`, `~/.azure`, cloud CLI config dirs, `.env*`, `.netrc`, `.npmrc`, `.pypirc`, `.pgpass`, `.my.cnf`, `wp-config.php`, `.htpasswd`, `*secret*`, `*credentials*`, `*.pem`, `*.key`, `*.p12`, and `*.kdbx`.
2. **Tier 2 — Mixed Configs (In-Memory Structural Parse + Redaction)**
   `sshd_config`, `authorized_keys` (public-key fingerprint prefix + `command=`/`environment=` options only; aborts immediately if a private key header appears), systemd units (`Environment=` key names only), cron files, sudoers, shell rc/history, `/proc/<pid>/cmdline`, webshell snippets, Git config, AI agent/MCP configs, and installed skill files (`SKILL.md`, skill scripts, `.git/config`, `.skill-lock.json`, `package.json`) are parsed locally in memory and scrubbed with multi-layer `redact()`.
3. **`--strict-privacy` Mode**
   Skips all Tier-2 text/history/cmdline/`authorized_keys` reads entirely, running purely on filesystem metadata, ELF headers, `/proc` links & maps, `/proc/modules`, and socket tables (agent skill symlink and bundled-binary checks still run), and forces **zero** outbound HTTPS calls (`packages_mode` / `skill_repos_mode` = `strict-privacy-offline`).
4. **No Secret-Dumping Subprocesses or Prompts**
   Never runs `env`, `printenv`, `ps eww`, or raw `docker inspect` (uses an explicit safe `--format` Go template excluding `.Config.Env`), never runs cache-mutating package commands (`apt update`, `dnf makecache`, `pacman -Sy`), and binds `stdin=/dev/null` on every subprocess.
5. **Full Scan by Default & Allowlisted HTTPS Boundary (`--packages`, `--no-packages` opt-out)**
   `scan.py` itself has **zero** network client imports and never opens network connections; full scan mode enables `--deep`, `--packages`, and `--check-skill-repos` by default, with individual opt-outs via `--no-deep`, `--no-packages`, and `--no-skill-repos` (`--no-check-skill-repos`). When packages run without `--offline` or `--strict-privacy`, lazy-loaded [`scripts/packages.py`](./scripts/packages.py) queries only 8 allowlisted HTTPS hosts (`api.osv.dev`, `pypi.org`, `registry.npmjs.org`, `crates.io`, `rubygems.org`, `proxy.golang.org`, `repo.packagist.org`, `formulae.brew.sh`) with redirect re-validation, transmitting strictly `(ecosystem, name, version)` — never hostnames, file paths, usernames, or private registry tokens (`~/.npmrc`, `~/.pypirc`, `~/.composer/auth.json`, and `/etc/apt/auth.conf` are never opened). `--offline` or `--strict-privacy` forces **zero** outbound HTTPS calls (`packages_mode` = `offline` or `strict-privacy-offline`).
6. **Allowlisted Unauthenticated GitHub Repo Boundary (enabled by default; `--no-skill-repos` / `--no-check-skill-repos` opt-out)**
   Lazy-loaded from `scan.py` only when skill-repo checks are enabled (default; disabled by `--no-skill-repos` / `--no-check-skill-repos`), [`scripts/skill_repos.py`](./scripts/skill_repos.py) queries a **single** allowlisted HTTPS host (`api.github.com`) via unauthenticated public `GET` only, with redirect re-validation (HTTPS only, port 443/None, no URL userinfo), strict `owner`/`repo` validation, and fixed `Accept: application/vnd.github+json` / `X-GitHub-Api-Version: 2022-11-28` / `User-Agent: linux-security-scan/{version}` headers. It never reads or transmits GitHub tokens or any auth header, and makes **zero** network requests under `--offline` or `--strict-privacy` (`skill_repos_mode` = `offline` or `strict-privacy-offline`). URL userinfo/tokens found in local `.git/config` remote URLs are discarded in memory and never stored in the report.

## Scan Coverage

| Check | What Is Audited |
| :--- | :--- |
| **0. Baseline, Kernel, SSH & Auth** | Distro/kernel/virtualization & container context, SELinux/AppArmor, sysctl hardening (`ASLR`, `kptr_restrict`, `dmesg_restrict`, `ptrace_scope`, `ip_forward`), firewall (`ufw`/`firewalld`/`nftables`/`iptables`), `sshd_config` (`PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `AuthorizedKeysCommand`, `Subsystem`), `authorized_keys` (permissions, recent changes, `command=`/`environment=` options), `/etc/passwd` extra UID-0 & low-UID login shells, `/etc/sudoers*`, `/etc/pam.d/*` (`pam_exec.so` & non-standard `.so`), `/etc/hosts` domain hijacks |
| **1. Persistence** | `/etc/ld.so.preload` & `/etc/ld.so.conf.d/*`, systemd `.service`/`.timer` units (`Environment=` keys only, `LD_PRELOAD` injection, risky `ExecStart`, interpreter script audit, root-writable targets, unpackaged generators), cron & crontabs, `rc.local`, `/etc/udev/rules.d/*` (`RUN+=`), `/etc/update-motd.d/*`, network dispatcher hooks, shell rc files, `$PATH` shadowing of protected commands, Python `site-packages/*.pth` startup hooks |
| **2. Kernel & Binary Integrity** | `/proc/modules` & kernel taint bitmask (`F`/`O`/`E`), known LKM rootkits (`diamorphine`, `reptile`, `suterusu`, `bdvl`, etc.), SUID/SGID binaries in temp dirs & GTFOBins-risky SUID binaries (`python`, `bash`, `find`, `vim`, `nc`, `docker`), dangerous Linux file capabilities (`getcap`), default `--deep` OS package checksum verification (`dpkg -V`, `rpm -Va`, `apk audit`; disable with `--no-deep`) |
| **3. Staging & Webshells** | Bounded deep scan of `/tmp`, `/var/tmp`, `/dev/shm`, `/run/shm`, `/var/lock` for ELF binaries, hidden dirs, known miner/botnet artifacts (`xmrig`, `kdevtmpfsi`, `kinsing`, `kworkerds`), and staged dumps (metadata only), plus bounded webroot scans (`/var/www`, `/srv/www`, `/usr/share/nginx/html`) for webshells, upload-dir scripts, and stray ELF binaries |
| **4. Processes & Network** | Live `/proc` audit: fileless `memfd_create` execution, fake kernel threads (`[kworker/...]` with a user-space exe), unlinked/deleted binaries in risky paths, `/proc/<pid>/maps` volatile shared libraries, live cryptominer/reverse-shell cmdlines; `ss` (with pure-Python `/proc/net/tcp` fallback) exposed risky ports (`2375` Docker TCP, `6379` Redis, `27017` MongoDB, `11211` Memcached, `10250` Kubelet, `2379` etcd), untrusted listeners, and outbound connections to mining pool ports |
| **5. Containers & Tooling** | Docker/Podman socket permissions (`0666`), `/etc/docker/daemon.json` unencrypted TCP, running container audit (`--privileged`, `/` or `docker.sock` bind mounts, `--pid=host --net=host`, miner images — never reading `Config.Env`), inside-container `CAP_SYS_ADMIN`/socket escape checks, shell history (incl. `/dev/null` symlink anti-forensics), Git hooks, AI agent/MCP configs |
| **6. Timeline & `--diff`** | Recent (14-day) persistence & auth modifications, automatic `±30m` timeline on `HIGH` findings, `--around` / `--file` targeted timelines, and read-only `--diff <baseline.json>` drift detection |
| **7. Package CVEs, Updates & OS Lifecycle (`--packages`, enabled by default)** | Local inventory & OSV.dev CVE audit across OS packages (`Debian`, `Ubuntu`/`Ubuntu:Pro`, `Alpine`, `Rocky Linux`, `AlmaLinux` — backport-aware & filtering unfixed `no-dsa`/negligible tracker noise; local inventory + cached updates for `Arch`, `RHEL`/`Fedora`/`SUSE`, `Snap`, `Flatpak`), pure-Python ELF `.go.buildinfo` Go binaries (incl. GNU-`strip`ped binaries in `/usr/local/bin` & `~/go/bin`), `PyPI` (`dist-info`/`pipx`/`uv`/`conda`), `npm`/`pnpm`/`bun`, `crates.io`, `RubyGems`, PHP `Composer` global, and `Linuxbrew`; plus read-only cached OS security updates, pending kernel reboot detection, offline distro EOL checks, and **Verdict Isolation** (CVEs never falsely trigger `"Likely Compromised"`). Opt out with `--no-packages`; `--offline` / `--strict-privacy` force zero network |
| **8. Installed AI Agent Skills & GitHub Provenance (`--skill-dir`, `--check-skill-repos`, enabled by default)** | Auto-discovery across standard global skill roots, bounded plugin `skills/` directories, and repeatable `--skill-dir` paths; realpath deduplication with alias tracking and self-scanner exclusion. Offline static audit of symlinks (Tier-1 credential stores / high-risk system/temp escapes), bundled ELF/Mach-O/PE binaries (hidden/known-malware names = `HIGH`), skill scripts (download-and-execute/reverse-shell/miner RCE, obfuscated execution, credential/IMDS access, persistence/agent-config tampering, exfiltration, plaintext remote HTTP), and `SKILL.md` (hidden/bidi/tag Unicode, risky commands excluding negated safety documentation, prompt-injection cues). Offline local provenance resolution (`.git/config` incl. worktree `gitdir`, `.skill-lock.json`, `package.json`, `SKILL.md` frontmatter, builtin dirs, `local_only`); unauthenticated `api.github.com` star trust tiers, repo age (`<30d`), archived/disabled/transferred/`404` findings, combined low-trust + static-finding escalation, and 403/429 rate-limit handling. Opt out with `--no-skill-repos` (`--no-check-skill-repos`); `--offline` / `--strict-privacy` force zero network |

**Unified Agent Skills finding codes (`skill_*`)**: `skill_symlink_sensitive`, `skill_symlink_suspicious`, `skill_binary_untrusted`, `skill_script_download_exec`, `skill_script_obfuscated_exec`, `skill_script_credential_access`, `skill_script_persistence`, `skill_script_network_exfil` (`MEDIUM`), `skill_script_insecure_http` (`LOW`), `skill_md_hidden_unicode`, `skill_md_risky_command`, `skill_md_prompt_injection`, plus `skill_repo_disabled`, `skill_repo_not_found`, `skill_repo_low_trust_with_findings`, `skill_repo_archived`, `skill_repo_transferred`, and `skill_repo_very_low_stars` (`LOW`, skipped for self-scanner/builtin skills). GitHub repository queries are capped at `DEFAULT_MAX_REPOS = 40` unique repositories per run.

## Directory Structure

```text
linux-security-scan-skill/
├── .github/
│   └── workflows/
│       └── ci.yml            # Linux CI workflow (unit tests, AST audit, smoke checks)
├── assets/
│   ├── wordmark.svg          # Light-mode wordmark
│   └── wordmark-dark.svg     # Dark-mode wordmark
├── SKILL.md                  # AI Skill instructions, report template, IR guide & zero-secret rules
├── report-example.html       # Anonymized inline HTML report example (generated by render_report.py)
├── scripts/
│   ├── scan.py               # Read-only Linux server triage script (full scan by default, Python 3.8+ stdlib)
│   ├── render_report.py      # Deterministic HTML/GFM Markdown report renderer (en / zh-TW, <500 KiB)
│   ├── packages.py           # Lazy-loaded package inventory, OSV CVE, cached OS update, reboot & EOL module
│   └── skill_repos.py        # Lazy-loaded unauthenticated api.github.com skill repo health/star module
├── tests/
│   ├── fixtures/             # Anonymized scan/triage JSON fixtures for report-example.html
│   ├── test_scan.py          # Unit tests & AST file-access / network / read-only command audit
│   ├── test_render_report.py # Renderer schema, AST, localization, determinism & truncation tests
│   ├── test_packages.py      # 100% offline mocked unit tests for --packages collectors, ELF Go & OSV
│   └── test_skill_repos.py   # 100% offline mocked unit tests for --check-skill-repos
├── LICENSE                   # MIT License
├── README.md                 # English documentation
└── README.zh-TW.md           # Traditional Chinese documentation
```

## Manual Usage

```bash
# Full one-shot audit (default: host scan + --deep + --packages + --check-skill-repos)
# Run with sudo for full /root, /proc/<pid>/exe, and firewall visibility.
python3 scripts/scan.py
sudo python3 scripts/scan.py

# Full one-shot 100% offline audit (zero network; all local modules still run)
python3 scripts/scan.py --offline
sudo python3 scripts/scan.py --offline

# Opt-out fast host-only scan (disable deep checksum verification, package audit & skill repo checks)
python3 scripts/scan.py --no-deep --no-packages --no-skill-repos

# Individual opt-outs (explicit enable aliases --deep/--packages/--check-skill-repos remain accepted)
python3 scripts/scan.py --no-deep
python3 scripts/scan.py --no-packages
python3 scripts/scan.py --no-skill-repos
python3 scripts/scan.py --no-check-skill-repos

# Maximum privacy mode (metadata, ELF headers, /proc links, kernel modules & sockets only; zero network)
python3 scripts/scan.py --strict-privacy

# Add custom AI agent skill directories to the default full scan
python3 scripts/scan.py --skill-dir /path/to/skills

# Zero-network overrides when pairing with explicit flags (auto-disabled under --offline / --strict-privacy)
python3 scripts/scan.py --packages --offline
python3 scripts/scan.py --check-skill-repos --offline
python3 scripts/scan.py --strict-privacy --packages
python3 scripts/scan.py --strict-privacy --check-skill-repos

# Structured JSON output (also usable as a baseline snapshot for --diff)
python3 scripts/scan.py --format json > baseline.json

# Read-only drift comparison against a previous baseline snapshot (add --offline for zero network)
python3 scripts/scan.py --diff baseline.json
python3 scripts/scan.py --offline --diff baseline.json

# Include all LOW findings in text output / widen recent window
python3 scripts/scan.py --verbose --since-days 30

# Targeted ±30m timeline around a timestamp or suspicious file
python3 scripts/scan.py --around "2026-12-19 10:30:00" --window 30
python3 scripts/scan.py --file /tmp/suspicious

# Deterministic report pipeline: scan JSON -> optional triage JSON -> HTML or Markdown
RUN_DIR="${ORCA_CHAT_SCRATCH_DIR:-/tmp}"
python3 scripts/scan.py --format json > "$RUN_DIR/scan.json"
python3 scripts/render_report.py \
  --scan-json "$RUN_DIR/scan.json" \
  --format html --lang en \
  --output "$RUN_DIR/linux-security-scan-report.html"
python3 scripts/render_report.py \
  --scan-json "$RUN_DIR/scan.json" \
  --triage-json "$RUN_DIR/triage.json" \
  --format markdown --lang zh-TW \
  --output "$RUN_DIR/linux-security-scan-report.md"

# Run unit tests, AST privacy audits & renderer contracts
python3 -m unittest discover -s tests -v
```

## Global Installation

Works in any AI client that supports the `SKILL.md` convention. Symlink this repository into your client's global skills directory:

```bash
# Shared agent skills directory
ln -s ~/SourceCodes/linux-security-scan-skill ~/.agents/skills/linux-security-scan

# Antigravity
ln -s ~/SourceCodes/linux-security-scan-skill ~/.gemini/config/skills/linux-security-scan
```
