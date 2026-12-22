---
name: linux-security-scan
description: >-
  Run a read-only, secret-safe Linux Server & Cloud VPS security audit across
  Debian/Ubuntu, RHEL/Fedora/Rocky/Alma, Arch, Alpine, and container hosts to
  detect SSH backdoors, cryptominers (XMRig, Kinsing, Outlaw, TeamTNT),
  systemd/cron/udev/ld.so.preload persistence, LKM rootkits, fileless memfd
  execution, webshells, risky SUID/capabilities, exposed database/Docker ports,
  container escapes, package CVEs / pending OS security updates / kernel
  reboot / distro EOL (--packages, enabled by default), and installed AI Agent
  Skills security auditing with offline GitHub provenance and repository
  health/star evaluation (--skill-dir, --check-skill-repos, enabled by
  default). Use when the user
  asks to audit Linux server security, check a VPS for malware/rootkits/miners/
  CVEs, audit installed AI agent skills, or investigate a suspected intrusion.
---

# Linux Server & Cloud VPS Security Scan

Perform a strictly **read-only**, **secret-safe**, and **distro-portable**
security audit using [`scripts/scan.py`](./scripts/scan.py), then apply Linux
incident-response judgment to deliver a structured report following the **Scan
Report Template** below.

## Non-Negotiable Rules

1. **Read-only throughout**: Do NOT modify, create, chmod, or delete any file,
   stop/disable any systemd service, edit `sshd_config`/`authorized_keys`, kill
   any process, or stop any container until the user explicitly confirms.
2. **Never read user or host secrets (Zero-Secret-Leak Policy)**:
   - **Tier 1 — Credential stores (NEVER open)**: Never call `read_file`, `cat`,
     `head`, `grep`, `strings`, or `less` on secret paths:
     `/etc/shadow*`, `/etc/gshadow*`, `/etc/security/opasswd`,
     `/proc/*/environ`, `/proc/*/mem`, `/proc/kcore`,
     `/etc/ssh/ssh_host_*_key` (private host keys),
     `/etc/ssl/private`, `/etc/pki/tls/private`, `/etc/letsencrypt/{live,archive}`,
     `/etc/wireguard`, `/etc/openvpn`, `/etc/ipsec.secrets`,
     `/etc/kubernetes/pki`, `/etc/kubernetes/*.conf`, `/var/run/secrets`,
     `/run/secrets`, `/var/lib/docker/swarm`, `/var/lib/etcd`,
     `~/.ssh/*` (except `authorized_keys`/`authorized_keys2` via `scan.py`),
     `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.docker`, `~/.azure`,
     `~/.config/{gh,gcloud,op,rclone,doctl,fly,stripe,tailscale,sops}`,
     `.env*`, `.netrc`, `.npmrc`, `.pypirc`, `.pgpass`, `.my.cnf`,
     `.git-credentials`, `wp-config.php`, `.htpasswd`, `*secret*`,
     `*credentials*`, `*.pem`, `*.key`, `*.p12`, `*.kdbx`, `kubeconfig`.
   - **Tier 2 — Mixed configs (delegate ONLY to `scan.py`)**: Never open
     `~/.ssh/authorized_keys`, `/etc/ssh/sshd_config`, systemd units, cron
     files, `/etc/sudoers*`, shell rc files, shell history, `/proc/*/cmdline`,
     AI agent / MCP configs, or installed agent skill files (`SKILL.md`,
     skill scripts, `.git/config`, `.skill-lock.json`, `package.json`)
     directly—even if `scan.py` flags a line in them. `scan.py` parses them
     locally in memory, drops `Environment=` values and Docker `Config.Env`,
     and redacts free text before printing; `--strict-privacy` skips Tier-2
     skill text reads entirely.
   - **Never run secret-dumping commands**: Never run `env`, `printenv`, `set`,
     `export`, `ps eww`, `cat /proc/*/environ`, or raw `docker inspect` /
     `podman inspect` (which dumps `Config.Env`).
3. **Run the complete read-only audit in one pass**: Do not recreate
   deterministic checks with ad-hoc shell commands, and do **not** run a partial
   scan first and then ask the user whether to run `--deep`, `--packages`,
   `--check-skill-repos`, or read-only triage next. `scan.py` enables `--deep`,
   `--packages`, and `--check-skill-repos` by default. Run
   [`scripts/scan.py`](./scripts/scan.py) once up front with the bare command
   (appending repeatable `--skill-dir <path>` for any extra skill directories
   and `--diff <baseline.json>` if a baseline was provided), perform any needed
   read-only triage on flagged items immediately, and deliver one complete
   report. Use `--no-deep`, `--no-packages`, or `--no-skill-repos`
   (`--no-check-skill-repos`) only when the user explicitly asks to skip a
   module.
4. **Allowlisted HTTPS boundary with zero-network overrides**: `scan.py`
   enables full-scan network modules (`--packages` and `--check-skill-repos`)
   by default, so a bare run makes allowlisted HTTPS requests unless
   `--offline` or `--strict-privacy` is passed (either flag forces zero
   outbound requests; `--no-packages` / `--no-skill-repos` opt out
   individually). Only allowlisted HTTPS endpoints (`api.osv.dev` + 7
   language registries for packages; unauthenticated `api.github.com` only for
   skill-repo checks, redirects re-validated) are ever contacted, and no
   credentials or GitHub tokens are ever read or transmitted.

## Optional Host UI Tools (Use When Available)

This skill works over plain SSH/terminal or inside rich AI clients:

- **Live Progress Checklist Tool** (e.g., `update_steps`, `TodoWrite`):
  Publish a concise 3-step checklist (*Run read-only Linux scan* → *Triage
  findings & run targeted follow-up* → *Deliver security report*) and update
  statuses as you advance.
- **Interactive Choice / Question Card Tool** (e.g., `ask`, `ask_question`,
  `AskUserQuestion`):
  - **Do NOT ask before scanning** whether to run `--deep`, `--packages`, or
    `--check-skill-repos`—they are enabled by default; execute the complete
    read-only scan immediately in one pass. Ask before scanning *only* if the
    user explicitly expressed privacy concerns without choosing `standard` vs.
    `--strict-privacy`.
  - **Never split read-only scans across turns or block the report behind a
    prompt**: Finish the full read-only scan and any needed read-only triage
    first, then deliver the complete rendered report (inline HTML visual embed
    or Markdown report) **before** offering next steps. Do NOT call a blocking
    choice tool in the same turn that renders the report.
- **Inline Interactive HTML Visuals (Preferred When Supported)**:
  When inline interactive HTML rendering is available, prefer rendering the
  report as an interactive HTML page using
  [`report-example.html`](./report-example.html) as a styling/layout reference
  (with severity filter pills, keyword search, and one-click copy-path buttons
  for sandboxed iframes). Do NOT duplicate the report in Markdown text—write
  only a 1–2 sentence lead-in (optionally wrapped in one matching GFM verdict
  alert) plus 2–4 read-only-first next-step options in plain text below the
  embed.
- **GFM Alerts for Report Callouts (Orca Chat & GitHub Native)**:
  Use GitHub Flavored Markdown Alerts selectively in Markdown reports (and
  optionally for a single 1–2 sentence verdict lead-in alongside an inline HTML
  embed) so verdicts, read-only guarantees, caveats, and high-risk containment
  warnings stand out cleanly in Orca Chat and GitHub while falling back
  gracefully to standard blockquotes in plain terminals/SSH:
  - `> [!CAUTION]` — `Likely Compromised` verdict banner, or Section 5
    containment warnings (isolate host first, rebuild on LKM rootkit/trojanized
    binary, never rotate credentials on a compromised host, explicit
    confirmation before destructive actions).
  - `> [!WARNING]` — `Needs Manual Review` verdict banner, or conditional
    callouts for high-severity CVEs, EOL distro, pending kernel reboot,
    exposed high-risk ports, or suspicious low-trust skills.
  - `> [!IMPORTANT]` — Read-only boundary notice in Recommended Next Steps (0
    files modified, 0 services stopped, 0 processes killed, 0 credential files
    opened; explicit confirmation required before remediation) or major
    coverage limits (e.g., non-root `root=false` visibility limits).
  - `> [!NOTE]` — `No Compromise Detected` verdict banner, or contextual
    caveats (package CVE Verdict Isolation / local APT/DNF cache staleness /
    distro-tracker filtering; low GitHub stars / `404` / `local_only` are
    review-priority signals rather than proof of malware).
  - `> [!TIP]` — Concise optional hardening and workflow tips in Recommended
    Next Steps (e.g., saving `--format json` baselines for `--diff`, re-running
    with `sudo` when `root=false`, disabling SSH `PasswordAuthentication`,
    enabling `ufw`/`nftables`, binding Redis/Docker to localhost).
  - **Formatting rules**: Use ~2–4 alerts per report (never wrap every
    paragraph). Never place two alerts consecutively (separate with a heading,
    table, list, or paragraph) and never nest an alert inside another
    blockquote/alert. Translate alert body text into the user's language, but
    always preserve the exact English markers `[!NOTE]`, `[!TIP]`,
    `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`.

## Procedure

### 1. Run the Complete Read-Only Linux Audit in One Pass

*(If a live progress checklist tool is available, mark the scan step
`in_progress` in parallel with running the script.)*

Resolve `<SKILL_DIR>` to the directory containing this `SKILL.md` and run the
**complete read-only audit in a single pass** with Python 3.8+ (stdlib only).
`--deep`, `--packages`, and `--check-skill-repos` are enabled by default:

```bash
SKILL_DIR="<directory containing this SKILL.md>"
python3 "$SKILL_DIR/scripts/scan.py"
```

- **Extra skill directories**: If you know of additional workspace, project, or
  runtime skill directories outside the 16 auto-discovered roots, append
  repeatable `--skill-dir <path>` to the **same** initial command.
- **Baseline comparison**: If the user provided a prior JSON baseline file,
  also append `--diff <baseline.json>` to the same initial command.
- **Opt-out flags** *(apply only when explicitly requested by the user)*:
  - `--no-deep` disables OS package checksum verification (`dpkg -V` /
    `rpm -Va` / `apk audit`).
  - `--no-packages` disables package inventory, CVE, OS update, reboot, and
    distro EOL auditing.
  - `--no-skill-repos` (alias `--no-check-skill-repos`) disables GitHub
    repository health/star evaluation for discovered skills.
  - Combine as needed (e.g., `--no-deep --no-packages --no-skill-repos` for a
    fast host-only scan). Explicit enable aliases (`--deep`, `--packages`,
    `--check-skill-repos`) remain accepted and re-enable a module after a
    matching `--no-*` flag.
- **Privacy / offline overrides** *(apply only when explicitly requested by
  the user)*:
  - Offline / air-gapped request: append `--offline` (zero network; keeps all
    local modules, package inventory/cached updates/reboot/EOL, and static
    skill audit).
  - Strict privacy request: append `--strict-privacy` (zero Tier-2
    text/history/cmdline reads and zero network).
- **Non-root execution**: Do **not** pause to ask for `sudo` before running—run
  the complete scan immediately with current privileges, record non-root
  visibility limits in Confidence, and mention `sudo` only as an optional
  follow-up after delivering the full report.

What `scan.py` audits on Linux servers & VPS hosts:
- **0. Baseline, Kernel, Firewall, SSH & Auth**: Distro/kernel/virtualization
  & container context, SELinux/AppArmor, ASLR/`kptr_restrict`/`dmesg_restrict`/
  `ptrace_scope`, `ufw`/`firewalld`/`nftables`/`iptables` status, `sshd_config`
  (`PermitRootLogin`, `PermitEmptyPasswords`, `AuthorizedKeysCommand`,
  `Subsystem`), `authorized_keys` (public-key fingerprint & `command=`/`environment=`
  options only—aborts immediately if a private key header appears), `/etc/passwd`
  extra UID-0 / low-UID login shells, `/etc/sudoers*`, `/etc/pam.d/*`
  (`pam_exec.so` & non-standard `.so` paths), and `/etc/hosts` domain hijacks.
- **1. Persistence**: `/etc/ld.so.preload` & `/etc/ld.so.conf.d/*`, systemd
  units (`.service`/`.timer` across system & user dirs, `Environment=` keys
  only, `LD_PRELOAD` injection, volatile `ExecStart`, interpreter script
  inspection, root-writable targets, unpackaged systemd generators), cron &
  crontabs, `rc.local`, `/etc/udev/rules.d/*` (`RUN+=`), `/etc/update-motd.d/*`,
  network dispatcher hooks, shell rc files, `$PATH` hijacking / protected
  command shadowing, and Python `site-packages/*.pth` startup code execution.
- **2. Kernel Modules (LKM), Privilege & Package Integrity**: `/proc/modules`
  and kernel taint flags (`F`/`O`/`E`), known LKM rootkit names (`diamorphine`,
  `reptile`, `suterusu`, `bdvl`, etc.), SUID/SGID binaries in temp paths or
  GTFOBins-risky SUIDs (`python`, `bash`, `find`, `vim`, `nc`, `docker`, etc.),
  dangerous Linux file capabilities (`getcap`: `cap_setuid`, `cap_sys_admin`,
  `cap_dac_override`), plus optional `--deep` `dpkg -V`/`rpm -Va`/`apk audit`.
- **3. Volatile Staging & Webshells**: Deep bounded scan of `/tmp`, `/var/tmp`,
  `/dev/shm`, `/run/shm`, `/var/lock` for ELF binaries, hidden dirs, known
  miner/botnet filenames (`xmrig`, `kdevtmpfsi`, `kinsing`, `kworkerds`), and
  staged dumps (metadata only), plus bounded webroot scans (`/var/www`,
  `/srv/www`, `/usr/share/nginx/html`) for webshell patterns, upload-dir
  scripts, and stray ELF binaries.
- **4. Live Processes (`/proc`) & Network Listeners**: Fileless `memfd_create`
  execution (`/memfd:... (deleted)`), fake kernel threads (`[kworker/...]` with
  a real `/proc/<pid>/exe`), deleted executables in risky paths, `/proc/<pid>/maps`
  shared libraries loaded from `/tmp`/`/dev/shm` (detects `LD_PRELOAD` without
  touching `/proc/*/environ`!), live cryptominer/reverse-shell cmdlines, `ss`
  (with pure-Python `/proc/net/tcp` fallback) exposed high-risk ports (`2375`
  Docker TCP, `6379` Redis, `27017` MongoDB, `11211` Memcached, `10250`
  Kubelet, `2379` etcd), untrusted listeners, and outbound connections to
  mining pool ports (`3333`, `4444`, `14444`, etc.).
- **5. Containers & Tooling**: `/var/run/docker.sock` / `podman.sock`
  world-writable permissions, `/etc/docker/daemon.json` unencrypted TCP,
  running containers (`--privileged`, `/` or `docker.sock` bind mounts,
  `--pid=host --net=host`, miner images—queried via explicit safe `--format`
  excluding `Config.Env`), inside-container `CAP_SYS_ADMIN`/socket escape
  checks, shell history (incl. `/dev/null` symlink anti-forensics), Git hooks,
  and AI agent / MCP configs.
- **6. Timeline & `--diff` Baseline Comparison**: Recent persistence/auth
  changes, automatic `±30m` timeline around `HIGH` findings, `--around` /
  `--file` queries, and read-only `--diff <baseline.json>` drift detection.
- **7. Package Inventory, CVEs, OS Updates & Lifecycle (`--packages`, enabled by default)**:
  Read-only OS & language package inventory (`dpkg`, `rpm`, `apk`, `pacman`,
  `PyPI`, `npm`/`pnpm`/`bun`, `crates.io`, pure-Python ELF `.go.buildinfo` Go
  binaries in `/usr/local/bin` & `~/go/bin`, `RubyGems`, PHP `Composer` global,
  `Conda`, `Linuxbrew`, `Snap`, `Flatpak`), cached OS security updates (never
  running `apt update` / `dnf makecache` / `pacman -Sy`), pending kernel reboot
  & offline distro EOL checks, and allowlisted HTTPS queries (`api.osv.dev` + 7
  language registries, sending strictly `(ecosystem, name, version)`; disabled
  automatically under `--offline` or `--strict-privacy`; opt out with
  `--no-packages`).
- **8. Installed AI Agent Skills & GitHub Provenance (`--skill-dir`,
  `--check-skill-repos`, enabled by default)**: Hybrid offline discovery across standard global
  skill roots (`~/.agents/skills`, `~/.claude/skills`, `~/.gemini/skills`,
  `~/.gemini/config/skills`, `~/.gemini/antigravity/skills`, `~/.codex/skills`,
  `~/.cursor/skills`, `~/.config/opencode/skills`, `~/.opencode/skills`,
  `~/.codeium/windsurf/skills`, `~/.omp/agent/skills`, `~/.pi/agent/skills`,
  `~/.openclaw/skills`, `~/.cline/skills`, `~/.roo/skills`,
  `~/.copilot/skills`), bounded plugin `skills/` directories, and repeatable
  `--skill-dir` paths; realpath deduplication with alias tracking and
  self-scanner exclusion. Static audit (all guard-protected, category `agent`):
  symlinks into Tier-1 credential stores or high-risk system/temp locations
  (runs under `--strict-privacy`), bundled ELF/Mach-O/PE binaries including
  hidden or known-malware names (runs under `--strict-privacy`), skill scripts
  for download-and-execute/reverse-shell/miner RCE, obfuscated execution,
  credential/key-store/cloud-IMDS access, persistence or agent-config
  tampering, network exfiltration, and plaintext remote HTTP, plus `SKILL.md`
  hidden/bidi/tag Unicode, risky shell commands, and prompt-injection cues
  (skipped for negated safety documentation). Offline local provenance
  resolution (`.git/config` incl. worktree `gitdir`, `.skill-lock.json`,
  `package.json`, `SKILL.md` frontmatter, builtin dirs, `local_only`) strips
  URL userinfo/tokens in memory. `--check-skill-repos` (enabled by default;
  disable with `--no-skill-repos` / `--no-check-skill-repos`) performs
  unauthenticated allowlisted `api.github.com` GETs for star trust tiers
  (`high` / `moderate` / `low` / `very_low`), repo age (`<30d` new repo),
  `archived` / `disabled` / transferred / `404` findings, and combined
  low-trust + static-finding escalation, halting cleanly on HTTP 403/429
  rate limits; zero network under `--offline` or `--strict-privacy`.

### 2. Immediate Read-Only Triage & Linux Server Judgment

Because Step 1 already ran `--deep`, `--packages`, and `--check-skill-repos`,
do **not** ask the user whether to run those modules later. Instead, if Step 1
surfaces any `HIGH` or `MEDIUM` findings that need context, **immediately run
the relevant read-only verification commands in this same pass** before
delivering the report:

- Targeted timeline or baseline queries (when a finding lacks auto-timeline
  context or a baseline is available):
  ```bash
  python3 "$SKILL_DIR/scripts/scan.py" --around "YYYY-MM-DD HH:MM:SS" --window 30
  python3 "$SKILL_DIR/scripts/scan.py" --file /path/to/suspicious/file
  python3 "$SKILL_DIR/scripts/scan.py" --diff /path/to/previous-baseline.json
  ```
- For deeper read-only binary/service triage (never on credential files):
  `readelf -h /path`, `ldd /path`, `stat /path`, `sha256sum /path`,
  `dpkg -S /path` or `rpm -qf /path`, `systemctl status <unit> --no-pager`,
  `journalctl -u ssh --since "24 hours ago" -n 50 --no-pager` (if investigating
  SSH brute-force or unauthorized logins).
- For any flagged AI agent skill (`skill_*` findings), review the flagged
  `SKILL.md` lines and skill scripts **read-only** in the same pass (never open
  Tier-1 credentials), starting from the redacted `scan.py` findings.
- Apply Linux Server / Cloud VPS judgment to avoid false alarms:
  - **Non-root visibility limits**: When `root=false`, `/root/.ssh`,
    `/etc/sudoers`, other users' `/proc/<pid>/exe`, and `iptables`/`ufw` may be
    partially unreadable. State this clearly in Confidence and suggest re-running
    with `sudo` if deeper host verification is required.
  - **Cloud-init defaults**: Cloud VPS images (AWS, GCP, DigitalOcean, Hetzner)
    commonly ship `/etc/sudoers.d/90-cloud-init-users` with `NOPASSWD: ALL` and
    `net.ipv4.ip_forward=1` on Docker/Kubernetes nodes—classify as `LOW` /
    expected infrastructure rather than active compromise.
  - **Container hosts**: Privileged or `docker.sock`-mounted containers such as
    Portainer, Traefik, Watchtower, or node-exporter are common in ops stacks;
    verify the image provenance and flag as hardening risk rather than active
    malware unless tied to an unknown image or suspicious command.
  - **Deleted executables after OS upgrades**: System daemons (`sshd`, `nginx`,
    `systemd-journald`) often show `/usr/sbin/... (deleted)` after `apt`/`dnf`
    security updates before restart. Contrast benign `/usr/sbin/... (deleted)`
    against `/memfd:... (deleted)` or `/tmp/... (deleted)` (which are `HIGH`).
  - **Package CVEs vs. active compromise (`--packages` Verdict Isolation)**:
    Unpatched `HIGH` CVEs, pending OS security updates, pending kernel reboots,
    or an EOL distro indicate **vulnerability exposure / patching debt**, NOT
    active malware compromise. `scan.py` isolates `category="packages"` from
    triggering `"Likely Compromised"` (capping clean-but-unpatched hosts at
    `"Needs Manual Review"`). Note honest coverage caveats from
    `packages.coverage_notes` (e.g., stale local APT/DNF caches, unfixed
    `no-dsa` distro-tracker filtering, Ubuntu Pro/ESM, or unindexed distros
    like Arch/RHEL/derivatives).
  - **Agent Skill Script & GitHub Provenance Triage**:
    - Inspect any flagged skill scripts or `SKILL.md` read-only (never open
      Tier-1 credentials or secret stores) to distinguish genuine threats
      (download-and-execute, obfuscated payload execution, credential/IMDS
      exfiltration, persistence or agent-config tampering) from benign
      security/admin tools (scanners that document detection patterns, backup
      or ops scripts that legitimately read environment variables or call
      APIs). Review the matched line and the skill's provenance before judging.
    - Interpret GitHub repository results: star trust tiers `>= 500` = **high**,
      `50–499` = **moderate**, `10–49` = **low**, `< 10` = **very low**;
      `404` = deleted, renamed, or private (private repos also return 404 to
      unauthenticated queries); `archived` = unmaintained; `disabled` = GitHub
      disabled the repo (high priority); `transferred` = redirects to a
      different `owner/repo` (verify the new owner); `local_only` = no public
      GitHub provenance found locally.
    - Explicitly treat low stars or `local_only` as a **review-priority signal,
      not proof of malware**. Low-star / 404 / local-only combined with
      suspicious script or instruction findings (`skill_script_*`,
      `skill_md_*`) requires high-priority manual audit.
    - Note any rate-limit or coverage caveats from
      `agent_skills.repo_check.coverage_notes`.

### 3. Deliver the Report (Required Scan Report Template)

Respond in the **same language as the user** (translate headings/labels
naturally while preserving exact paths, timestamps, PIDs, ports, hashes, and
clickable `[basename](file:///absolute/path)` links).

If inline HTML is supported, deliver the report inside the HTML page (adapting
[`report-example.html`](./report-example.html) to actual findings) and do NOT
duplicate it in Markdown text. Otherwise output this Markdown template:

```markdown
# Linux Server Security Scan Report

> [!NOTE | !WARNING | !CAUTION]
> *(Pick one exact marker matching Verdict — `[!NOTE]` for `No Compromise Detected`, `[!WARNING]` for `Needs Manual Review`, `[!CAUTION]` for `Likely Compromised`)*
> **Verdict: `<No Compromise Detected | Needs Manual Review | Likely Compromised>`** — `<1–2 sentence executive summary + Confidence & root/non-root visibility note>`

- **Confidence**: <High | Medium | Low> — <1-sentence reason, incl. root/non-root visibility>
- **Environment**: `<hostname>` | `<distro>` | Kernel `<release>` (`<arch>`) | Virt/Container: `<type>` | User: `<user>` (`root=<bool>`)
- **Privacy & Coverage**: Mode=`<standard|strict-privacy>` | Deep pkg verify=`<yes|no>` | Packages=`<off|online|offline|strict-privacy-offline>` | Agent Skills=`<discovered>` / Repo check=`<off|online|offline|strict-privacy-offline>` | Credential files opened=`0`

---

## 1. Host & Security Baseline

| Control | Status | Assessment |
| :--- | :--- | :--- |
| SELinux / AppArmor | `<status>` | `<OK / Hardening note>` |
| Firewall (`ufw`/`firewalld`/`nft`) | `<status>` | `<OK / Verify cloud SG>` |
| SSH (`sshd_config` & `authorized_keys`) | `<summary>` | `<OK / Risk note>` |
| Accounts (UID 0 & Login Shells) | `<summary>` | `<OK / Risk note>` |
| Kernel Hardening (ASLR / Taint) | `<summary>` | `<OK / Risk note>` |
| Containers & Exposed Ports | `<summary>` | `<OK / Risk note>` |

## 2. Suspicious & Notable Findings

### High / Medium Priority
*(If none: state "None — all inspected services, processes, listeners, kernel modules, staging areas, and containers passed verification.")*
- **[`<SEVERITY>`] `<Title>`** — [basename](file:///absolute/path)
  - **Timestamp / PID**: `<YYYY-MM-DD HH:MM:SS or pid=...>`
  - **Evidence**: `<cmdline / port / ELF arch / SHA-256 / package owner>`
  - **Triage Assessment**: `<Active threat indicator vs. Misconfiguration/hardening note>`

### Low Priority & Hygiene Notes
- **[`LOW`] `<Title>`** — [basename](file:///absolute/path) — `<brief explanation>`

## 3. Compromise Timeline & Recent Context

- **Suspected Time of Compromise**: `<YYYY-MM-DD HH:MM:SS & correlated artifact, or "None identified">`
- **Recent Activity (Last `<N>` Days)**: `<count>` modified systemd/cron/SSH items, `<count>` processes inspected, `<count>` listeners, `<count>` running containers.

## 4. Package Inventory, CVEs & Pending Updates *(Include Only When `--packages` Was Run)*

- **OS Health**: Distro EOL=`<status / date>` | Reboot Required=`<yes/no>` | Pending OS Security Updates=`<count>` | Cache Age=`<N days>`
- **Package Summary**: `<total>` installed (`<vulns>` vulnerable, `<outdated>` outdated) across `<ecosystems>`
- **Notable Available Updates & Coverage Notes**: `<top pending updates and any coverage_notes>`

*(Optional single conditional alert if relevant: `> [!WARNING]` for urgent high-severity CVEs / EOL distro / pending kernel reboot, OR `> [!NOTE]` for CVE Verdict Isolation / local cache staleness / distro-tracker caveats.)*

## 5. Installed AI Agent Skills & GitHub Provenance *(Include When Skills Were Discovered)*

- **Discovery Summary**: `<total>` skill(s) discovered (`<self_scanner>` self-scanner) | GitHub provenance=`<count>` | Repo check=`<off|online|offline|strict-privacy-offline>`
- **Skills**:

| Skill | Canonical Path | GitHub Repo | Stars / Status | Script / SKILL.md Verdict |
| :--- | :--- | :--- | :--- | :--- |
| `<name>` | `<realpath>` | `<owner/repo or local_only / builtin>` | `<stars + trust tier, archived / disabled / 404 / transferred / not checked>` | `<clean / flagged: skill_script_* / skill_md_* / manual review needed>` |

- **Coverage / Rate-Limit Notes**: `<agent_skills.repo_check.coverage_notes or "none">`

> [!NOTE]
> Low GitHub stars, new repositories (`<30d`), unauthenticated `404` (which also occurs for private repos), and `local_only` provenance are review-priority signals—not standalone proof of malware.

## 6. Recommended Next Steps *(Read-Only — No Changes Made)*

> [!IMPORTANT]
> **Read-Only Audit**: 0 files modified, 0 services stopped, 0 processes killed, and 0 credential files opened. Explicit confirmation is required before running any remediation or hardening command. *(If `root=false`, note limited visibility into `/root/.ssh`, `/etc/sudoers`, other users' `/proc/<pid>/exe`, and `iptables`/`ufw`.)*

1. **Immediate Containment / Remediation** *(requires your confirmation before any action)*: `<specific actions or "No remediation required.">`
2. **Credential & Key Rotation**: `<SSH keys, cloud IAM/instance credentials, DB/API tokens if compromised>`
3. **Hardening Recommendations**: `<e.g., disable PasswordAuthentication, bind Redis/Docker to localhost, enable ufw/nftables>`
4. **Agent Skill Review**: `<remove or pin untrusted local_only / low-trust skills with HIGH static findings, inspect flagged scripts, and rotate any credentials exposed to them>`

> [!TIP]
> Save a clean JSON baseline (`python3 scripts/scan.py --format json > baseline.json`) for future `--diff` drift detection, and re-run with `sudo` if non-root visibility limits applied.
```

### 4. Offer Next Steps (After the Complete Report Is Rendered)

Always render the full Section 3 Scan Report first, then append 2–4 tailored,
read-only-first next-step options in plain text below the report (never call a
blocking interactive choice tool in the same turn that renders the report). Do
**not** suggest running modules that Step 1 already executed (`--deep`,
`--packages`, `--check-skill-repos`); offer only genuinely incremental actions
(e.g., re-running with `sudo` if `root=false`, saving a `--format json`
baseline for future `--diff`, deeper forensics on a specific flagged artifact,
or user-confirmed remediation/hardening).

### 5. Incident Response & Containment Guide *(Only If Active Compromise Is Found)*

> [!CAUTION]
> **Contain before cleanup & never rotate credentials on a compromised host.**
> Remain strictly read-only until the user explicitly confirms every mutating
> step. Restrict egress at the cloud Security Group or VPS firewall before
> deleting artifacts, rebuild from a clean OS image if an LKM rootkit or
> trojanized system binary is confirmed, and rotate all credentials from a
> separate clean machine.

When a scan reveals confirmed `HIGH` active compromise (cryptominer, webshell,
LKM rootkit, fileless `memfd` implant, or unauthorized SSH backdoor):

1. **Network containment first**: Restrict inbound/outbound traffic at the
   cloud Security Group / VPS firewall (blocking C2 / mining pool egress while
   keeping only the admin's management IP over SSH) before deleting artifacts.
2. **Preserve forensic evidence**: Record flagged binary SHA-256 hashes,
   `ss -tunp` connections, `/proc/<pid>/maps`, systemd/cron files, and `±30m`
   timelines before removing files. Take a cloud volume snapshot if available.
3. **Safe Linux removal order (only after explicit confirmation)**:
   - Check for immutable flags (`lsattr`) on rogue cron, `/etc/ld.so.preload`,
     or binaries (`chattr -i` only if attacker locked them).
   - Disable and stop rogue systemd units (`systemctl disable --now <unit>`)
     and remove malicious cron / `/etc/ld.so.preload` / udev / SSH
     `authorized_keys` persistence **before** killing the running PID so a
     watchdog does not respawn it.
   - If a **kernel rootkit (LKM)** or **trojanized system binary** (`--deep`
     checksum failure on `sshd`, `pam_unix.so`, `ps`, `sudo`) is confirmed,
     treat the host as untrusted: **rebuild from a clean OS image** rather than
     attempting in-place cleanup.
4. **Rotate credentials from a separate clean machine**: Rotate all SSH keys,
   VPS/cloud IAM keys & instance metadata roles, database passwords, TLS
   private keys, Docker registry tokens, and `.env` application secrets.
