<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="Linux Security Scan Skill" height="56">
  </picture>
</p>

<p align="center">
  唯讀、零機密外洩的 Linux 伺服器與雲端 VPS 資安健檢技能，專注偵測 SSH 後門、挖礦木馬、核心 Rootkit、Webshell 與容器逃逸風險。
</p>

<p align="center">
  <a href="README.md">English</a> · 繁體中文
</p>

---

一套專為 **Linux Server / Cloud VPS**（Debian/Ubuntu、RHEL/Fedora/Rocky/Alma、Arch、Alpine 與容器主機）設計的唯讀、零機密外洩 AI Agent 技能與獨立 CLI 健檢腳本（`v1.4.0`），涵蓋 SSH 後門、挖礦程式（XMRig、Kinsing、Outlaw、TeamTNT）、`systemd`/`cron`/`udev`/`ld.so.preload` 持久化、LKM 核心 Rootkit、無檔案 `memfd` 執行、Webshell、危險 SUID/Capabilities、高風險暴露埠位、容器逃逸、預設啟用的套件 CVE 漏洞、待安裝系統安全更新、核心待重開機與發行版 EOL 稽核（`--packages`），以及已安裝 AI Agent Skills 的安全稽核、離線 GitHub 來源追溯與預設啟用的倉庫健康度／星數評估（`--skill-dir`、`--check-skill-repos`）。

需要 macOS 版本？請參閱姊妹專案 [macos-security-scan-skill](https://github.com/edward-hsu-1994/macos-security-scan-skill)。

> [!WARNING]
> **安裝任何 Skill 前，請務必確認來源受信任。** 在安裝或啟用任何第三方 Skill（包含本儲存庫）之前，請先確認其來源可靠；你也可以先請 AI 協助以唯讀方式預先檢視該 Skill 的 `SKILL.md` 與附帶腳本，確認其執行行為與權限邊界無異常後再安裝使用。

## 為什麼採用「腳本 + AI Skill」架構？

伺服器資安初篩大多為確定性檢查，透過零外部依賴的 Python 3.8+ 標準函式庫腳本先完成資料收集與風險排序，再交由 AI 進行判讀：

- **程式碼層級保護機密** — 透過硬性檔案存取守門員（`_guard()`）禁止開啟 `/etc/shadow`、`/proc/*/environ`、SSH/TLS/K8s 私鑰與 `.env` 檔案，略過 systemd `Environment=` 值與 Docker `Config.Env`，並在輸出進入 LLM 上下文前進行多層遮罩。
- **快速執行、節省 Token** — 約 1–2 秒即可完成 `/proc`、Socket、持久化目錄、核心模組、暫存區與容器掃描，只輸出按嚴重度（`HIGH` / `MEDIUM` / `LOW`）排序的異常項目。
- **讓 AI 專注資安判讀** — 區分雲端映像檔預設值（如 `90-cloud-init-users`）、監控容器與套件更新後的 `(deleted)` 行程，和真正的挖礦程式、Rootkit 或 SSH 後門，並依技能來源與審查優先度（星數與倉庫年齡僅為訊號，並非惡意軟體定論）判讀被標記的 agent 技能腳本。
- **清晰且跨環境相容的報告呈現** — 支援於支援內嵌頁面的 AI 客戶端輸出互動式 HTML 報告，並在 Markdown 報告中使用原生 **GitHub Flavored Markdown（GFM）Alerts**（`[!NOTE]`、`[!TIP]`、`[!IMPORTANT]`、`[!WARNING]`、`[!CAUTION]`）突顯判定結果、唯讀保證、注意事項與高風險處置警告，在 Orca Chat 與 GitHub 原生渲染，於純文字終端機／SSH 下亦可自然退回標準引言區塊閱讀。

## 確定性報告管線（v1.4.0）

`scripts/scan.py` 輸出機器可讀 JSON，每筆 finding 均附帶穩定的 `finding_key`（以 `{"category","code","path","title"}` 正規化 JSON 計算 SHA-256），而 [`scripts/render_report.py`](./scripts/render_report.py) 是 HTML/CSS/JS 與 GFM Markdown 呈現的唯一擁有者。AI Agent 絕不手寫報告版面。

```bash
RUN_DIR="${ORCA_CHAT_SCRATCH_DIR:-/tmp}"

# 1. 確定性掃描 JSON（每筆 finding 均含 finding_key: f_<64 hex>）
python3 scripts/scan.py --format json > "$RUN_DIR/scan.json"

# 2. 選用 AI 判讀覆蓋層（schema_version: 1），寫入 "$RUN_DIR/triage.json"
#    - language: "en" | "zh-TW"（須與 --lang 相符）
#    - finding_assessments[].finding_key: 直接複製 scan.json 中的值（^f_[0-9a-f]{64}$）
#    - recommended_next_steps: 僅限以下 4 個 Linux 鍵
#      immediate_remediation, credential_rotation, optional_hardening, agent_skill_review

# 3. 輸出 HTML 或 Markdown（en / zh-TW）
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

- **Orca 行內視覺（`$ORCA_CHAT_SCRATCH_DIR`）**：將 HTML 寫入 `$RUN_DIR` 內全新的單層唯一檔名（符合 `^[A-Za-z0-9._-]+\.html$`），再以 `::orca-visual` 前置行引用該檔名。切勿在 Markdown 文字中重複整份報告——僅保留 1–2 句開場白（可搭配一則對應的 GFM verdict alert）與 2–4 個唯讀優先的後續選項。
- **固定章節順序（Option B）**：`Header` → `6 KPI Cards` → `Scan Coverage` → 條件顯示 `Baseline Diff` → `1. Host & Security Baseline` → `2. Findings` → `3. Timeline & Recent Context` → `4. Package Inventory, CVEs & Pending Updates` → `5. Agent Skills & GitHub Provenance` → `6. Recommended Next Steps` → 條件顯示 `7. Incident Response & Containment Guide`。章節 `1–6` 永遠保留固定插槽與標準化空狀態／略過訊息；`Baseline Diff` 僅於提供 `--diff` 時顯示；章節 `7` 僅於判定為 `Likely Compromised` 時顯示。此順序消除了舊版 Section 5 編號衝突。
- **統一嚴重度標示與語言**：所有可見嚴重度指標、徽章與篩選藥丸在 `en` 與 `zh-TW` 均使用大寫英文 `HIGH`、`MEDIUM`、`LOW`——標準摘要為 `HIGH: X | MEDIUM: Y | LOW: Z`，篩選藥丸為 `All (N)` / `全部 (N)`、`HIGH (X)`、`MEDIUM (Y)`、`LOW (Z)`（`N = X + Y + Z`）。GFM alert 標記（`[!NOTE]`、`[!TIP]`、`[!IMPORTANT]`、`[!WARNING]`、`[!CAUTION]`）在兩種語言中皆保留英文，其餘標籤與內文則本地化。
- **自包含且離線**：輸出的 HTML 不內嵌任何外部資源、搭載嚴格 CSP，且體積低於 `500 KiB`；`render_report.py` 不含任何網路／子行程／動態執行匯入，所有檔案 I/O 均經受保護的原子寫入函式（拒絕敏感路徑、不跟隨符號連結、拒絕多重硬連結）。

## 零機密外洩隱私架構

[`scripts/scan.py`](./scripts/scan.py) 與 [`scripts/packages.py`](./scripts/packages.py) 內所有檔案讀取皆受 `tests/test_scan.py` 中的 **AST 原始碼稽核測試（`TestSourceAudit`）** 約束，僅允許透過五個受保護讀取函式（`safe_read_head`、`safe_read_text`、`safe_read_bytes`、`safe_sha256`、`safe_read_go_buildinfo`）進行。[`scripts/skill_repos.py`](./scripts/skill_repos.py) 則完全沒有直接檔案開啟，並受 AST 稽核約束僅能使用單一白名單 HTTPS 閘道且不讀取任何憑證：

1. **Tier 1 — 機密儲存區（絕對不開啟，含符號連結與大小寫解析）**
   `is_sensitive_path()` 會先解析 symlink 並阻擋 `/etc/shadow*`、`/etc/gshadow*`、`/etc/security/opasswd`、`/proc/*/environ`、`/proc/*/mem`、`/proc/kcore`、`/etc/ssh/ssh_host_*_key`、`/etc/ssl/private`、`/etc/pki/tls/private`、`/etc/letsencrypt/{live,archive}`、`/etc/wireguard`、`/etc/openvpn`、`/etc/ipsec.secrets`、`/etc/kubernetes/pki`、`/etc/kubernetes/*.conf`、`/var/run/secrets`、`/run/secrets`、`/var/lib/docker/swarm`、`/var/lib/etcd`、`~/.ssh/*`（僅 `authorized_keys`/`authorized_keys2` 允許以 Tier 2 擷取公鑰指紋與選項）、`~/.aws`、`~/.kube`、`~/.gnupg`、`~/.docker`、`~/.azure`、各類雲端 CLI 設定目錄、`.env*`、`.netrc`、`.npmrc`、`.pypirc`、`.pgpass`、`.my.cnf`、`wp-config.php`、`.htpasswd`、`*secret*`、`*credentials*`、`*.pem`、`*.key`、`*.p12`、`*.kdbx`。
2. **Tier 2 — 混合組態檔（記憶體結構化解析 + 遮罩）**
   `sshd_config`、`authorized_keys`（僅輸出公鑰類型、指紋前綴與 `command=`/`environment=` 選項；若偵測到私鑰標頭立即中止）、systemd 單元（`Environment=` 僅取變數名稱）、cron、sudoers、shell rc/history、`/proc/<pid>/cmdline`、Webshell 片段、Git 與 AI Agent/MCP 設定，以及已安裝技能檔案（`SKILL.md`、技能腳本、`.git/config`、`.skill-lock.json`、`package.json`）均於記憶體解析並通過多層 `redact()` 遮罩。
3. **`--strict-privacy` 極致隱私模式**
   完全跳過所有 Tier-2 文字/歷史/命令列/`authorized_keys` 讀取，僅憑檔案系統中繼資料、ELF 標頭、`/proc` 連結與 maps、`/proc/modules` 及 Socket 狀態完成掃描（agent 技能符號連結與內附二進位檔檢查仍會執行），並強制 **零** 對外 HTTPS 連線（`packages_mode`／`skill_repos_mode` = `strict-privacy-offline`）。
4. **絕不執行洩漏機密或變更快取的子指令**
   絕不呼叫 `env`、`printenv`、`ps eww`、未過濾的 `docker inspect`（強制使用不含 `.Config.Env` 的 `--format` 模板），亦絕不執行 `apt update`、`dnf makecache`、`pacman -Sy` 等寫入型套件指令，且所有子行程皆綁定 `stdin=/dev/null`。
5. **預設完整掃描與 8 站白名單 HTTPS 邊界（`--packages`，`--no-packages` 可停用）**
   `scan.py` 本身完全不含網路連線模組、也絕不自行連網；預設完整掃描會同時啟用 `--deep`、`--packages` 與 `--check-skill-repos`，可分別以 `--no-deep`、`--no-packages`、`--no-skill-repos`（`--no-check-skill-repos`）停用。當套件稽核在未開啟 `--offline` 或 `--strict-privacy` 下執行時，延遲載入的 [`scripts/packages.py`](./scripts/packages.py) 僅會查詢 8 個白名單 HTTPS 站台（`api.osv.dev`、`pypi.org`、`registry.npmjs.org`、`crates.io`、`rubygems.org`、`proxy.golang.org`、`repo.packagist.org`、`formulae.brew.sh`，含轉址二次校驗），且僅傳送 `(ecosystem, name, version)`，絕不開啟 `~/.npmrc`、`~/.pypirc`、`~/.composer/auth.json` 或 `/etc/apt/auth.conf`。`--offline` 或 `--strict-privacy` 會強制 **零** 對外 HTTPS 連線（`packages_mode` = `offline` 或 `strict-privacy-offline`）。
6. **預設啟用的未認證 GitHub 倉庫白名單邊界（`--no-skill-repos`／`--no-check-skill-repos` 可停用）**
   僅在技能倉庫檢查啟用時（預設啟用；可用 `--no-skill-repos`／`--no-check-skill-repos` 停用）由 `scan.py` 延遲載入 [`scripts/skill_repos.py`](./scripts/skill_repos.py)，且只會向單一白名單 HTTPS 主機（`api.github.com`）發送未認證公開 `GET` 請求，包含轉址二次校驗（僅 HTTPS、僅 443/None 埠、禁止 URL userinfo）、嚴格 `owner`/`repo` 驗證與固定標頭（`Accept: application/vnd.github+json`、`X-GitHub-Api-Version: 2022-11-28`、`User-Agent: linux-security-scan/{version}`）。絕不讀取或傳送 GitHub Token 或任何認證標頭，並在 `--offline` 或 `--strict-privacy` 下完全不連網（`skill_repos_mode` = `offline` 或 `strict-privacy-offline`）。本機 `.git/config` 遠端 URL 中的帳密／Token 僅於記憶體中丟棄，絕不寫入報告。

## 掃描涵蓋項目

| 檢查區塊 | 稽核內容 |
| :--- | :--- |
| **0. 基線、核心、SSH 與帳號** | 發行版/核心/虛擬化與容器偵測、SELinux/AppArmor、`sysctl` 強化（ASLR、`kptr_restrict`、`dmesg_restrict`、`ptrace_scope`）、防火牆（`ufw`/`firewalld`/`nftables`/`iptables`）、`sshd_config`、`authorized_keys`（權限、近期異動、`command=` 強制指令）、`/etc/passwd` 異常 UID 0 與低 UID 登入帳號、`/etc/sudoers*`、`/etc/pam.d/*`（`pam_exec.so` 與非標準 `.so`）、`/etc/hosts` 網域劫持 |
| **1. 持久化機制** | `/etc/ld.so.preload` 與 `/etc/ld.so.conf.d/*`、systemd `.service`/`.timer`（`LD_PRELOAD` 注入、風險 `ExecStart`、直譯腳本內容檢查、root 可寫入目標、未封裝 systemd generator）、cron 與使用者 crontab、`rc.local`、`/etc/udev/rules.d/*`（`RUN+=`）、`/etc/update-motd.d/*`、網路 dispatcher hooks、shell rc 檔、`$PATH` 保護指令劫持、Python `site-packages/*.pth` 啟動鉤子 |
| **2. 核心模組與二進位完整性** | `/proc/modules` 與核心 taint 旗標（`F`/`O`/`E`）、已知 LKM Rootkit 名稱（`diamorphine`、`reptile`、`suterusu`、`bdvl` 等）、暫存區與 GTFOBins 危險 SUID/SGID 二進位檔、高風險 Linux Capabilities（`getcap`）、預設 `--deep` 系統套件雜湊校驗（`dpkg -V`、`rpm -Va`、`apk audit`；可用 `--no-deep` 停用） |
| **3. 暫存區植入物與 Webshell** | 深度掃描 `/tmp`、`/var/tmp`、`/dev/shm`、`/run/shm`、`/var/lock` 中的 ELF 執行檔、隱藏目錄、已知挖礦/殭屍網路檔名（`xmrig`、`kdevtmpfsi`、`kinsing`）與暫存外洩檔（僅看中繼資料）；掃描常見 Webroot（`/var/www`、`/srv/www`、`/usr/share/nginx/html`）中的 Webshell 特徵、上傳目錄可執行腳本與異常 ELF 檔 |
| **4. 執行中行程與網路監聽** | 即時 `/proc` 稽核：無檔案 `memfd_create` 執行、偽裝核心執行緒（`[kworker/...]` 卻有實體 exe）、已刪除但仍在執行的風險二進位檔、`/proc/<pid>/maps` 從 `/tmp`/`/dev/shm` 載入的 `.so`、挖礦與反向 Shell 命令列；透過 `ss`（含純 Python `/proc/net/tcp` 備援）檢查全介面暴露高風險埠（Docker `2375`、Redis `6379`、MongoDB `27017`、Memcached `11211`、Kubelet `10250`、etcd `2379`）、不可信監聽程式與對外礦池連線 |
| **5. 容器與開發工具鏈** | Docker/Podman socket 權限（`0666`）、`/etc/docker/daemon.json` 未加密 TCP 監聽、執行中容器（`--privileged`、掛載 `/` 或 `docker.sock`、`--pid=host --net=host`、挖礦映像檔 — 絕不讀取 `Config.Env`）、容器內部 `CAP_SYS_ADMIN`/socket 逃逸檢測、shell history（含 `/dev/null` 反鑑識符號連結）、Git hooks 與 AI Agent/MCP 設定 |
| **6. 時間軸與 `--diff` 基線比對** | 近期（預設 14 天）持久化與認證異動、偵測 `HIGH` 異常時自動展開 `±30m` 時間軸、`--around` / `--file` 指定時間軸，以及唯讀 `--diff <baseline.json>` 飄移比對 |
| **7. 套件盤點、CVE 與系統更新／EOL（`--packages`，預設啟用）** | 本地套件盤點與 OSV.dev 漏洞查詢：涵蓋 Linux 發行版套件（`Debian`、`Ubuntu`/`Ubuntu:Pro`、`Alpine`、`Rocky Linux`、`AlmaLinux` — 支援 backport 版號並過濾無修補 `no-dsa`/negligible 雜訊；`Arch`、`RHEL`/`Fedora`/`SUSE`、`Snap`、`Flatpak` 提供本地盤點與快取更新）、純 Python 解析 ELF `.go.buildinfo`（支援 GNU `strip` 後的 `/usr/local/bin` 與 `~/go/bin` Go 執行檔，無須安裝 `go` CLI）、`PyPI`（`dist-info`/`pipx`/`uv`/`conda`）、`npm`/`pnpm`/`bun`、`crates.io`、`RubyGems`、PHP `Composer` 全域套件與 `Linuxbrew`；並檢查本地快取安全更新、核心待重開機、離線發行版 EOL 與 **Verdict 隔離**（未修補 CVE 不會誤判為 `Likely Compromised`）。可用 `--no-packages` 停用；`--offline`／`--strict-privacy` 強制零網路 |
| **8. 已安裝 AI Agent Skills 與 GitHub 來源追溯（`--skill-dir`、`--check-skill-repos`，預設啟用）** | 自動探索標準全域技能目錄、受限深度插件 `skills/` 目錄與可重複指定的 `--skill-dir`；以 realpath 去重並保留別名，排除掃描器自身技能。離線靜態稽核：符號連結指向 Tier-1 憑證儲存區或高風險系統／暫存位置、內附 ELF/Mach-O/PE 二進位檔（隱藏檔或已知惡意檔名為 `HIGH`）、技能腳本（下載後執行／反向 Shell／挖礦 RCE、混淆執行、憑證／IMDS 存取、持久化或 Agent 設定竄改、外洩、明文遠端 HTTP）與 `SKILL.md`（隱藏／雙向控制／Tag Unicode、風險指令並排除明確禁止的安全說明、提示注入線索）。離線本機來源追溯（`.git/config` 含 worktree `gitdir`、`.skill-lock.json`、`package.json`、frontmatter、內建目錄、`local_only`）；未認證 `api.github.com` 查詢星數信任等級、倉庫年齡（`<30d`）、`archived`/`disabled`/轉移/`404` 發現、低信任加上靜態發現的升級告警，以及 403/429 速率限制處理。可用 `--no-skill-repos`（`--no-check-skill-repos`）停用；`--offline`／`--strict-privacy` 強制零網路 |

**統一的 Agent Skills 發現代碼（`skill_*`）**：`skill_symlink_sensitive`、`skill_symlink_suspicious`、`skill_binary_untrusted`、`skill_script_download_exec`、`skill_script_obfuscated_exec`、`skill_script_credential_access`、`skill_script_persistence`、`skill_script_network_exfil`（`MEDIUM`）、`skill_script_insecure_http`（`LOW`）、`skill_md_hidden_unicode`、`skill_md_risky_command`、`skill_md_prompt_injection`，以及 `skill_repo_disabled`、`skill_repo_not_found`、`skill_repo_low_trust_with_findings`、`skill_repo_archived`、`skill_repo_transferred`、`skill_repo_very_low_stars`（`LOW`，掃描器自身與 builtin 技能略過）。每次執行 GitHub 倉庫查詢上限為 `DEFAULT_MAX_REPOS = 40` 個不重複倉庫。

## 專案目錄結構

```text
linux-security-scan-skill/
├── .github/
│   └── workflows/
│       └── ci.yml            # Linux CI（單元測試、AST 稽核、冒煙檢查）
├── assets/
│   ├── wordmark.svg          # 淺色模式標誌
│   └── wordmark-dark.svg     # 深色模式標誌
├── SKILL.md                  # AI Skill 指令、報告範本、事件回應指南與零機密規則
├── report-example.html       # 匿名化行內 HTML 報告範例（由 render_report.py 產生）
├── scripts/
│   ├── scan.py               # 唯讀 Linux 伺服器初篩腳本（預設完整掃描，Python 3.8+ 標準庫）
│   ├── render_report.py      # 確定性 HTML/GFM Markdown 報告渲染器（en / zh-TW，<500 KiB）
│   ├── packages.py           # 延遲載入的套件盤點、OSV CVE、快取更新、重開機與 EOL 模組
│   └── skill_repos.py        # 延遲載入的未認證 api.github.com 技能倉庫健康度／星數模組
├── tests/
│   ├── fixtures/             # 供 report-example.html 使用的匿名化 scan/triage JSON 測試資料
│   ├── test_scan.py          # 單元測試與 AST 檔案存取／網路／唯讀指令稽核
│   ├── test_render_report.py # 渲染器結構、AST、多語系、確定性與截斷測試
│   ├── test_packages.py      # --packages 收集器、ELF Go 與 OSV 的 100% 離線模擬測試
│   └── test_skill_repos.py   # --check-skill-repos 的 100% 離線模擬測試
├── LICENSE                   # MIT License
├── README.md                 # 英文說明文件
└── README.zh-TW.md           # 繁體中文說明文件
```

## 手動執行方式

```bash
# 完整單次全項目稽核（預設：主機掃描 + --deep + --packages + --check-skill-repos）
# 建議搭配 sudo 以取得完整的 /root、/proc/<pid>/exe 與防火牆資訊。
python3 scripts/scan.py
sudo python3 scripts/scan.py

# 完整單次 100% 離線稽核（零網路連線；所有本機模組仍完整執行）
python3 scripts/scan.py --offline
sudo python3 scripts/scan.py --offline

# 停用模組的快速主機掃描（關閉深度雜湊校驗、套件稽核與技能倉庫檢查）
python3 scripts/scan.py --no-deep --no-packages --no-skill-repos

# 個別停用選項（--deep／--packages／--check-skill-repos 明確啟用別名仍相容）
python3 scripts/scan.py --no-deep
python3 scripts/scan.py --no-packages
python3 scripts/scan.py --no-skill-repos
python3 scripts/scan.py --no-check-skill-repos

# 極致隱私模式（僅檢查中繼資料、ELF 標頭、/proc 連結、核心模組與 Socket；零網路）
python3 scripts/scan.py --strict-privacy

# 在預設完整掃描中加入自訂 AI agent 技能目錄
python3 scripts/scan.py --skill-dir /path/to/skills

# 搭配明確旗標時的零網路用法（在 --offline／--strict-privacy 下自動停用連網）
python3 scripts/scan.py --packages --offline
python3 scripts/scan.py --check-skill-repos --offline
python3 scripts/scan.py --strict-privacy --packages
python3 scripts/scan.py --strict-privacy --check-skill-repos

# 輸出結構化 JSON（可保存作為 --diff 基線快照）
python3 scripts/scan.py --format json > baseline.json

# 與先前基線快照進行唯讀差異比對（加上 --offline 可零網路執行）
python3 scripts/scan.py --diff baseline.json
python3 scripts/scan.py --offline --diff baseline.json

# 顯示全部 LOW 項目並擴大近期異動視窗
python3 scripts/scan.py --verbose --since-days 30

# 針對特定時間點或可疑檔案建立 ±30 分鐘時間軸
python3 scripts/scan.py --around "2026-12-19 10:30:00" --window 30
python3 scripts/scan.py --file /tmp/suspicious

# 確定性報告管線：掃描 JSON -> 選用 triage JSON -> HTML 或 Markdown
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

# 執行單元測試、AST 隱私稽核與渲染器契約測試
python3 -m unittest discover -s tests -v
```

## 全域安裝技能

適用於所有支援 `SKILL.md` 規範的 AI 客戶端，將本專案符號連結至全域 skills 目錄即可：

```bash
# 共用 agent skills 目錄
ln -s ~/SourceCodes/linux-security-scan-skill ~/.agents/skills/linux-security-scan

# Antigravity
ln -s ~/SourceCodes/linux-security-scan-skill ~/.gemini/config/skills/linux-security-scan
```
