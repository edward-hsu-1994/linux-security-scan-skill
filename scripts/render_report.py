#!/usr/bin/env python3
"""Deterministic Linux security scan report renderer (HTML + GFM Markdown).

Python 3.8+ standard library only. Zero network imports, zero child processes,
zero third-party packages. Reads a Linux scan JSON document (from
scan.py --format json) and an optional schema-validated triage overlay, then
renders a deterministic report.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import html
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = str(Path(__file__).resolve().parent)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
import scan  # noqa: E402

VERSION = "1.4.0"
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_TRIAGE_BYTES = 2 * 1024 * 1024
HTML_MAX_BYTES = 500 * 1024

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
       "connect-src 'none'; img-src 'none'; base-uri 'none'; form-action 'none'")

SEV_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
CLEAN = "No Compromise Detected"
REVIEW = "Needs Manual Review"
COMPROMISED = "Likely Compromised"
VERDICT_KEYS = {CLEAN: "clean", REVIEW: "review", COMPROMISED: "compromised"}
CONFIDENCE_VALUES = ("High", "Medium", "Low")
DISPOSITIONS = ("malicious", "suspicious", "needs_review", "likely_benign", "benign", "informational")
NEXT_STEP_KEYS = ("immediate_remediation", "credential_rotation", "optional_hardening", "agent_skill_review")
FINDING_KEY_RE = re.compile(r"^f_[0-9a-f]{64}$")

DIFF_SNAPSHOT_KEYS = (
    "uid0_users",
    "shell_users",
    "authorized_keys",
    "ld_so_preload",
    "systemd_units",
    "cron_files",
    "kernel_modules",
    "suid_binaries",
    "listeners",
    "containers",
    "agent_skills",
    "finding_keys",
    "packages",
    "package_finding_keys",
)

# Collection maxima bounding pathological input before HTML budgeting.
CAP_FINDINGS = 2000
CAP_SKILLS = 500
CAP_PACKAGE_UPDATES = 500
CAP_ECOSYSTEMS = 100
CAP_TIMELINE_ANCHORS = 20
CAP_TIMELINE_EVENTS = 200
CAP_RECENT_ITEMS = 100
CAP_DIFF_INVENTORY = 200

# Display caps (Unicode code points).
CAP_TITLE = 300
CAP_DETAIL_KEY = 80
CAP_DETAIL_VALUE = 1000
CAP_PATH_DISPLAY = 1024
CAP_PATH_STORE = 4096
CAP_ASSESSMENT = 2000
CAP_ACTION = 1000
CAP_NEXT_STEP = 600
CAP_NOTE = 600

LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "report_title": "Linux Server Security Scan Report",
        "verdict_label": "Verdict",
        "verdict_clean": "No Compromise Detected",
        "verdict_review": "Needs Manual Review",
        "verdict_compromised": "Likely Compromised",
        "confidence": "Confidence",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "confidence_high": "High",
        "confidence_medium": "Medium",
        "confidence_low": "Low",
        "secrets_opened": "Secrets Opened",
        "kpi_vulns_updates": "Vulns / OS Sec Updates",
        "kpi_runtime": "Scan Runtime",
        "kpis": "KPIs",
        "coverage": "Scan Coverage",
        "baseline_diff": "Baseline Diff",
        "section_1": "1. Host & Security Baseline",
        "section_2": "2. Findings",
        "section_3": "3. Timeline & Recent Context",
        "section_4": "4. Package Inventory, CVEs & Pending Updates",
        "section_5": "5. Agent Skills & GitHub Provenance",
        "section_6": "6. Recommended Next Steps",
        "section_7": "7. Incident Response & Containment Guide",
        "control": "Control",
        "status": "Status",
        "assessment": "Assessment",
        "yes": "Yes",
        "no": "No",
        "unknown": "Unknown",
        "enabled": "Enabled",
        "disabled": "Disabled",
        "on": "On",
        "off": "Off",
        "all": "All",
        "search_placeholder": "Filter by path, category, code, or keyword…",
        "copy": "Copy path",
        "copied": "Copied",
        "copy_failed": "Copy failed",
        "evidence": "Evidence",
        "triage_assessment": "Triage Assessment",
        "recommended_action": "Recommended Action",
        "immediate_remediation": "Immediate Remediation",
        "credential_rotation": "Credential & Key Rotation",
        "optional_hardening": "Optional Hardening",
        "agent_skill_review": "Agent Skill Review",
        "none": "None",
        "not_applicable": "N/A",
        "empty_no_findings": "No suspicious or notable findings were reported.",
        "empty_no_priority": "No HIGH or MEDIUM findings.",
        "read_only_boundary": "Read-Only Audit: 0 files modified, 0 services stopped, 0 processes killed, and 0 credential files opened. Explicit confirmation is required before running any remediation or hardening command.",
        "assess_ok": "OK",
        "assess_risk": "Risk",
        "assess_review": "Review",
        "assess_hygiene": "Hygiene",
        "assess_unknown": "Unknown",
        "kpi_high_sub_zero": "No HIGH findings",
        "kpi_high_sub_nonzero": "Immediate review",
        "kpi_medium_sub": "Manual review",
        "kpi_low_sub": "Hygiene & baseline",
        "kpi_pkg_sub": "{installed} installed · {mode}",
        "kpi_secrets_sub": "Tier-1 guard active",
        "kpi_runtime_sub": "{procs} procs · {listeners} listeners · {containers} containers",
        "row_selinux_apparmor": "SELinux / AppArmor",
        "row_firewall": "Firewall",
        "row_kernel": "Kernel Hardening & Taint",
        "row_accounts": "Accounts & PAM",
        "row_ssh": "SSH Daemon",
        "row_containers_ports": "Containers & Exposed Ports",
        "row_shells": "{n} shells",
        "cov_privacy": "Privacy Mode",
        "cov_deep": "Deep Package Verify",
        "cov_packages": "Packages",
        "cov_skill_repos": "Skill Repos",
        "cov_not_run": "Not run",
        "cov_root": "Root",
        "cov_since_days": "Since Days",
        "cov_refused_reads": "Secrets Opened / Refused",
        "cov_skipped_tier2": "Skipped Tier-2 Items",
        "cov_processes": "Processes (Unreadable Exe)",
        "cov_systemd_cron": "Systemd / Cron",
        "cov_listeners_containers": "Listeners / Containers",
        "cov_kernel_modules": "Kernel Modules",
        "cov_staging_webroot": "Staging / Webroot Files",
        "cov_skills": "Agent Skills",
        "cov_check_errors": "Check Errors",
        "cov_mode_standard": "standard",
        "cov_mode_strict": "strict-privacy",
        "cov_deep_tool": "Yes ({tool})",
        "meta_scanner": "Scanner",
        "meta_scan_time": "Scan Time",
        "meta_duration": "Duration",
        "meta_hostname": "Hostname",
        "meta_os": "OS",
        "meta_kernel": "Kernel",
        "meta_virt": "Virt",
        "meta_container": "Container",
        "meta_user": "User",
        "meta_root": "root",
        "meta_privacy": "Mode",
        "f_all": "All",
        "f_category": "Category",
        "f_code": "Code",
        "f_timestamp": "Timestamp",
        "f_disposition": "Disposition",
        "f_low_summary": "LOW Priority & Hygiene Notes ({n})",
        "f_no_match": "No findings match the current filter.",
        "f_filter_note": "Filters apply to the {rendered} rendered findings; {total} total findings were reported.",
        "priority_findings": "HIGH / MEDIUM Priority",
        "low_findings": "LOW Priority & Hygiene Notes",
        "stale_triage_warning": "{n} triage assessments did not match this scan",
        "truncated_showing": "Showing {shown} of {total}.",
        "default_assessment": "No AI triage assessment supplied; deterministic evidence only.",
        "suspected_time_none": "None identified",
        "disp_malicious": "Malicious",
        "disp_suspicious": "Suspicious",
        "disp_needs_review": "Needs Review",
        "disp_likely_benign": "Likely Benign",
        "disp_benign": "Benign",
        "disp_informational": "Informational",
        "summary_clean": "Deterministic checks reported no HIGH or MEDIUM findings; LOW findings remain hygiene notes.",
        "summary_review": "{high} HIGH and {medium} MEDIUM findings require manual review.",
        "summary_compromised": "Evidence indicates likely compromise; follow the containment guide before any cleanup.",
        "conf_reason_template": "Deterministic mode: {mode} | Root: {root} | Skipped Tier-2 items: {skipped} | Check errors: {errors}",
        "default_step_review": "Review each listed finding read-only before taking any action.",
        "default_step_rotate_none": "No credential rotation is indicated by deterministic evidence alone.",
        "default_step_rotate_compromised": "Rotate credentials only from a separate clean machine after containment.",
        "default_step_baseline": "Save a clean JSON baseline and address baseline hygiene items.",
        "default_step_skills": "Review installed Agent Skills and verify their GitHub repository provenance before use.",
        "skills_mode": "Mode",
        "skills_coverage": "Coverage Notes",
        "skills_errors": "Errors",
        "skills_name": "Skill",
        "skills_path": "Canonical Path",
        "skills_repo": "GitHub Repo",
        "skills_trust": "Trust / Status",
        "skills_verdict": "Script / SKILL.md Verdict",
        "skills_empty": "No installed Agent Skills were discovered.",
        "skills_skipped": "Skipped: --no-skill-repos disabled GitHub provenance checks.",
        "skills_local_only": "local_only",
        "skills_builtin": "builtin",
        "skills_trust_high": "high",
        "skills_trust_moderate": "moderate",
        "skills_trust_low": "low",
        "skills_trust_very_low": "very low",
        "skills_stars": "{n} stars",
        "skills_status_ok": "ok",
        "skills_status_not_found": "not found (404)",
        "skills_status_rate_limited": "rate limited",
        "skills_status_error": "error",
        "skills_status_disabled": "disabled",
        "skills_status_archived": "archived",
        "skills_status_transferred": "transferred",
        "skills_status_skipped": "skipped",
        "skills_status_not_applicable": "N/A",
        "skills_clean": "clean",
        "skills_flagged": "flagged",
        "skills_signals": "{findings} findings, {scripts} scripts, {binaries} binaries",
        "skills_no_repo": "No GitHub repository linked",
        "skills_truncated": "truncated",
        "pkg_installed": "Installed",
        "pkg_vulns": "Vulnerabilities",
        "pkg_outdated": "Outdated",
        "pkg_deprecated": "Deprecated",
        "pkg_disabled": "Disabled",
        "pkg_osv_truncated": "OSV Details Truncated",
        "pkg_ecosystem": "Ecosystem",
        "pkg_updates": "Available Updates",
        "pkg_coverage": "Coverage Notes",
        "pkg_errors": "Errors",
        "pkg_name": "Name",
        "pkg_version": "Version",
        "pkg_latest": "Latest Version",
        "pkg_source": "Source",
        "pkg_truncated": "Truncated",
        "pkg_metric": "Metric",
        "pkg_value": "Value",
        "pkg_mode": "Mode",
        "pkg_security": "Security",
        "pkg_distro_lifecycle": "Distro Lifecycle",
        "pkg_kernel_reboot": "Kernel Reboot Required",
        "pkg_pending_os_security": "Pending OS Security Updates",
        "pkg_cache_age": "Package Cache Age",
        "pkg_esm_active": "ESM Active",
        "pkg_skipped": "Skipped: --no-packages disabled package inventory, CVE, OS update, reboot, and distro EOL auditing.",
        "pkg_empty": "No installed packages or available updates were reported.",
        "pkg_verdict_isolation_caveat": "Verdict Isolation: Package CVEs, pending OS security updates, pending kernel reboots, and distro EOL reflect vulnerability exposure rather than active intrusion and never by themselves trigger Likely Compromised.",
        "tl_summary_header": "Context Summary",
        "tl_suspected": "Suspected Compromise Time",
        "tl_recent_items": "Recent Context Items",
        "tl_timelines": "Timelines Captured",
        "tl_center": "Center",
        "tl_window": "Window",
        "tl_recent": "Recent Context",
        "tl_kind": "Type",
        "tl_time": "Time",
        "tl_path": "Path",
        "tl_timeline": "±{window}m Timeline: {center}",
        "tl_no_recent": "No recent context items were reported.",
        "tl_no_timeline": "No ±30m timeline was triggered; recent context is summarized above.",
        "tl_error": "Error: {error}",
        "tl_events": "Events",
        "diff_unchanged": "No changes detected since the previous baseline.",
        "diff_error": "Baseline diff could not be computed: {error}",
        "diff_summary": "Added: {added} | Removed: {removed}",
        "diff_added": "Added",
        "diff_removed": "Removed",
        "diff_category": "Category",
        "diff_item": "Item",
        "diff_notes": "Notes",
        "inv_uid0_users": "UID-0 accounts",
        "inv_shell_users": "Shell users",
        "inv_authorized_keys": "Authorized keys",
        "inv_ld_so_preload": "ld.so.preload entries",
        "inv_systemd_units": "Systemd units",
        "inv_cron_files": "Cron files",
        "inv_kernel_modules": "Kernel modules",
        "inv_suid_binaries": "SUID/SGID binaries",
        "inv_listeners": "Network listeners",
        "inv_containers": "Containers",
        "inv_agent_skills": "Agent Skills",
        "inv_finding_keys": "Finding identities",
        "inv_packages": "Installed packages",
        "inv_package_finding_keys": "Package finding identities",
        "ir_caution": "Contain before cleanup & never rotate credentials on a potentially compromised Linux host.",
        "ir_intro": "Remain strictly read-only until the user explicitly confirms every mutating step. Restrict network access first if active exfiltration or a running implant is present, preserve hashes and timestamps, and rotate credentials only from a separate clean machine.",
        "ir_step1_title": "Contain the network first",
        "ir_step1_body": "Restrict outbound/inbound traffic at the Cloud Security Group or VPS firewall before deleting any artifact (allow only the administrator management SSH IP).",
        "ir_step2_title": "Preserve forensic evidence",
        "ir_step2_body": "Preserve SHA-256 hashes, `ss -tunp`, `/proc/<pid>/maps`, systemd/cron files, ±30m timelines, and a cloud volume snapshot.",
        "ir_step3_title": "Safe Linux removal order",
        "ir_step3_sub1": "Check `lsattr` immutable flags first.",
        "ir_step3_sub2": "Disable and remove systemd/cron/`/etc/ld.so.preload`/udev/`authorized_keys` persistence before killing malicious PIDs.",
        "ir_step3_sub3": "Rebuild from a clean OS image if an LKM rootkit or trojanized system binary (`dpkg -V` / `rpm -Va` / `apk audit`) is confirmed.",
        "ir_step4_title": "Rotate credentials from a separate clean machine",
        "ir_step4_body": "Rotate SSH keys, cloud IAM/instance credentials, DB passwords, TLS private keys, Docker registry tokens, and `.env` secrets from a separate clean machine.",
        "tip_workflow": "Save a clean JSON baseline for future --diff comparison, apply pending OS security updates, verify firewall rules in the cloud security group, and review Agent Skills provenance before installing.",
        "kind_systemd_unit": "systemd unit",
        "kind_cron": "cron",
        "kind_staging": "staging",
        "kind_file_mtime": "file mtime",
    },
    "zh-TW": {
        "report_title": "Linux 伺服器資安掃描報告",
        "verdict_label": "判定",
        "verdict_clean": "未偵測到入侵跡象",
        "verdict_review": "需要人工複核",
        "verdict_compromised": "疑似已遭入侵",
        "confidence": "信心",
        "high": "高",
        "medium": "中",
        "low": "低",
        "confidence_high": "高",
        "confidence_medium": "中",
        "confidence_low": "低",
        "secrets_opened": "已開啟機密檔案",
        "kpi_vulns_updates": "弱點／系統安全更新",
        "kpi_runtime": "掃描耗時",
        "kpis": "關鍵指標",
        "coverage": "掃描涵蓋範圍",
        "baseline_diff": "系統基線差異",
        "section_1": "1. 主機與系統安全基線",
        "section_2": "2. 異常與注意事項",
        "section_3": "3. 時間軸與近期脈絡",
        "section_4": "4. 套件盤點、CVE 與待安裝更新",
        "section_5": "5. Agent Skills 與 GitHub 來源",
        "section_6": "6. 建議後續步驟",
        "section_7": "7. 事件應變與遏制指南",
        "control": "控制項",
        "status": "狀態",
        "assessment": "評估",
        "yes": "是",
        "no": "否",
        "unknown": "未知",
        "enabled": "已啟用",
        "disabled": "已停用",
        "on": "開啟",
        "off": "關閉",
        "all": "全部",
        "search_placeholder": "依路徑、類別、代碼或關鍵字篩選…",
        "copy": "複製路徑",
        "copied": "已複製",
        "copy_failed": "複製失敗",
        "evidence": "證據",
        "triage_assessment": "AI 分診評估",
        "recommended_action": "建議處置",
        "immediate_remediation": "立即處置與修復",
        "credential_rotation": "憑證與金鑰輪換",
        "optional_hardening": "選擇性系統強化",
        "agent_skill_review": "AI Agent Skill 審查",
        "none": "無",
        "not_applicable": "不適用",
        "empty_no_findings": "未回報任何可疑或值得注意的項目。",
        "empty_no_priority": "沒有 HIGH 或 MEDIUM 項目。",
        "read_only_boundary": "唯讀稽核：修改 0 個檔案、停止 0 個服務、終止 0 個程序、開啟 0 個憑證檔案。執行任何修復或強化指令前均須取得明確確認。",
        "assess_ok": "正常",
        "assess_risk": "風險",
        "assess_review": "需複核",
        "assess_hygiene": "衛生",
        "assess_unknown": "未知",
        "kpi_high_sub_zero": "無 HIGH 項目",
        "kpi_high_sub_nonzero": "需優先檢視",
        "kpi_medium_sub": "需人工複核",
        "kpi_low_sub": "基線與衛生注意事項",
        "kpi_pkg_sub": "{installed} 已安裝 · {mode}",
        "kpi_secrets_sub": "Tier-1 守門員啟用",
        "kpi_runtime_sub": "{procs} 程序 · {listeners} 監聽埠 · {containers} 容器",
        "row_selinux_apparmor": "SELinux／AppArmor",
        "row_firewall": "防火牆",
        "row_kernel": "核心強化與 Taint",
        "row_accounts": "帳號與 PAM",
        "row_ssh": "SSH 服務",
        "row_containers_ports": "容器與暴露埠位",
        "row_shells": "{n} 個登入 Shell",
        "cov_privacy": "隱私模式",
        "cov_deep": "深度套件校驗",
        "cov_packages": "套件稽核",
        "cov_skill_repos": "Skill 儲存庫",
        "cov_not_run": "未執行",
        "cov_root": "Root 權限",
        "cov_since_days": "回溯天數",
        "cov_refused_reads": "已開啟／已拒絕憑證路徑",
        "cov_skipped_tier2": "略過的 Tier-2 項目",
        "cov_processes": "程序（無法讀取 Exe）",
        "cov_systemd_cron": "Systemd／Cron",
        "cov_listeners_containers": "監聽埠／容器",
        "cov_kernel_modules": "核心模組",
        "cov_staging_webroot": "暫存區／Webroot 檔案",
        "cov_skills": "Agent Skills",
        "cov_check_errors": "檢查錯誤",
        "cov_mode_standard": "standard",
        "cov_mode_strict": "strict-privacy",
        "cov_deep_tool": "是（{tool}）",
        "meta_scanner": "掃描器",
        "meta_scan_time": "掃描時間",
        "meta_duration": "耗時",
        "meta_hostname": "主機名稱",
        "meta_os": "作業系統",
        "meta_kernel": "核心",
        "meta_virt": "虛擬化",
        "meta_container": "容器",
        "meta_user": "使用者",
        "meta_root": "root",
        "meta_privacy": "模式",
        "f_all": "全部",
        "f_category": "類別",
        "f_code": "代碼",
        "f_timestamp": "時間戳",
        "f_disposition": "處置分類",
        "f_low_summary": "LOW 優先與衛生注意事項（{n}）",
        "f_no_match": "沒有符合目前篩選條件的項目。",
        "f_filter_note": "篩選套用於已顯示的 {rendered} 筆項目；原始回報共 {total} 筆。",
        "priority_findings": "HIGH／MEDIUM 優先項目",
        "low_findings": "LOW 優先與衛生注意事項",
        "stale_triage_warning": "{n} 筆分診評估未對應本次掃描",
        "truncated_showing": "顯示 {shown} 筆，共 {total} 筆。",
        "default_assessment": "未提供 AI 分診評估；僅呈現確定性證據。",
        "suspected_time_none": "未判定入侵時間",
        "disp_malicious": "惡意",
        "disp_suspicious": "可疑",
        "disp_needs_review": "需人工複核",
        "disp_likely_benign": "可能良性",
        "disp_benign": "良性",
        "disp_informational": "資訊性",
        "summary_clean": "確定性檢查未回報 HIGH 或 MEDIUM 項目；LOW 項目僅列為衛生注意事項。",
        "summary_review": "{high} 筆 HIGH 與 {medium} 筆 MEDIUM 項目需要人工複核。",
        "summary_compromised": "證據顯示可能已遭入侵；請在任何清理前依遏制指南處理。",
        "conf_reason_template": "確定性模式：{mode} | Root：{root} | 略過的 Tier-2 項目：{skipped} | 檢查錯誤：{errors}",
        "default_step_review": "在採取任何行動前，先以唯讀方式複核每筆列出的項目。",
        "default_step_rotate_none": "僅憑確定性證據不足以判定需要輪換憑證。",
        "default_step_rotate_compromised": "僅在遏制完成後，從另一台乾淨機器輪換憑證。",
        "default_step_baseline": "儲存乾淨的 JSON 基線並處理基線衛生項目。",
        "default_step_skills": "使用前請先審查已安裝的 Agent Skills 並確認其 GitHub 儲存庫來源。",
        "skills_mode": "模式",
        "skills_coverage": "涵蓋範圍說明",
        "skills_errors": "錯誤",
        "skills_name": "Skill",
        "skills_path": "正規路徑",
        "skills_repo": "GitHub 儲存庫",
        "skills_trust": "信任度／狀態",
        "skills_verdict": "腳本／SKILL.md 判定",
        "skills_empty": "未發現已安裝的 Agent Skills。",
        "skills_skipped": "已略過：--no-skill-repos 停用 GitHub 來源檢查。",
        "skills_local_only": "local_only",
        "skills_builtin": "builtin",
        "skills_trust_high": "高",
        "skills_trust_moderate": "中",
        "skills_trust_low": "低",
        "skills_trust_very_low": "極低",
        "skills_stars": "{n} 顆星",
        "skills_status_ok": "正常",
        "skills_status_not_found": "找不到（404）",
        "skills_status_rate_limited": "受速率限制",
        "skills_status_error": "錯誤",
        "skills_status_disabled": "已停用",
        "skills_status_archived": "已封存",
        "skills_status_transferred": "已轉移",
        "skills_status_skipped": "已略過",
        "skills_status_not_applicable": "不適用",
        "skills_clean": "乾淨",
        "skills_flagged": "已標記",
        "skills_signals": "{findings} 筆異常、{scripts} 個腳本、{binaries} 個二進位檔",
        "skills_no_repo": "未連結 GitHub 儲存庫",
        "skills_truncated": "已截斷",
        "pkg_installed": "已安裝",
        "pkg_vulns": "弱點",
        "pkg_outdated": "可更新",
        "pkg_deprecated": "已棄用",
        "pkg_disabled": "已停用",
        "pkg_osv_truncated": "OSV 細節已截斷",
        "pkg_ecosystem": "生態系",
        "pkg_updates": "可用更新",
        "pkg_coverage": "涵蓋範圍說明",
        "pkg_errors": "錯誤",
        "pkg_name": "名稱",
        "pkg_version": "版本",
        "pkg_latest": "最新版本",
        "pkg_source": "來源",
        "pkg_truncated": "已截斷",
        "pkg_metric": "指標",
        "pkg_value": "數值",
        "pkg_mode": "模式",
        "pkg_security": "安全性",
        "pkg_distro_lifecycle": "發行版生命週期",
        "pkg_kernel_reboot": "核心重開機需求",
        "pkg_pending_os_security": "待安裝系統安全更新",
        "pkg_cache_age": "套件快取天數",
        "pkg_esm_active": "ESM 已啟用",
        "pkg_skipped": "已略過：--no-packages 停用套件盤點、CVE、系統安全更新、重開機與發行版 EOL 稽核。",
        "pkg_empty": "未回報任何已安裝套件或可用更新。",
        "pkg_verdict_isolation_caveat": "判定隔離（Verdict Isolation）：套件 CVE 弱點、待安裝系統安全更新、待重開機核心與發行版 EOL 代表弱點暴露與修補債，並非主動入侵證據，單獨存在時絕不會觸發「疑似已遭入侵」。",
        "tl_summary_header": "脈絡摘要",
        "tl_suspected": "疑似入侵時間",
        "tl_recent_items": "近期脈絡項目",
        "tl_timelines": "已擷取時間軸",
        "tl_center": "中心時間",
        "tl_window": "視窗",
        "tl_recent": "近期脈絡",
        "tl_kind": "類型",
        "tl_time": "時間",
        "tl_path": "路徑",
        "tl_timeline": "±{window} 分鐘時間軸：{center}",
        "tl_no_recent": "未回報近期脈絡項目。",
        "tl_no_timeline": "未擷取到 ±30 分鐘時間軸；近期脈絡已彙整於上方。",
        "tl_error": "錯誤：{error}",
        "tl_events": "事件數",
        "diff_unchanged": "與先前基線相比未偵測到變更。",
        "diff_error": "無法計算基線差異：{error}",
        "diff_summary": "新增：{added} | 移除：{removed}",
        "diff_added": "新增",
        "diff_removed": "移除",
        "diff_category": "分類",
        "diff_item": "項目",
        "diff_notes": "備註",
        "inv_uid0_users": "UID-0 帳號",
        "inv_shell_users": "Shell 使用者",
        "inv_authorized_keys": "授權金鑰",
        "inv_ld_so_preload": "ld.so.preload 項目",
        "inv_systemd_units": "Systemd 單元",
        "inv_cron_files": "Cron 檔案",
        "inv_kernel_modules": "核心模組",
        "inv_suid_binaries": "SUID／SGID 二進位檔",
        "inv_listeners": "網路監聽埠",
        "inv_containers": "容器",
        "inv_agent_skills": "Agent Skills",
        "inv_finding_keys": "異常識別鍵",
        "inv_packages": "已安裝套件",
        "inv_package_finding_keys": "套件異常識別鍵",
        "ir_caution": "先遏制再清理 — 切勿在可能已遭入侵的 Linux 主機上輪換憑證。",
        "ir_intro": "在使用者明確確認每個變更步驟前，維持嚴格唯讀。若存在主動外洩或執行中的惡意程式，先限制網路對外連線、保留雜湊與時間戳，並僅從另一台乾淨機器輪換憑證。",
        "ir_step1_title": "先限制網路對外連線",
        "ir_step1_body": "先於雲端 Security Group／VPS 防火牆限制對外連線（僅保留管理者 SSH IP），再處理檔案",
        "ir_step2_title": "保留鑑識證據",
        "ir_step2_body": "保留鑑識證據（SHA-256、`ss -tunp`、`/proc/<pid>/maps`、systemd/cron 檔案、±30m 時間軸與磁碟快照）",
        "ir_step3_title": "安全的 Linux 清除順序",
        "ir_step3_sub1": "檢查 `lsattr` 不可變旗標",
        "ir_step3_sub2": "先停用並移除 systemd／cron／`/etc/ld.so.preload`／udev／`authorized_keys` 持久化，再終止惡意 PID",
        "ir_step3_sub3": "若確認核心 LKM Rootkit 或系統二進位檔遭竄改，直接以乾淨系統映像重建主機",
        "ir_step4_title": "從另一台乾淨機器輪換憑證",
        "ir_step4_body": "從另一台乾淨機器輪換 SSH 金鑰、雲端 IAM／Instance 角色憑證、資料庫密碼、TLS 私鑰、Docker Registry Token 與 `.env` 機密",
        "tip_workflow": "儲存乾淨的 JSON 基線以供日後 --diff 比對、安裝待更新系統安全更新、於雲端安全群組確認防火牆規則，並在安裝前審查 Agent Skills 來源。",
        "kind_systemd_unit": "systemd 單元",
        "kind_cron": "cron",
        "kind_staging": "暫存區",
        "kind_file_mtime": "檔案修改時間",
    },
}


class ReportError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class JsonContractError(ValueError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON parsing and guarded I/O
# ---------------------------------------------------------------------------
def reject_duplicate_object_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise JsonContractError("duplicate object key")
        out[key] = value
    return out


def reject_json_constant(value: str) -> Any:
    raise JsonContractError("invalid JSON constant: %s" % (value,))


def _decode_json_bytes(data: bytes, kind: str) -> Any:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ReportError(4, "%s input is not valid UTF-8" % kind)
    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicate_object_keys,
            parse_constant=reject_json_constant,
        )
    except JsonContractError as exc:
        raise ReportError(4, "%s JSON contract error: %s" % (kind, _one_line(str(exc))))
    except json.JSONDecodeError as exc:
        raise ReportError(4, "%s JSON syntax error: %s" % (kind, _one_line(str(exc))))


def read_json_document(path: str, *, kind: str, max_bytes: int) -> Any:
    """Guarded JSON reader: only this function (and write_output) opens files."""
    if path == "-":
        try:
            data = sys.stdin.buffer.read(max_bytes + 1)
        except OSError as exc:
            raise ReportError(3, "cannot read %s input: %s" % (kind, _one_line(str(exc))))
        if len(data) > max_bytes:
            raise ReportError(3, "%s input exceeds %d bytes" % (kind, max_bytes))
        return _decode_json_bytes(data, kind)
    expanded = os.path.abspath(os.path.expanduser(path))
    if scan.is_sensitive_path(expanded):
        raise ReportError(3, "refusing sensitive %s input path" % kind)
    try:
        st = os.stat(expanded)
    except OSError as exc:
        raise ReportError(3, "cannot read %s input: %s" % (kind, _one_line(str(exc))))
    if not stat.S_ISREG(st.st_mode):
        raise ReportError(3, "%s input path is not a regular file" % kind)
    try:
        with open(expanded, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        raise ReportError(3, "cannot read %s input: %s" % (kind, _one_line(str(exc))))
    if len(data) > max_bytes:
        raise ReportError(3, "%s input exceeds %d bytes" % (kind, max_bytes))
    return _decode_json_bytes(data, kind)


_TMP_COUNTER = [0]


def write_output(path: str, data: bytes) -> None:
    """Guarded atomic output writer; refuses sensitive, symlink, and hardlinked paths."""
    if path == "-":
        try:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        except OSError as exc:
            raise ReportError(5, "cannot write output: %s" % _one_line(str(exc)))
        return
    expanded = os.path.abspath(os.path.expanduser(path))
    if scan.is_sensitive_path(expanded):
        raise ReportError(5, "refusing sensitive output path")
    parent = os.path.dirname(expanded) or "."
    if not os.path.isdir(parent) or scan.is_sensitive_path(parent):
        raise ReportError(5, "output directory does not exist or is not allowed")
    target_mode = None
    try:
        st = os.lstat(expanded)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise ReportError(5, "cannot inspect output path: %s" % _one_line(str(exc)))
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise ReportError(5, "refusing symlink output path")
        if not stat.S_ISREG(st.st_mode):
            raise ReportError(5, "output path is not a regular file")
        if st.st_nlink > 1:
            raise ReportError(5, "refusing multi-hardlink output path")
        target_mode = stat.S_IMODE(st.st_mode)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(100):
        _TMP_COUNTER[0] += 1
        tmp_path = os.path.join(parent, ".render-tmp-%d-%d" % (os.getpid(), _TMP_COUNTER[0]))
        try:
            fd = os.open(tmp_path, flags, 0o666)
        except FileExistsError:
            continue
        except OSError as exc:
            raise ReportError(5, "cannot create temporary output file: %s" % _one_line(str(exc)))
        try:
            with open(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
            if target_mode is not None:
                os.chmod(tmp_path, target_mode)
            os.replace(tmp_path, expanded)
            return
        except OSError as exc:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise ReportError(5, "cannot write output: %s" % _one_line(str(exc)))
    raise ReportError(5, "cannot create temporary output file")


def _one_line(text: Any) -> str:
    s = str(text).replace("\r", " ").replace("\n", " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s[:400]


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------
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


def validate_scan_document(value: Any) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(4, "scan JSON root must be an object")
    for key in ("meta", "baseline"):
        if not isinstance(value.get(key), dict):
            raise ReportError(4, "scan root field %r must be an object" % key)
    meta = value["meta"]
    if "credential_files_opened" in meta:
        cfo = meta.get("credential_files_opened")
        if isinstance(cfo, bool) or cfo not in (None, 0):
            raise ReportError(4, "scan meta.credential_files_opened must be 0")
    if not isinstance(value.get("findings"), list):
        raise ReportError(4, "scan root field 'findings' must be an array")
    for idx, f in enumerate(value["findings"]):
        if not isinstance(f, dict):
            raise ReportError(4, "finding[%d] must be an object" % idx)
        sev = f.get("severity")
        if not isinstance(sev, str) or sev.lower() not in ("high", "medium", "low", "info"):
            raise ReportError(4, "finding[%d] has unsupported severity" % idx)
        for field in ("category", "code", "title"):
            if not isinstance(f.get(field), str):
                raise ReportError(4, "finding[%d].%s must be a string" % (idx, field))
        if f.get("path") is not None and not isinstance(f.get("path"), str):
            raise ReportError(4, "finding[%d].path must be a string" % idx)
        if f.get("detail") is not None and not isinstance(f.get("detail"), str):
            raise ReportError(4, "finding[%d].detail must be a string" % idx)
        if f.get("evidence") is not None and not isinstance(f.get("evidence"), dict):
            raise ReportError(4, "finding[%d].evidence must be an object" % idx)
        ts = f.get("ts")
        if ts is not None and (isinstance(ts, bool) or not isinstance(ts, (int, float))):
            raise ReportError(4, "finding[%d].ts must be a number" % idx)
        if f.get("ts_str") is not None and not isinstance(f.get("ts_str"), str):
            raise ReportError(4, "finding[%d].ts_str must be a string" % idx)
        computed = finding_key(f)
        if "finding_key" in f:
            supplied = f["finding_key"]
            if not isinstance(supplied, str) or supplied != computed:
                raise ReportError(4, "finding[%d].finding_key does not match its identity" % idx)
    for key in ("packages", "agent_skills"):
        if key in value and value[key] is not None and not isinstance(value[key], dict):
            raise ReportError(4, "scan field %r must be an object" % key)
    for key in ("recent", "timelines"):
        if key in value and value[key] is not None and not isinstance(value[key], list):
            raise ReportError(4, "scan field %r must be an array" % key)
    if "diff" in value and value["diff"] is not None and not isinstance(value["diff"], dict):
        raise ReportError(4, "scan field 'diff' must be an object")
    return value


def _require_string(obj: Dict[str, Any], key: str, max_len: int, path: str) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ReportError(4, "%s.%s must be a non-empty string" % (path, key))
    if len(val) > max_len:
        raise ReportError(4, "%s.%s exceeds %d code points" % (path, key, max_len))
    return val


def validate_triage_document(value: Any, lang: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(4, "triage JSON root must be an object")
    allowed_root = {
        "schema_version", "language", "verdict", "confidence", "verdict_summary",
        "confidence_reason", "suspected_compromise_time", "finding_assessments",
        "recommended_next_steps",
    }
    for key in value:
        if key not in allowed_root:
            raise ReportError(4, "triage unknown property")
    sv = value.get("schema_version")
    if type(sv) is not int or sv != 1:
        raise ReportError(4, "triage schema_version must be integer 1")
    language = value.get("language")
    if language not in ("en", "zh-TW"):
        raise ReportError(4, "triage language must be 'en' or 'zh-TW'")
    if language != lang:
        raise ReportError(4, "triage language does not match --lang")
    if "verdict" in value and value["verdict"] not in (CLEAN, REVIEW, COMPROMISED):
        raise ReportError(4, "triage verdict is not a canonical enum value")
    if "confidence" in value and value["confidence"] not in CONFIDENCE_VALUES:
        raise ReportError(4, "triage confidence is not a canonical enum value")
    if "verdict_summary" in value:
        _require_string(value, "verdict_summary", 1200, "triage")
    if "confidence_reason" in value:
        _require_string(value, "confidence_reason", 600, "triage")
    if "suspected_compromise_time" in value:
        _require_string(value, "suspected_compromise_time", 300, "triage")
    if "finding_assessments" in value:
        arr = value["finding_assessments"]
        if not isinstance(arr, list):
            raise ReportError(4, "triage.finding_assessments must be an array")
        if len(arr) > 2000:
            raise ReportError(4, "triage.finding_assessments exceeds 2000 entries")
        seen = set()
        allowed_item = {"finding_key", "disposition", "assessment", "recommended_action"}
        for idx, item in enumerate(arr):
            if not isinstance(item, dict):
                raise ReportError(4, "triage.finding_assessments[%d] must be an object" % idx)
            for key in item:
                if key not in allowed_item:
                    raise ReportError(4, "triage.finding_assessments[%d] unknown property" % idx)
            fk = item.get("finding_key")
            if not isinstance(fk, str) or not FINDING_KEY_RE.match(fk):
                raise ReportError(4, "triage.finding_assessments[%d].finding_key is invalid" % idx)
            if fk in seen:
                raise ReportError(4, "duplicate triage finding_key")
            seen.add(fk)
            if "disposition" in item and item["disposition"] not in DISPOSITIONS:
                raise ReportError(4, "triage.finding_assessments[%d].disposition is invalid" % idx)
            _require_string(item, "assessment", 4000, "triage.finding_assessments[%d]" % idx)
            if "recommended_action" in item:
                _require_string(item, "recommended_action", 2000, "triage.finding_assessments[%d]" % idx)
    if "recommended_next_steps" in value:
        steps = value["recommended_next_steps"]
        if not isinstance(steps, dict):
            raise ReportError(4, "triage.recommended_next_steps must be an object")
        for key in steps:
            if key not in NEXT_STEP_KEYS:
                raise ReportError(4, "triage.recommended_next_steps unknown property")
        for key in NEXT_STEP_KEYS:
            if key not in steps:
                continue
            items = steps[key]
            if not isinstance(items, list):
                raise ReportError(4, "triage.recommended_next_steps.%s must be an array" % key)
            if len(items) > 20:
                raise ReportError(4, "triage.recommended_next_steps.%s exceeds 20 items" % key)
            for idx, item in enumerate(items):
                if not isinstance(item, str) or not item.strip():
                    raise ReportError(4, "triage.recommended_next_steps.%s[%d] must be a non-empty string" % (key, idx))
                if len(item) > 1000:
                    raise ReportError(4, "triage.recommended_next_steps.%s[%d] exceeds 1000 code points" % (key, idx))
    return value


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------
def _cap(text: Any, limit: int) -> str:
    s = str(text)
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)] + "…"


def _rk(value: Any) -> str:
    return scan.redact_known("" if value is None else str(value))


def _rt(value: Any, limit: int = 240) -> str:
    return scan.redact("" if value is None else str(value), max_len=limit)


def _scalar_str(value: Any, labels: Dict[str, str]) -> str:
    if value is None:
        return labels["not_applicable"]
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(_canonicalize(value, labels), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return _rk(value)


def _canonicalize(value: Any, labels: Dict[str, str]) -> Any:
    """Redact and recursively normalize scanner-origin values for stable JSON."""
    if isinstance(value, dict):
        return {_rk(k): _canonicalize(value[k], labels) for k in sorted(value, key=lambda x: str(x))}
    if isinstance(value, list):
        return [_canonicalize(v, labels) for v in value]
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    return _rk(value)


def _detail_evidence(detail: Any, labels: Dict[str, str]) -> str:
    if not isinstance(detail, dict) or not detail:
        return ""
    parts: List[str] = []
    for key in sorted(detail, key=lambda x: str(x)):
        k = _cap(_rk(key), CAP_DETAIL_KEY)
        val = detail[key]
        if isinstance(val, (dict, list)):
            rendered = json.dumps(_canonicalize(val, labels), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        else:
            rendered = _scalar_str(val, labels)
        parts.append("%s: %s" % (k, _cap(rendered, CAP_DETAIL_VALUE)))
    return "; ".join(parts)


def _yes_no(value: Any, labels: Dict[str, str]) -> str:
    if value is True:
        return labels["yes"]
    if value is False:
        return labels["no"]
    return labels["unknown"]


def _as_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _as_num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return float(value)
    except (OverflowError, ValueError):
        return None


def _as_str_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    out: List[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            out.append(item)
    return out


def _time_text(ts_str: Any, ts: Any) -> str:
    if isinstance(ts_str, str) and ts_str.strip():
        return _cap(_rk(ts_str), 120)
    if isinstance(ts, (int, float)) and not isinstance(ts, bool):
        try:
            dt = datetime.datetime.fromtimestamp(float(ts), tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            return ""
    return ""


def _check_error_count(report: Dict[str, Any]) -> int:
    count = 0
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    warnings = meta.get("warnings")
    if isinstance(warnings, list):
        count += len(warnings)
    pkg = report.get("packages")
    if isinstance(pkg, dict):
        errs = pkg.get("errors")
        if isinstance(errs, list):
            count += len(errs)
    ag = report.get("agent_skills")
    repo_check = ag.get("repo_check") if isinstance(ag, dict) and isinstance(ag.get("repo_check"), dict) else None
    if isinstance(repo_check, dict):
        repos = repo_check.get("repos")
        repo_errs = 0
        if isinstance(repos, list):
            repo_errs = sum(
                1 for r in repos
                if isinstance(r, dict) and r.get("status") in ("error", "rate_limited")
            )
        count += max(repo_errs, 1 if repo_check.get("rate_limited") else 0)
    timelines = report.get("timelines")
    if isinstance(timelines, list):
        for entry in timelines:
            if isinstance(entry, dict) and entry.get("error"):
                count += 1
    diff = report.get("diff")
    if isinstance(diff, dict) and diff.get("error"):
        count += 1
    return count


def _null_or_unknown(value: Any) -> str:
    if value is None:
        return "Unknown"
    return _cap(_rk(value), 160)


def _baseline_rows(baseline: Dict[str, Any], meta: Dict[str, Any],
                   findings: List[Dict[str, Any]], labels: Dict[str, str]) -> List[Dict[str, str]]:
    def row(key_label: str, status: str, assessment: str) -> Dict[str, str]:
        return {"control": labels[key_label], "status": status, "assessment": labels[assessment]}

    def has_sev_sev(sev: str, category: Optional[str] = None, code: Optional[str] = None) -> bool:
        for f in findings:
            if f["severity"] != sev:
                continue
            if category is not None and f["category"].lower() != category:
                continue
            if code is not None and f["code"] != code:
                continue
            return True
        return False

    # 1. SELinux / AppArmor
    sel_raw = baseline.get("selinux")
    aa_raw = baseline.get("apparmor")
    sel = str(sel_raw).strip().lower() if sel_raw is not None else ""
    aa = str(aa_raw).strip().lower() if aa_raw is not None else ""
    both_unknown = sel in ("", "unknown") and aa in ("", "unknown")
    if both_unknown:
        sel_status = labels["unknown"]
        aa_assess = "assess_unknown"
    else:
        sel_status = "SELinux: %s · AppArmor: %s" % (
            _cap(_rk(sel_raw), 80) if sel_raw not in (None, "") else labels["unknown"],
            _cap(_rk(aa_raw), 80) if aa_raw not in (None, "") else labels["unknown"],
        )
        in_container = baseline.get("in_container") is True
        if sel == "enforcing" or aa == "enabled":
            aa_assess = "assess_ok"
        elif in_container or sel == "permissive":
            aa_assess = "assess_review"
        elif sel == "disabled" or aa == "disabled":
            aa_assess = "assess_risk"
        else:
            aa_assess = "assess_review"
    rows = [row("row_selinux_apparmor", sel_status, aa_assess)]

    # 2. Firewall (check inactive/not running BEFORE active/running)
    fw_raw = baseline.get("firewall")
    fw_status = _cap(_rk(fw_raw), 200) if fw_raw not in (None, "") else labels["unknown"]
    fw = str(fw_raw or "unknown").strip().lower()
    if fw in ("", "unknown") or "requires root" in fw or "non-root" in fw or fw.startswith("unknown"):
        fw_assess = "assess_unknown"
    elif "inactive" in fw or "not running" in fw or "no tables" in fw or "0 rules" in fw:
        fw_assess = "assess_review"
    elif ("active" in fw or "running" in fw
          or re.search(r"^(?:nftables|iptables) \([1-9]\d* (?:tables|rules)\)", fw)):
        fw_assess = "assess_ok"
    else:
        fw_assess = "assess_review"
    rows.append(row("row_firewall", fw_status, fw_assess))

    # 3. Kernel hardening & taint
    aslr = baseline.get("aslr")
    kptr = baseline.get("kptr_restrict")
    dmesg = baseline.get("dmesg_restrict")
    ptrace = baseline.get("ptrace_scope")
    ip_fwd = baseline.get("ip_forward")
    tainted = baseline.get("kernel_tainted")
    flags_raw = baseline.get("kernel_taint_flags")
    flags_text = ""
    if isinstance(flags_raw, list):
        flags_text = ", ".join(_cap(_rk(x), 80) for x in flags_raw if isinstance(x, str))
    elif isinstance(flags_raw, str) and flags_raw.strip():
        flags_text = _cap(_rk(flags_raw), 200)
    k_status = "ASLR=%s · kptr=%s · dmesg=%s · ptrace=%s · ip_fwd=%s · taint=%s" % (
        _null_or_unknown(aslr), _null_or_unknown(kptr), _null_or_unknown(dmesg),
        _null_or_unknown(ptrace), _null_or_unknown(ip_fwd), _null_or_unknown(tainted),
    )
    if flags_text:
        k_status += " (%s)" % flags_text
    tainted_int = tainted if isinstance(tainted, int) and not isinstance(tainted, bool) else None
    if all(v is None for v in (aslr, kptr, dmesg, ptrace, tainted)):
        k_assess = "assess_unknown"
    elif aslr == 0 or (tainted_int is not None and (tainted_int & (1 << 1))):
        k_assess = "assess_risk"
    elif aslr == 1 or (tainted_int is not None and tainted_int > 0) or kptr == 0 or dmesg == 0:
        k_assess = "assess_review"
    elif aslr == 2 and tainted in (0, None) and kptr in (1, 2) and dmesg == 1:
        k_assess = "assess_ok"
    else:
        k_assess = "assess_hygiene"
    rows.append(row("row_kernel", k_status, k_assess))

    # 4. Accounts & PAM
    uid0 = baseline.get("uid0_users")
    shell_count = baseline.get("shell_users_count")
    shell_text = str(shell_count) if isinstance(shell_count, int) and not isinstance(shell_count, bool) else labels["unknown"]
    if isinstance(uid0, list):
        acct_status = "UID0=[%s] · %s" % (
            ", ".join(_cap(_rk(u), 80) for u in uid0),
            labels["row_shells"].format(n=shell_text),
        )
        if any(str(u) != "root" for u in uid0):
            acct_assess = "assess_risk"
        elif has_sev_sev("HIGH", category="auth") or has_sev_sev("HIGH", code="ld_so_preload_entry"):
            acct_assess = "assess_risk"
        elif has_sev_sev("MEDIUM", category="auth"):
            acct_assess = "assess_review"
        elif has_sev_sev("LOW", category="auth"):
            acct_assess = "assess_hygiene"
        else:
            acct_assess = "assess_ok"
    else:
        acct_status = labels["unknown"]
        acct_assess = "assess_unknown"
    rows.append(row("row_accounts", acct_status, acct_assess))

    # 5. SSH Daemon
    sshd_present = "sshd" in baseline and isinstance(baseline.get("sshd"), dict)
    sshd = baseline.get("sshd") if sshd_present else {}
    strict = bool(meta.get("strict_privacy"))
    ak_raw = baseline.get("authorized_keys_count")
    ak_text = str(ak_raw) if isinstance(ak_raw, int) and not isinstance(ak_raw, bool) else labels["unknown"]
    if sshd:
        ssh_status = "PermitRootLogin=%s · PasswordAuth=%s · authorized_keys=%s" % (
            _cap(_rk(sshd.get("permit_root_login") or "default"), 80),
            _cap(_rk(sshd.get("password_auth") or "default"), 80),
            ak_text,
        )
        if sshd.get("permit_empty_passwords") == "yes":
            ssh_status += " · EmptyPasswords=yes"
    elif not sshd_present and strict:
        ssh_status = labels["unknown"]
    else:
        ssh_status = "default · authorized_keys=%s" % ak_text
    if sshd.get("permit_empty_passwords") == "yes" or has_sev_sev("HIGH", category="ssh"):
        ssh_assess = "assess_risk"
    elif sshd.get("permit_root_login") == "yes" or has_sev_sev("MEDIUM", category="ssh"):
        ssh_assess = "assess_review"
    elif sshd.get("password_auth") == "yes" or has_sev_sev("LOW", category="ssh"):
        ssh_assess = "assess_hygiene"
    elif not sshd_present or (not sshd and strict):
        ssh_assess = "assess_unknown"
    else:
        ssh_assess = "assess_ok"
    rows.append(row("row_ssh", ssh_status, ssh_assess))

    # 6. Containers & Exposed Ports
    stats = meta.get("stats") if isinstance(meta.get("stats"), dict) else {}
    in_container = baseline.get("in_container")
    container_type = baseline.get("container_type") or "none"
    guest_or_host = "container (%s)" % _cap(_rk(container_type), 80) if in_container is True else "host"
    containers_n = _as_int(stats.get("containers"), 0)
    listeners_n = _as_int(stats.get("listeners"), 0)
    cp_status = "%s · %d running · %d listeners" % (guest_or_host, containers_n, listeners_n)
    if "in_container" not in baseline and "containers" not in stats:
        cp_assess = "assess_unknown"
    elif (has_sev_sev("HIGH", category="container") or has_sev_sev("HIGH", category="network")):
        cp_assess = "assess_risk"
    elif (has_sev_sev("MEDIUM", category="container") or has_sev_sev("MEDIUM", category="network")):
        cp_assess = "assess_review"
    elif (has_sev_sev("LOW", category="container") or has_sev_sev("LOW", category="network")):
        cp_assess = "assess_hygiene"
    else:
        cp_assess = "assess_ok"
    rows.append(row("row_containers_ports", cp_status, cp_assess))
    return rows


def _coverage_items(report: Dict[str, Any], meta: Dict[str, Any], baseline: Dict[str, Any],
                    labels: Dict[str, str], errors_count: int) -> List[Dict[str, str]]:
    strict = bool(meta.get("strict_privacy"))
    stats = meta.get("stats") if isinstance(meta.get("stats"), dict) else {}
    pkg = report.get("packages") if isinstance(report.get("packages"), dict) else None
    ag = report.get("agent_skills") if isinstance(report.get("agent_skills"), dict) else None
    repo_check = ag.get("repo_check") if isinstance(ag, dict) and isinstance(ag.get("repo_check"), dict) else None

    deep_pkg = stats.get("deep_package_verify") if isinstance(stats.get("deep_package_verify"), dict) else {}
    if meta.get("deep"):
        tool = deep_pkg.get("tool") if isinstance(deep_pkg, dict) else ""
        tool_s = str(tool) if tool is not None else ""
        if tool_s and tool_s not in ("none",):
            deep_val = labels["cov_deep_tool"].format(tool=_cap(_rk(tool_s), 80))
        else:
            deep_val = labels["yes"]
    else:
        deep_val = labels["no"]

    if pkg is not None:
        pkg_val = pkg.get("mode") or meta.get("packages_mode") or labels["unknown"]
    elif meta.get("packages") is True:
        pkg_val = meta.get("packages_mode") or labels["unknown"]
    else:
        pkg_val = labels["cov_not_run"]

    if repo_check is not None:
        sr_val = repo_check.get("mode") or meta.get("skill_repos_mode") or labels["unknown"]
    elif meta.get("skill_repos") or meta.get("check_skill_repos"):
        sr_val = meta.get("skill_repos_mode") or labels["unknown"]
    else:
        sr_val = labels["cov_not_run"]

    blocked = meta.get("blocked_reads")
    blocked_n = len(blocked) if isinstance(blocked, list) else 0
    skipped = sorted(_as_str_list(meta.get("skipped_tier2")))
    since_days = meta.get("since_days")
    since_val = str(since_days) if isinstance(since_days, int) and not isinstance(since_days, bool) else labels["not_applicable"]
    staging_files = _as_int(stats.get("staging_files_checked"), 0)
    staging_trunc = "+" if stats.get("staging_truncated") is True else ""
    webroot_files = _as_int(stats.get("webroot_files_checked"), 0)
    items = [
        (labels["cov_privacy"], labels["cov_mode_strict"] if strict else labels["cov_mode_standard"]),
        (labels["cov_deep"], deep_val),
        (labels["cov_packages"], _cap(_rk(pkg_val), 120)),
        (labels["cov_skill_repos"], _cap(_rk(sr_val), 120)),
        (labels["cov_root"], _yes_no(meta.get("root"), labels)),
        (labels["cov_since_days"], since_val),
        (labels["cov_refused_reads"], "0 / %d" % blocked_n),
        (labels["cov_skipped_tier2"], str(len(skipped)) + (
            " — " + ", ".join(_cap(_rk(s), 120) for s in skipped) if skipped else "")),
        (labels["cov_processes"], "%d (%d)" % (
            _as_int(stats.get("processes_inspected"), 0),
            _as_int(stats.get("processes_unreadable_exe"), 0))),
        (labels["cov_systemd_cron"], "%d / %d" % (
            _as_int(stats.get("systemd_units"), 0),
            _as_int(stats.get("cron_files"), 0))),
        (labels["cov_listeners_containers"], "%d / %d" % (
            _as_int(stats.get("listeners"), 0),
            _as_int(stats.get("containers"), 0))),
        (labels["cov_kernel_modules"], str(_as_int(stats.get("kernel_modules"), 0))),
        (labels["cov_staging_webroot"], "%d%s / %d" % (staging_files, staging_trunc, webroot_files)),
        (labels["cov_skills"], str(_as_int(stats.get("agent_skills"), 0))),
        (labels["cov_check_errors"], str(errors_count)),
    ]
    return [{"label": label, "value": _cap(value, CAP_NOTE)} for label, value in items]


def _normalize_findings(raw_findings: List[Dict[str, Any]], labels: Dict[str, str],
                        assessments: Dict[str, Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    out: List[Dict[str, Any]] = []
    for raw in raw_findings:
        if not isinstance(raw, dict):
            continue
        sev = str(raw.get("severity") or "").upper()
        if sev == "INFO":
            continue
        key = finding_key(raw)
        path = raw.get("path")
        path_full = _cap(_rk(path), CAP_PATH_STORE) if path else ""
        detail_raw = raw.get("detail") if isinstance(raw.get("detail"), str) else ""
        ev_raw = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
        detail_clean = _cap(_rk(detail_raw), CAP_DETAIL_VALUE).strip() if detail_raw.strip() else ""
        canonical_ev = _canonicalize(ev_raw, labels) if ev_raw else {}
        ev_clean = _detail_evidence(canonical_ev, labels) if canonical_ev else ""
        if detail_clean and ev_clean:
            evidence_text = "%s | %s" % (detail_clean, ev_clean)
        elif detail_clean:
            evidence_text = detail_clean
        elif ev_clean:
            evidence_text = ev_clean
        else:
            evidence_text = labels["not_applicable"]
        detail_json = json.dumps(
            {"detail": detail_clean, "evidence": canonical_ev},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        )
        ts_num = _as_num(raw.get("ts"))
        time_text = _time_text(raw.get("ts_str"), ts_num)
        evaluation = assessments.get(key) or {}
        if evaluation.get("assessment"):
            assessment_text = _cap(_rt(evaluation.get("assessment"), 4000), CAP_ASSESSMENT)
        else:
            assessment_text = labels["default_assessment"]
        if evaluation.get("recommended_action"):
            action_text = _cap(_rt(evaluation.get("recommended_action"), 2000), CAP_ACTION)
        else:
            action_text = ""
        disposition = evaluation.get("disposition") or "needs_review"
        out.append({
            "severity": sev,
            "category": _cap(_rk(raw.get("category")), 120),
            "code": _cap(_rk(raw.get("code")), 120),
            "title": _cap(_rk(raw.get("title")), CAP_TITLE),
            "path": path_full,
            "path_display": _cap(path_full, CAP_PATH_DISPLAY),
            "time": time_text,
            "ts": ts_num if ts_num is not None else 0.0,
            "evidence": evidence_text,
            "detail_json": detail_json,
            "finding_key": key,
            "assessment": assessment_text,
            "recommended_action": action_text,
            "disposition": disposition,
            "disposition_label": labels.get("disp_" + disposition, labels["disp_needs_review"]),
            "has_triage": bool(evaluation),
        })
    out.sort(key=lambda f: (
        SEV_RANK.get(f["severity"], 9),
        f["category"],
        f["code"],
        -float(f["ts"] or 0.0),
        f["path"],
        f["title"],
        f["finding_key"],
        f["detail_json"],
    ))
    total = len(out)
    return out, total


def _normalize_skills(scan_report: Dict[str, Any], labels: Dict[str, str],
                      findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    ag = scan_report.get("agent_skills") if isinstance(scan_report.get("agent_skills"), dict) else None
    skills_list_present = isinstance(ag, dict) and isinstance(ag.get("skills"), list)
    repo_check = ag.get("repo_check") if isinstance(ag, dict) and isinstance(ag.get("repo_check"), dict) else None
    repos_present = repo_check is not None
    transferred: Dict[str, str] = {}
    if repo_check is not None:
        repos = repo_check.get("repos")
        if isinstance(repos, list):
            for r in repos:
                if not isinstance(r, dict):
                    continue
                fn = r.get("full_name")
                slug = r.get("repo")
                if isinstance(fn, str) and fn and isinstance(slug, str) and slug and fn.lower() != slug.lower():
                    transferred[slug.lower()] = fn

    raw_skills = ag.get("skills") if isinstance(ag, dict) and isinstance(ag.get("skills"), list) else []
    skill_findings = [f for f in findings if f["code"].startswith("skill_")]
    out: List[Dict[str, Any]] = []
    for raw in raw_skills:
        if not isinstance(raw, dict):
            continue
        name = _cap(_rk(raw.get("name")), 200)
        realpath = _cap(_rk(raw.get("realpath") or raw.get("path") or ""), CAP_PATH_STORE)
        aliases = [a for a in _as_str_list(raw.get("aliases"))]
        prefixes: List[str] = []
        for candidate in [realpath] + aliases:
            if candidate:
                pfx = _cap(_rk(candidate), CAP_PATH_STORE).rstrip("/")
                if pfx and pfx not in prefixes:
                    prefixes.append(pfx)
        matched = []
        for f in skill_findings:
            fpath = f["path"]
            if not fpath:
                continue
            for pfx in prefixes:
                if fpath == pfx or fpath.startswith(pfx + "/"):
                    matched.append(f)
                    break
        finding_codes = sorted({f["code"] for f in matched})
        binaries = sum(1 for f in matched if f["code"] == "skill_binary_untrusted")
        static_cnt = _as_int(raw.get("static_finding_count"), 0)
        findings_count = max(static_cnt, len(matched))
        scripts = _as_int(raw.get("script_count"), 0)
        self_scanner = bool(raw.get("self_scanner"))
        flagged = bool((findings_count > 0 or finding_codes) and not self_scanner)
        repo_slug = _cap(_rk(raw.get("github_repo")), 200) if raw.get("github_repo") else ""
        trust_obj = raw.get("trust") if isinstance(raw.get("trust"), dict) else {}

        raw_status = ""
        if trust_obj.get("disabled") is True:
            raw_status = "disabled"
        elif repo_slug and repo_slug.lower() in transferred:
            raw_status = "transferred"
        elif trust_obj.get("archived") is True:
            raw_status = "archived"
        elif trust_obj.get("status"):
            raw_status = str(trust_obj.get("status"))
        elif raw.get("repo_status"):
            rs = str(raw.get("repo_status"))
            if rs in ("skipped_offline", "skipped_strict_privacy", "skipped_cap"):
                raw_status = "skipped"
            elif rs == "checked":
                raw_status = "ok"
            else:
                raw_status = rs
        else:
            raw_status = "not_applicable" if not repo_slug else "skipped"
        status_label = labels.get("skills_status_" + raw_status, _cap(_rk(raw_status), 80))

        tier = str(trust_obj.get("trust_tier") or "")
        trust_label = labels.get("skills_trust_" + tier, "") if tier in ("high", "moderate", "low", "very_low") else ""
        stars_val = trust_obj.get("stars")
        stars = stars_val if isinstance(stars_val, (int, float)) and not isinstance(stars_val, bool) else None
        provenance = str(raw.get("source") or ("github" if repo_slug else "local_only"))
        repo_text = repo_slug if repo_slug else (
            labels["skills_builtin"] if provenance == "builtin" else labels["skills_local_only"]
        )
        rank = 0 if flagged else 1 if repo_slug else 2 if scripts > 0 else 3
        out.append({
            "name": name,
            "realpath": realpath,
            "path_display": _cap(realpath, CAP_PATH_DISPLAY),
            "repo": repo_slug,
            "repo_text": repo_text,
            "provenance": _cap(_rk(provenance), 80),
            "repo_status": status_label,
            "stars": stars,
            "trust": trust_label,
            "scripts": scripts,
            "binaries": binaries,
            "findings_count": findings_count,
            "finding_codes": finding_codes,
            "flagged": flagged,
            "truncated": bool(raw.get("truncated")),
            "sort_key": (rank, name.lower(), name, realpath),
        })
    out.sort(key=lambda s: s["sort_key"])
    for s in out:
        s.pop("sort_key", None)
    total = len(out)
    out = out[:CAP_SKILLS]

    coverage_notes = [_cap(_rk(x), CAP_NOTE) for x in _as_str_list(repo_check.get("coverage_notes"))] if repo_check else []
    errors: List[str] = []
    if repo_check is not None:
        if isinstance(repo_check.get("errors"), list):
            errors.extend(_cap(_rk(x), CAP_NOTE) for x in repo_check.get("errors"))
        repos = repo_check.get("repos")
        if isinstance(repos, list):
            for r in repos:
                if not isinstance(r, dict):
                    continue
                if r.get("status") in ("error", "rate_limited"):
                    errors.append("%s: %s" % (_cap(_rk(r.get("repo") or "?"), 160), _rk(r.get("status"))))
    return {
        "present": ag is not None,
        "skills_list_present": skills_list_present,
        "repos_present": repos_present,
        "mode": _cap(_rk(repo_check.get("mode")), 80) if isinstance(repo_check, dict) and repo_check.get("mode") else "",
        "coverage_notes": coverage_notes,
        "errors": errors,
        "items": out,
        "total": total,
    }


def _packages_view(scan_report: Dict[str, Any], labels: Dict[str, str]) -> Optional[Dict[str, Any]]:
    pkg = scan_report.get("packages")
    if not isinstance(pkg, dict):
        return None
    stats = pkg.get("stats") if isinstance(pkg.get("stats"), dict) else {}
    os_health = pkg.get("os_health") if isinstance(pkg.get("os_health"), dict) else {}
    by_eco_raw = stats.get("by_ecosystem") if isinstance(stats.get("by_ecosystem"), dict) else {}
    ecosystems: List[Dict[str, Any]] = []
    for eco in sorted(by_eco_raw, key=lambda x: str(x)):
        v = by_eco_raw[eco] if isinstance(by_eco_raw[eco], dict) else {}
        ecosystems.append({
            "ecosystem": _cap(_rk(eco), 120),
            "installed": _as_int(v.get("installed"), 0),
            "outdated": _as_int(v.get("outdated"), 0),
            "vulns": _as_int(v.get("vulns"), 0),
            "deprecated": _as_int(v.get("deprecated"), 0),
            "disabled": _as_int(v.get("disabled"), 0),
            "truncated": _as_int(v.get("truncated"), 0),
        })
    ecosystems_total = len(ecosystems)
    ecosystems = ecosystems[:CAP_ECOSYSTEMS]

    updates_raw = pkg.get("updates") if isinstance(pkg.get("updates"), list) else []
    updates: List[Dict[str, Any]] = []
    for item in updates_raw:
        if not isinstance(item, dict):
            continue
        sec = item.get("security") is True
        updates.append({
            "ecosystem": _cap(_rk(item.get("ecosystem")), 80),
            "name": _cap(_rk(item.get("name")), 200),
            "version": _cap(_rk(item.get("version")), 120),
            "latest_version": _cap(_rk(item.get("latest_version")), 120),
            "source": _cap(_rk(item.get("source")), 200),
            "security": sec,
            "security_text": labels["yes"] if sec else labels["no"],
        })
    updates.sort(key=lambda x: (
        0 if x["security"] else 1, x["ecosystem"], x["name"], x["version"],
        x["latest_version"], x["source"],
    ))
    updates_total = len(updates)
    updates = updates[:CAP_PACKAGE_UPDATES]

    os_sec_updates = os_health.get("os_security_updates")
    os_sec_count = len(os_sec_updates) if isinstance(os_sec_updates, list) else _as_int(
        stats.get("total_os_security_updates"), 0)
    total_os_sec = _as_int(stats.get("total_os_security_updates"), os_sec_count)
    return {
        "mode": _cap(_rk(pkg.get("mode")), 80),
        "stats": {
            "total_installed": _as_int(stats.get("total_installed"), 0),
            "total_vulns": _as_int(stats.get("total_vulns"), 0),
            "total_outdated": _as_int(stats.get("total_outdated"), 0),
            "total_deprecated": _as_int(stats.get("total_deprecated"), 0),
            "total_disabled": _as_int(stats.get("total_disabled"), 0),
            "total_os_security_updates": total_os_sec,
            "osv_detail_truncated": _as_int(stats.get("osv_detail_truncated"), 0),
        },
        "os_health": {
            "distro": _cap(_rk(os_health.get("distro")), 80) if os_health.get("distro") else "",
            "version_id": _cap(_rk(os_health.get("version_id")), 80) if os_health.get("version_id") else "",
            "osv_ecosystem": _cap(_rk(os_health.get("osv_ecosystem")), 120) if os_health.get("osv_ecosystem") else "",
            "esm_active": os_health.get("esm_active") is True,
            "eol_date": _cap(_rk(os_health.get("eol_date")), 80) if os_health.get("eol_date") else "",
            "eol_status": _cap(_rk(os_health.get("eol_status")), 80) if os_health.get("eol_status") else "unknown",
            "reboot_required": os_health.get("reboot_required") is True,
            "reboot_reason": _cap(_rk(os_health.get("reboot_reason")), CAP_NOTE) if os_health.get("reboot_reason") else "",
            "running_kernel": _cap(_rk(os_health.get("running_kernel")), 120) if os_health.get("running_kernel") else "",
            "latest_installed_kernel": _cap(_rk(os_health.get("latest_installed_kernel")), 120) if os_health.get("latest_installed_kernel") else "",
            "pkg_cache_age_days": os_health.get("pkg_cache_age_days") if isinstance(os_health.get("pkg_cache_age_days"), int) and not isinstance(os_health.get("pkg_cache_age_days"), bool) else None,
        },
        "ecosystems": ecosystems,
        "ecosystems_total": ecosystems_total,
        "updates": updates,
        "updates_total": updates_total,
        "coverage_notes": [_cap(_rk(x), CAP_NOTE) for x in _as_str_list(pkg.get("coverage_notes"))],
        "errors": [_cap(_rk(x), CAP_NOTE) for x in _pkg_errors(pkg)],
    }


def _pkg_errors(pkg: Dict[str, Any]) -> List[str]:
    errs = pkg.get("errors")
    if not isinstance(errs, list):
        return []
    out: List[str] = []
    for item in errs:
        if isinstance(item, dict):
            source = item.get("source") or item.get("repo") or ""
            err = item.get("error") or ""
            out.append(("%s: %s" % (source, err)).strip(": ") if source or err else json.dumps(
                _canonicalize(item, {"not_applicable": "N/A"}), sort_keys=True))
        else:
            out.append(str(item))
    return out


def _normalize_timeline(scan_report: Dict[str, Any], meta: Dict[str, Any], labels: Dict[str, str]) -> Dict[str, Any]:
    stats = meta.get("stats") if isinstance(meta.get("stats"), dict) else {}

    recent_raw = scan_report.get("recent") if isinstance(scan_report.get("recent"), list) else []
    recent: List[Dict[str, Any]] = []
    for item in recent_raw:
        if not isinstance(item, dict):
            continue
        ts_num = _as_num(item.get("ts"))
        path = _cap(_rk(item.get("path")), CAP_PATH_STORE)
        kind_raw = _cap(_rk(item.get("kind")), 80)
        recent.append({
            "kind_raw": kind_raw,
            "kind": labels.get("kind_" + kind_raw, kind_raw),
            "path": path,
            "path_display": _cap(path, CAP_PATH_DISPLAY),
            "ts": ts_num if ts_num is not None else 0.0,
            "time": _time_text(item.get("ts_str"), ts_num),
        })
    recent.sort(key=lambda x: (-x["ts"], x["time"], x["kind_raw"], x["path"]))
    recent_total = len(recent)
    recent = recent[:CAP_RECENT_ITEMS]
    for r in recent:
        r.pop("kind_raw", None)

    anchors_raw = scan_report.get("timelines") if isinstance(scan_report.get("timelines"), list) else []
    anchors: List[Dict[str, Any]] = []
    for raw in anchors_raw:
        if not isinstance(raw, dict):
            continue
        error = _cap(_rk(raw.get("error")), CAP_NOTE) if raw.get("error") else ""
        events_raw = raw.get("events") if isinstance(raw.get("events"), list) else []
        events: List[Dict[str, Any]] = []
        for ev in events_raw:
            if not isinstance(ev, dict):
                continue
            ts_num = _as_num(ev.get("ts"))
            ev_kind_raw = _cap(_rk(ev.get("kind")), 80)
            path = _cap(_rk(ev.get("path")), CAP_PATH_STORE)
            events.append({
                "ts": ts_num if ts_num is not None else 0.0,
                "time": _time_text(ev.get("ts_str"), ts_num),
                "kind_raw": ev_kind_raw,
                "kind": labels.get("kind_" + ev_kind_raw, ev_kind_raw),
                "path": path,
                "path_display": _cap(path, CAP_PATH_DISPLAY),
            })
        events.sort(key=lambda e: (e["ts"], e["time"], e["kind_raw"], e["path"]))
        events_total = len(events)
        events = events[:CAP_TIMELINE_EVENTS]
        for e in events:
            e.pop("kind_raw", None)
        anchors.append({
            "center": _cap(_rk(raw.get("center")), 120) if raw.get("center") else labels["unknown"],
            "window_min": _as_int(raw.get("window_min"), 0),
            "error": error,
            "events": events,
            "events_total": events_total,
        })
    anchors.sort(key=lambda a: (a["center"], a["window_min"], a["error"]))
    anchors_total = len(anchors)
    anchors = anchors[:CAP_TIMELINE_ANCHORS]

    return {
        "recent": recent,
        "recent_total": recent_total,
        "anchors": anchors,
        "anchors_total": anchors_total,
        "stats": {
            "processes_inspected": _as_int(stats.get("processes_inspected"), 0),
            "processes_unreadable_exe": _as_int(stats.get("processes_unreadable_exe"), 0),
            "staging_files_checked": _as_int(stats.get("staging_files_checked"), 0),
            "staging_truncated": stats.get("staging_truncated") is True,
            "webroot_files_checked": _as_int(stats.get("webroot_files_checked"), 0),
            "systemd_units": _as_int(stats.get("systemd_units"), 0),
            "cron_files": _as_int(stats.get("cron_files"), 0),
            "listeners": _as_int(stats.get("listeners"), 0),
            "containers": _as_int(stats.get("containers"), 0),
            "kernel_modules": _as_int(stats.get("kernel_modules"), 0),
            "agent_skills": _as_int(stats.get("agent_skills"), 0),
        },
        "since_days": _as_int(meta.get("since_days"), 0),
    }


def _normalize_diff(scan_report: Dict[str, Any], labels: Dict[str, str]) -> Optional[Dict[str, Any]]:
    if "diff" not in scan_report or scan_report.get("diff") is None:
        return None
    diff = scan_report.get("diff")
    if not isinstance(diff, dict):
        return None
    if diff.get("error"):
        return {"error": _cap(_rk(diff.get("error")), CAP_NOTE)}
    changes = diff.get("changes") if isinstance(diff.get("changes"), dict) else {}
    ordered_keys: List[Any] = [k for k in DIFF_SNAPSHOT_KEYS if k in changes]
    ordered_keys.extend(sorted((k for k in changes if k not in DIFF_SNAPSHOT_KEYS), key=lambda x: str(x)))
    entries: List[Dict[str, Any]] = []
    computed_added = 0
    computed_removed = 0
    for key in ordered_keys:
        change = changes.get(key)
        if not isinstance(change, dict):
            continue
        added_raw = []
        removed_raw = []
        if isinstance(change.get("added"), list):
            added_raw = sorted(_cap(_rk(x), 400) for x in change.get("added") if x is not None)
        if isinstance(change.get("removed"), list):
            removed_raw = sorted(_cap(_rk(x), 400) for x in change.get("removed") if x is not None)
        added = added_raw[:CAP_DIFF_INVENTORY]
        removed = removed_raw[:CAP_DIFF_INVENTORY]
        if not added and not removed:
            continue
        key_s = _cap(_rk(key), 120)
        label = labels.get("inv_" + key_s) if key_s in DIFF_SNAPSHOT_KEYS else None
        entries.append({
            "key": key_s,
            "label": label or key_s,
            "added": added,
            "removed": removed,
            "added_total": len(added_raw),
            "removed_total": len(removed_raw),
        })
        computed_added += len(added_raw)
        computed_removed += len(removed_raw)
    total_added = _as_int(diff.get("total_added"), computed_added)
    total_removed = _as_int(diff.get("total_removed"), computed_removed)
    notes = [_cap(_rk(x), CAP_NOTE) for x in _as_str_list(diff.get("notes"))]
    has_changes = bool(entries or total_added > 0 or total_removed > 0)
    return {
        "error": "",
        "has_changes": has_changes,
        "total_added": total_added,
        "total_removed": total_removed,
        "notes": notes,
        "entries": entries,
        "item_total": computed_added + computed_removed,
    }


def _normalize_next_steps(triage: Optional[Dict[str, Any]], verdict_key: str,
                          labels: Dict[str, str]) -> List[Dict[str, Any]]:
    supply = triage.get("recommended_next_steps") if isinstance(triage, dict) and isinstance(triage.get("recommended_next_steps"), dict) else {}
    defaults = {
        "immediate_remediation": [labels["default_step_review"]],
        "credential_rotation": [
            labels["default_step_rotate_compromised"] if verdict_key == "compromised" else labels["default_step_rotate_none"]
        ],
        "optional_hardening": [labels["default_step_baseline"]],
        "agent_skill_review": [labels["default_step_skills"]],
    }
    out: List[Dict[str, Any]] = []
    for key in NEXT_STEP_KEYS:
        if key in supply:
            items = sorted(_cap(_rt(x, 1000), CAP_NEXT_STEP) for x in supply[key])
        else:
            items = defaults[key]
        out.append({"key": key, "title": labels[key], "items": items})
    return out


def normalize_report(scan_report: Dict[str, Any], triage: Optional[Dict[str, Any]],
                     lang: str, title: Optional[str]) -> Dict[str, Any]:
    labels = LABELS[lang]
    meta_in = scan_report.get("meta") if isinstance(scan_report.get("meta"), dict) else {}
    baseline_in = scan_report.get("baseline") if isinstance(scan_report.get("baseline"), dict) else {}
    stats_in = meta_in.get("stats") if isinstance(meta_in.get("stats"), dict) else {}

    triage = triage or {}
    findings_all = scan_report.get("findings") if isinstance(scan_report.get("findings"), list) else []

    assessments: Dict[str, Dict[str, Any]] = {}
    for item in (triage.get("finding_assessments") or []):
        if isinstance(item, dict) and isinstance(item.get("finding_key"), str):
            assessments[item["finding_key"]] = item
    present_keys = {finding_key(f) for f in findings_all if isinstance(f, dict)}
    stale_keys = sorted(k for k in assessments if k not in present_keys)
    warnings: List[str] = []
    if stale_keys:
        warnings.append(labels["stale_triage_warning"].format(n=len(stale_keys)))

    findings, findings_total = _normalize_findings(findings_all, labels, assessments)
    counts = {
        "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "LOW": sum(1 for f in findings if f["severity"] == "LOW"),
    }
    errors_count = _check_error_count(scan_report)
    skipped = sorted(_as_str_list(meta_in.get("skipped_tier2")))

    tri_verdict = triage.get("verdict")
    if tri_verdict in VERDICT_KEYS:
        verdict_key = VERDICT_KEYS[tri_verdict]
    else:
        verdict_key = "review" if (counts["HIGH"] + counts["MEDIUM"]) > 0 else "clean"
    verdict_label = labels["verdict_" + verdict_key]

    if triage.get("confidence") in CONFIDENCE_VALUES:
        confidence = triage["confidence"]
    else:
        low_conf = bool(
            meta_in.get("strict_privacy")
            or meta_in.get("root") is not True
            or errors_count > 0
            or len(skipped) > 0
            or stats_in.get("staging_truncated") is True
        )
        confidence = "Low" if low_conf else "Medium"
    confidence_label = labels["confidence_" + confidence.lower()]

    if triage.get("verdict_summary"):
        summary = _cap(_rt(triage["verdict_summary"], 1200), 1200)
    else:
        summary = labels["summary_" + verdict_key].format(
            high=counts["HIGH"], medium=counts["MEDIUM"], low=counts["LOW"])

    if triage.get("confidence_reason"):
        reason = _cap(_rt(triage["confidence_reason"], 600), 600)
    else:
        mode_label = labels["cov_mode_strict"] if meta_in.get("strict_privacy") else labels["cov_mode_standard"]
        reason = labels["conf_reason_template"].format(
            mode=mode_label,
            root=_yes_no(meta_in.get("root"), labels),
            skipped=len(skipped),
            errors=errors_count,
        )

    suspected = (
        _cap(_rt(triage["suspected_compromise_time"], 300), 300)
        if triage.get("suspected_compromise_time") else labels["suspected_time_none"]
    )

    safe_title = _cap(_rt(title, 200), 120) if title else labels["report_title"]
    if not safe_title.strip():
        safe_title = labels["report_title"]

    raw_duration = meta_in.get("duration_sec")
    if raw_duration is None:
        raw_duration = meta_in.get("duration_s")
    if isinstance(raw_duration, (int, float)) and not isinstance(raw_duration, bool):
        duration_text = "%ss" % raw_duration
    else:
        duration_text = labels["not_applicable"]

    meta_view = {
        "version": _cap(_rk(meta_in.get("version") or VERSION), 40),
        "scan_time": _cap(_rk(meta_in.get("scan_time") or labels["unknown"]), 80),
        "duration_text": duration_text,
        "hostname": _cap(_rk(meta_in.get("hostname") or labels["unknown"]), 200),
        "user": _cap(_rk(meta_in.get("user") or labels["unknown"]), 120),
        "root_label": _yes_no(meta_in.get("root"), labels),
        "strict_privacy": bool(meta_in.get("strict_privacy")),
        "privacy_label": labels["cov_mode_strict"] if meta_in.get("strict_privacy") else labels["cov_mode_standard"],
        "distro": _cap(_rk(baseline_in.get("distro") or labels["unknown"]), 200),
        "kernel": _cap(_rk(baseline_in.get("kernel") or labels["unknown"]), 120),
        "arch": _cap(_rk(baseline_in.get("arch") or labels["unknown"]), 80),
        "virtualization": _cap(_rk(baseline_in.get("virtualization") or labels["unknown"]), 120),
        "container_type": _cap(_rk(baseline_in.get("container_type") or labels["unknown"]), 80),
        "in_container": baseline_in.get("in_container") is True,
    }

    view = {
        "lang": lang,
        "labels": labels,
        "title": safe_title,
        "meta": meta_view,
        "counts": counts,
        "verdict_key": verdict_key,
        "verdict": verdict_label,
        "confidence": confidence,
        "confidence_label": confidence_label,
        "summary": summary,
        "reason": reason,
        "suspected_time": suspected,
        "warnings": warnings,
        "baseline_rows": _baseline_rows(baseline_in, meta_in, findings, labels),
        "coverage_items": _coverage_items(scan_report, meta_in, baseline_in, labels, errors_count),
        "diff": _normalize_diff(scan_report, labels),
        "findings": findings[:CAP_FINDINGS],
        "findings_total": findings_total,
        "skills": _normalize_skills(scan_report, labels, findings),
        "packages": _packages_view(scan_report, labels),
        "timeline": _normalize_timeline(scan_report, meta_in, labels),
        "next_steps": _normalize_next_steps(triage if triage else None, verdict_key, labels),
        "errors_count": errors_count,
    }
    if stale_keys:
        view["stale_warning_stderr"] = "warning: %d triage assessment(s) did not match this scan" % len(stale_keys)
    return view


# ---------------------------------------------------------------------------
# HTML renderer
# ---------------------------------------------------------------------------
_CSS = """
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--background,#ffffff);color:var(--foreground,#171717);font-family:var(--font-sans,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif);font-size:14px;line-height:1.5}
[hidden]{display:none!important}
.mono{font-family:var(--font-mono,ui-monospace,SFMono-Regular,Menlo,monospace);font-size:12px}
.report{display:flex;flex-direction:column;gap:14px}
.report-header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px;padding-bottom:12px;border-bottom:1px solid var(--border,#e5e7eb)}
.title-block{min-width:0}
.title{margin:0;font-size:19px;font-weight:650;overflow-wrap:anywhere}
.meta{margin:6px 0 0;color:var(--muted-foreground,#6b7280);overflow-wrap:anywhere}
.verdict-block{display:flex;flex-direction:column;align-items:flex-start;gap:4px;min-width:0}
.badge{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;border:1px solid var(--border,#e5e7eb);background:var(--muted,#f3f4f6);color:var(--muted-foreground,#4b5563);font-size:11.5px;font-weight:700;letter-spacing:.02em;white-space:nowrap}
.badge-high{color:var(--destructive,#b91c1c);border-color:var(--destructive,#b91c1c)}
.badge-medium{color:var(--chart-3,#b45309);border-color:var(--chart-3,#b45309)}
.badge-low{color:var(--muted-foreground,#4b5563)}
.severity-summary{white-space:normal}
.verdict-clean{color:var(--chart-2,#15803d);border-color:var(--chart-2,#15803d)}
.verdict-review{color:var(--chart-3,#b45309);border-color:var(--chart-3,#b45309)}
.verdict-compromised{color:var(--destructive,#b91c1c);border-color:var(--destructive,#b91c1c)}
.verdict-summary{margin:4px 0 0;font-weight:600;overflow-wrap:anywhere}
.confidence-reason{margin:0;color:var(--muted-foreground,#6b7280);overflow-wrap:anywhere}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.kpi{background:var(--card,#f9fafb);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.kpi-label{font-size:11.5px;color:var(--muted-foreground,#6b7280);margin-bottom:4px}
.kpi-value{font-size:22px;font-weight:750;line-height:1.2;overflow-wrap:anywhere}
.kpi-sub{margin-top:4px;font-size:11.5px;color:var(--muted-foreground,#6b7280);overflow-wrap:anywhere}
.kpi-high .kpi-value{color:var(--destructive,#b91c1c)}
.kpi-medium .kpi-value{color:var(--chart-3,#b45309)}
.kpi-low .kpi-value{color:var(--muted-foreground,#4b5563)}
.coverage-strip{background:var(--card,#f9fafb);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.coverage-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px 14px}
.coverage-item{min-width:0}
.coverage-label{display:block;font-size:11px;color:var(--muted-foreground,#6b7280)}
.coverage-value{display:block;overflow-wrap:anywhere;font-weight:600}
.section{background:var(--card,#ffffff);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.section h2{margin:0 0 12px;font-size:15px;font-weight:650;overflow-wrap:anywhere}
.section h3{margin:14px 0 8px;font-size:13.5px;font-weight:650}
.section h4{margin:12px 0 6px;font-size:12.5px;font-weight:650}
.table-wrap{width:100%;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;vertical-align:top;padding:7px 9px;border-bottom:1px solid var(--border,#e5e7eb);overflow-wrap:anywhere}
th{color:var(--muted-foreground,#6b7280);font-size:11.5px;font-weight:650;white-space:nowrap}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:10px}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.pill,.copy-btn{font:inherit;font-size:12px;font-weight:600;cursor:pointer;border:1px solid var(--border,#e5e7eb);border-radius:calc(var(--radius,8px) * .75);background:var(--secondary,#f3f4f6);color:var(--secondary-foreground,#171717);padding:5px 10px}
.pill:hover,.copy-btn:hover{background:var(--accent,#f3f4f6);color:var(--accent-foreground,#171717)}
.pill[aria-pressed="true"]{border-color:var(--primary,#171717);background:var(--primary,#171717);color:var(--primary-foreground,#ffffff)}
.search{font:inherit;font-size:12.5px;min-width:220px;flex:1 1 220px;max-width:100%;padding:6px 10px;border:1px solid var(--input,#d1d5db);border-radius:calc(var(--radius,8px) * .75);background:var(--background,#ffffff);color:var(--foreground,#171717)}
.search:focus{outline:2px solid var(--ring,#2563eb);outline-offset:1px}
.notes{display:flex;flex-direction:column;gap:4px;margin-bottom:8px}
.note{margin:0;color:var(--muted-foreground,#6b7280);font-size:12.5px;overflow-wrap:anywhere}
.finding-list{display:flex;flex-direction:column;gap:10px}
.finding{background:var(--card,#ffffff);color:var(--card-foreground,#171717);border:1px solid var(--border,#e5e7eb);border-radius:var(--radius,8px);padding:16px}
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:6px}
.finding-title{margin:0;font-size:14px;font-weight:650;overflow-wrap:anywhere}
.path-chip{display:inline-flex;flex-wrap:wrap;align-items:center;gap:6px;max-width:100%;margin:2px 0 6px}
.path-text{font-family:var(--font-mono,ui-monospace,SFMono-Regular,Menlo,monospace);font-size:12px;overflow-wrap:anywhere;word-break:break-word}
.finding-grid{display:grid;grid-template-columns:minmax(110px,180px) 1fr;gap:4px 12px;margin:8px 0 0;font-size:12.5px}
.finding-grid dt{color:var(--muted-foreground,#6b7280);font-weight:650}
.finding-grid dd{margin:0;overflow-wrap:anywhere}
.low-list{margin:0;padding:0 0 0 18px;display:flex;flex-direction:column;gap:10px}
.low-item{padding:2px 0}
.low-title{overflow-wrap:anywhere}
.low-meta{margin:4px 0 0;color:var(--muted-foreground,#6b7280);font-size:12px;overflow-wrap:anywhere}
.low-text{margin:2px 0 0;font-size:12.5px;overflow-wrap:anywhere}
details{margin-top:10px}
summary{cursor:pointer;font-weight:650;padding:6px 0}
.empty-note,.truncation-note{margin:8px 0 0;color:var(--muted-foreground,#6b7280);font-size:12.5px}
.truncation-note{font-weight:600}
.detail-grid{display:grid;grid-template-columns:minmax(120px,200px) 1fr;gap:5px 12px;margin:0;font-size:12.5px}
.detail-grid dt{color:var(--muted-foreground,#6b7280);font-weight:650}
.detail-grid dd{margin:0;overflow-wrap:anywhere}
.copy-status{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
@media (max-width:640px){.finding-grid,.detail-grid{grid-template-columns:1fr}}
"""

_JS = """
(function(){
  var pills = Array.prototype.slice.call(document.querySelectorAll('.pill[data-severity]'));
  var search = document.getElementById('finding-search');
  var cards = Array.prototype.slice.call(document.querySelectorAll('#priority-findings .finding[data-severity]'));
  var lowItems = Array.prototype.slice.call(document.querySelectorAll('#low-details .low-item[data-severity]'));
  var lowDetails = document.getElementById('low-details');
  var empty = document.getElementById('finding-empty');
  var status = document.getElementById('copy-status');
  var body = document.body;
  var active = 'ALL';
  function apply(){
    var q = (search && search.value ? search.value : '').trim().toLowerCase();
    var visible = 0;
    cards.forEach(function(el){
      var sev = el.getAttribute('data-severity');
      var ok = (active === 'ALL' || active === sev) && (!q || (el.textContent || '').toLowerCase().indexOf(q) !== -1);
      el.hidden = !ok;
      if (ok) visible++;
    });
    var lowVisible = 0;
    lowItems.forEach(function(el){
      var ok = (active === 'ALL' || active === 'LOW') && (!q || (el.textContent || '').toLowerCase().indexOf(q) !== -1);
      el.hidden = !ok;
      if (ok) lowVisible++;
    });
    if (lowDetails) {
      lowDetails.hidden = lowVisible === 0;
      if ((active === 'LOW' || q) && lowVisible > 0) lowDetails.open = true;
    }
    if (empty) empty.hidden = (visible + lowVisible) !== 0;
  }
  pills.forEach(function(p){
    p.addEventListener('click', function(){
      active = p.getAttribute('data-severity');
      pills.forEach(function(b){ b.setAttribute('aria-pressed', String(b === p)); });
      apply();
    });
  });
  if (search) search.addEventListener('input', apply);
  document.addEventListener('click', function(ev){
    var target = ev.target;
    var btn = target && target.closest ? target.closest('.copy-btn[data-copy]') : null;
    if (!btn) return;
    var text = btn.getAttribute('data-copy');
    var okLabel = body.getAttribute('data-label-copied');
    var failLabel = body.getAttribute('data-label-copy-failed');
    var base = body.getAttribute('data-label-copy');
    function announce(label){
      if (status) status.textContent = label;
      btn.textContent = label;
      window.setTimeout(function(){ btn.textContent = base; }, 1200);
    }
    function fallback(){
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      announce(ok ? okLabel : failLabel);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function(){ announce(okLabel); }, function(){ fallback(); });
    } else {
      fallback();
    }
  });
})();
"""

OMIT_MARK = "@@OMIT@@"


def esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _meta_line(view: Dict[str, Any]) -> str:
    L = view["labels"]
    m = view["meta"]
    return (
        "%s v%s · %s %s · %s %s · %s %s · %s %s (%s %s, %s) · %s %s · %s %s · %s %s (%s: %s) · %s: %s"
        % (L["meta_scanner"], m["version"], L["meta_scan_time"], m["scan_time"],
           L["meta_duration"], m["duration_text"], L["meta_hostname"], m["hostname"],
           L["meta_os"], m["distro"], L["meta_kernel"], m["kernel"], m["arch"],
           L["meta_virt"], m["virtualization"], L["meta_container"], m["container_type"],
           L["meta_user"], m["user"], L["meta_root"], m["root_label"],
           L["meta_privacy"], m["privacy_label"])
    )


def _html_path_chip(full_path: str, display_path: str, labels: Dict[str, str]) -> str:
    if not full_path:
        return ""
    return (
        '<span class="path-chip"><code class="path-text">%s</code>'
        '<button class="copy-btn" type="button" data-copy="%s" aria-label="%s">%s</button></span>'
        % (esc(display_path), esc(full_path), esc(labels["copy"]), esc(labels["copy"]))
    )


def _html_finding_card(f: Dict[str, Any], labels: Dict[str, str]) -> str:
    sev = f["severity"]
    cls = "badge-high" if sev == "HIGH" else "badge-medium" if sev == "MEDIUM" else "badge-low"
    rows = [
        (labels["f_category"], f["category"] or labels["not_applicable"]),
        (labels["f_code"], f["code"] or labels["not_applicable"]),
        (labels["f_timestamp"], f["time"] or labels["not_applicable"]),
        (labels["evidence"], f["evidence"]),
        (labels["f_disposition"], f["disposition_label"]),
        (labels["triage_assessment"], f["assessment"]),
    ]
    if f["recommended_action"]:
        rows.append((labels["recommended_action"], f["recommended_action"]))
    dl = "".join("<dt>%s</dt><dd>%s</dd>" % (esc(k), esc(v)) for k, v in rows)
    return (
        '<article class="finding" data-severity="%s" data-finding-key="%s">'
        '<div class="finding-head"><span class="badge %s">%s</span><h3 class="finding-title">%s</h3></div>'
        '%s<dl class="finding-grid">%s</dl></article>'
        % (esc(sev), esc(f["finding_key"]), cls, esc(sev), esc(f["title"]),
           _html_path_chip(f["path"], f["path_display"], labels), dl)
    )


def _html_low_item(f: Dict[str, Any], labels: Dict[str, str]) -> str:
    return (
        '<li class="low-item" data-severity="LOW" data-finding-key="%s">'
        '<div class="finding-head"><span class="badge badge-low">LOW</span><strong class="low-title">%s</strong></div>'
        '%s<p class="low-meta">%s: %s | %s: %s | %s: %s | %s: %s</p>'
        '<p class="low-text">%s: %s — %s</p></li>'
        % (esc(f["finding_key"]), esc(f["title"]),
           _html_path_chip(f["path"], f["path_display"], labels),
           esc(labels["f_category"]), esc(f["category"]), esc(labels["f_code"]), esc(f["code"]),
           esc(labels["f_timestamp"]), esc(f["time"] or labels["not_applicable"]),
           esc(labels["f_disposition"]), esc(f["disposition_label"]),
           esc(labels["evidence"]), esc(f["evidence"]), esc(f["assessment"]))
    )


def _fit_html(budget: int, fixed: str, items: List[Any], render_item: Any,
              omission_template: str, total_for_omission: int) -> str:
    max_note = omission_template.format(shown=total_for_omission, total=total_for_omission) if OMIT_MARK in fixed else ""
    expanded = fixed.replace("@@ITEMS@@", "").replace(OMIT_MARK, max_note)
    room = budget - len(expanded.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report section fixed shell exceeds its byte budget")
    chosen: List[str] = []
    for item in items:
        frag = render_item(item)
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        chosen.append(frag)
        room -= size
    omitted = total_for_omission - len(chosen)
    note = "" if omitted <= 0 else omission_template.format(shown=len(chosen), total=total_for_omission)
    return fixed.replace("@@ITEMS@@", "".join(chosen)).replace(OMIT_MARK, note)


def _render_section2_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    counts = view["counts"]
    total = view["findings_total"]
    all_findings = view["findings"]
    priority = [f for f in all_findings if f["severity"] in ("HIGH", "MEDIUM")]
    low = [f for f in all_findings if f["severity"] == "LOW"]
    warnings = view["warnings"]
    warn_html = "".join('<p class="note">%s</p>' % esc(w) for w in warnings)
    max_note = L["f_filter_note"].format(rendered=total, total=total)
    empty_note = L["empty_no_findings"] if total == 0 else L["f_no_match"]
    fixed = (
        '<section id="section-2-findings" class="section">'
        '<h2>%s</h2>'
        '<div class="toolbar">'
        '<div class="pills" role="group" aria-label="%s">'
        '<button class="pill" type="button" data-severity="ALL" aria-pressed="true">%s (%d)</button>'
        '<button class="pill" type="button" data-severity="HIGH" aria-pressed="false">HIGH (%d)</button>'
        '<button class="pill" type="button" data-severity="MEDIUM" aria-pressed="false">MEDIUM (%d)</button>'
        '<button class="pill" type="button" data-severity="LOW" aria-pressed="false">LOW (%d)</button>'
        '</div>'
        '<input id="finding-search" class="search" type="search" aria-label="%s" placeholder="%s">'
        '</div>'
        '<div id="triage-warnings" class="notes">%s</div>'
        '<div id="priority-findings" class="finding-list">%s</div>'
        '<details id="low-details"@@LOWATTR@@><summary>%s</summary><ul class="low-list">%s</ul></details>'
        '<p id="finding-empty" class="empty-note"%s>%s</p>'
        '<p id="finding-truncation" class="truncation-note">%s</p>'
        '</section>'
    ) % (
        esc(L["section_2"]), esc(L["f_all"]),
        esc(L["f_all"]), total,
        counts["HIGH"], counts["MEDIUM"], counts["LOW"],
        esc(L["search_placeholder"]), esc(L["search_placeholder"]),
        warn_html,
        OMIT_MARK,
        esc(L["f_low_summary"].format(n=counts["LOW"])),
        OMIT_MARK,
        ' hidden' if total > 0 else '',
        esc(empty_note),
        OMIT_MARK,
    )
    parts = fixed.split(OMIT_MARK)
    if len(parts) != 4:
        raise ReportError(1, "internal section-2 skeleton marker mismatch")
    head, mid, low_mid, tail = parts
    if total > 0 and not priority:
        mid = '<p class="note">%s</p>' % esc(L["empty_no_priority"]) + mid
    mid_reserved = mid.replace("@@LOWATTR@@", " hidden")
    used = len((head + max_note + mid_reserved + low_mid + tail).encode("utf-8"))
    room = budget - used
    if room < 0:
        raise ReportError(5, "report section 2 fixed shell exceeds its byte budget")
    prio_html: List[str] = []
    for f in priority:
        frag = _html_finding_card(f, L)
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        prio_html.append(frag)
        room -= size
    rendered = len(prio_html)
    low_html: List[str] = []
    if rendered == len(priority):
        for f in low:
            frag = _html_low_item(f, L)
            size = len(frag.encode("utf-8"))
            if size > room:
                break
            low_html.append(frag)
            room -= size
        rendered += len(low_html)
    omitted = total - rendered
    note = "" if omitted <= 0 else L["f_filter_note"].format(rendered=rendered, total=total)
    if len(note.encode("utf-8")) > len(max_note.encode("utf-8")):
        raise ReportError(5, "report section 2 truncation note exceeded its reserve")
    mid_final = mid.replace("@@LOWATTR@@", "" if low_html else " hidden")
    out = head + "".join(prio_html) + mid_final + "".join(low_html) + low_mid + note + tail
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 2 exceeds its byte budget")
    return out


def _render_skills_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    s = view["skills"]
    meta_lines = []
    if s["mode"]:
        meta_lines.append("<p class=\"note\"><strong>%s:</strong> %s</p>" % (esc(L["skills_mode"]), esc(s["mode"])))
    for note in s["coverage_notes"]:
        meta_lines.append('<p class="note">%s</p>' % esc(note))
    if s["errors"]:
        meta_lines.append("<p class=\"note\"><strong>%s:</strong> %s</p>" % (
            esc(L["skills_errors"]), esc("; ".join(s["errors"]))))
    if not s["repos_present"]:
        meta_lines.append('<p class="note">%s</p>' % esc(L["skills_skipped"]))
    if not s["items"]:
        meta_lines.append('<p class="note">%s</p>' % esc(L["skills_empty"]))
        return ('<section id="section-5-skills" class="section"><h2>%s</h2>%s</section>'
                % (esc(L["section_5"]), "".join(meta_lines)))
    head = (
        '<section id="section-5-skills" class="section"><h2>%s</h2>%s'
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["section_5"]), "".join(meta_lines), esc(L["skills_name"]), esc(L["skills_path"]),
           esc(L["skills_repo"]), esc(L["skills_trust"]), esc(L["skills_verdict"]))
    )
    tail = '</tbody></table></div><p class="truncation-note">%s</p></section>' % OMIT_MARK

    def render_row(skill: Dict[str, Any]) -> str:
        trust_bits = []
        if skill["stars"] is not None:
            trust_bits.append(L["skills_stars"].format(n=int(skill["stars"])))
        if skill["trust"]:
            trust_bits.append(skill["trust"])
        if skill["repo_status"]:
            trust_bits.append(skill["repo_status"])
        trust_text = ", ".join(trust_bits) if trust_bits else L["not_applicable"]
        verdict_bits = [L["skills_flagged"] if skill["flagged"] else L["skills_clean"]]
        verdict_bits.append(L["skills_signals"].format(
            findings=skill["findings_count"], scripts=skill["scripts"], binaries=skill["binaries"]))
        if skill["finding_codes"]:
            verdict_bits.append(", ".join(skill["finding_codes"][:12]))
        if skill["truncated"]:
            verdict_bits.append(L["skills_truncated"])
        return (
            "<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (esc(skill["name"]), esc(skill["path_display"]), esc(skill["repo_text"]),
               esc(trust_text), esc(" — ".join(verdict_bits)))
        )

    fixed = head + "@@ITEMS@@" + tail
    out = _fit_html(budget, fixed, s["items"], render_row, L["truncated_showing"], s["total"])
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 5 exceeds its byte budget")
    return out


def _pkg_metric_rows(pkg: Dict[str, Any], labels: Dict[str, str]) -> List[Tuple[str, str]]:
    st = pkg["stats"]
    osh = pkg["os_health"]
    distro_bits = " ".join(x for x in (osh["distro"], osh["version_id"]) if x)
    lifecycle = distro_bits or labels["unknown"]
    if osh["eol_status"]:
        lifecycle += " · %s" % osh["eol_status"]
    if osh["eol_date"]:
        lifecycle += " · EOL %s" % osh["eol_date"]
    reboot = labels["yes"] if osh["reboot_required"] else labels["no"]
    if osh["reboot_required"] and osh["reboot_reason"]:
        reboot = "%s — %s" % (reboot, osh["reboot_reason"])
    cache = "%dd" % osh["pkg_cache_age_days"] if osh["pkg_cache_age_days"] is not None else labels["not_applicable"]
    rows = [
        (labels["pkg_mode"], pkg["mode"] or labels["unknown"]),
        (labels["pkg_installed"], str(st["total_installed"])),
        (labels["pkg_vulns"], str(st["total_vulns"])),
        (labels["pkg_outdated"], str(st["total_outdated"])),
        (labels["pkg_deprecated"], str(st["total_deprecated"])),
        (labels["pkg_disabled"], str(st["total_disabled"])),
        (labels["pkg_osv_truncated"], str(st["osv_detail_truncated"])),
        (labels["pkg_distro_lifecycle"], lifecycle),
        (labels["pkg_kernel_reboot"], reboot),
        (labels["pkg_pending_os_security"], str(st["total_os_security_updates"])),
        (labels["pkg_cache_age"], cache),
        (labels["pkg_esm_active"], labels["yes"] if osh["esm_active"] else labels["no"]),
    ]
    return [(_cap(k, 200), _cap(v, 300)) for k, v in rows]


def _render_packages_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    pkg = view["packages"]
    if pkg is None:
        out = ('<section id="section-4-packages" class="section"><h2>%s</h2>'
               '<p class="note">%s</p></section>' % (esc(L["section_4"]), esc(L["pkg_skipped"])))
        if len(out.encode("utf-8")) > budget:
            raise ReportError(5, "report section 4 fixed shell exceeds its byte budget")
        return out
    metric_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(k), esc(v))
        for k, v in _pkg_metric_rows(pkg, L))
    eco_rows = "".join(
        "<tr><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>"
        % (esc(e["ecosystem"]), e["installed"], e["outdated"], e["vulns"], e["deprecated"],
           e["disabled"], e["truncated"])
        for e in pkg["ecosystems"])
    head_bits = [
        '<section id="section-4-packages" class="section"><h2>%s</h2>' % esc(L["section_4"]),
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
        % (esc(L["pkg_metric"]), esc(L["pkg_value"]), metric_rows),
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>%s</tbody></table></div>'
        % (esc(L["pkg_ecosystem"]), esc(L["pkg_ecosystem"]), esc(L["pkg_installed"]), esc(L["pkg_outdated"]),
           esc(L["pkg_vulns"]), esc(L["pkg_deprecated"]), esc(L["pkg_disabled"]), esc(L["pkg_truncated"]),
           eco_rows + (
               '<tr><td colspan="7">%s</td></tr>' % esc(L["truncated_showing"].format(
                   shown=len(pkg["ecosystems"]), total=pkg["ecosystems_total"]))
               if pkg["ecosystems_total"] > len(pkg["ecosystems"]) else "")),
    ]
    notes_bits = []
    for note in pkg["coverage_notes"]:
        notes_bits.append('<p class="note"><strong>%s:</strong> %s</p>' % (esc(L["pkg_coverage"]), esc(note)))
    if pkg["errors"]:
        notes_bits.append('<p class="note"><strong>%s:</strong> %s</p>' % (
            esc(L["pkg_errors"]), esc("; ".join(pkg["errors"]))))
    notes_bits.append('<p class="note">%s</p>' % esc(L["pkg_verdict_isolation_caveat"]))
    if not pkg["ecosystems"] and not pkg["updates"]:
        notes_bits.append('<p class="note">%s</p>' % esc(L["pkg_empty"]))
    upd_head = (
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["pkg_updates"]), esc(L["pkg_ecosystem"]), esc(L["pkg_name"]), esc(L["pkg_version"]),
           esc(L["pkg_latest"]), esc(L["pkg_source"]), esc(L["pkg_security"]))
    )
    updates_total = pkg["updates_total"]
    tail = "</tbody></table></div>" + "".join(notes_bits) + "</section>"

    max_note_row = '<tr><td colspan="6">%s</td></tr>' % L["truncated_showing"].format(shown=updates_total, total=updates_total)
    fixed_max = "".join(head_bits) + upd_head + max_note_row + tail
    room = budget - len(fixed_max.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report section 4 fixed shell exceeds its byte budget")

    update_rows: List[str] = []
    for item in pkg["updates"]:
        frag = "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(item["ecosystem"]), esc(item["name"]), esc(item["version"]),
            esc(item["latest_version"]), esc(item["source"]), esc(item["security_text"]))
        size = len(frag.encode("utf-8"))
        if size > room:
            break
        update_rows.append(frag)
        room -= size
    updates_note = "" if len(update_rows) >= updates_total else L["truncated_showing"].format(
        shown=len(update_rows), total=updates_total)
    out = (
        "".join(head_bits) + upd_head + "".join(update_rows)
        + (('<tr><td colspan="6">%s</td></tr>' % esc(updates_note)) if updates_note else "")
        + tail
    )
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 4 exceeds its byte budget")
    return out


def _render_timeline_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    tl = view["timeline"]
    st = tl["stats"]
    summary_rows = [
        (L["tl_suspected"], view["suspected_time"]),
        (L["cov_since_days"], str(tl["since_days"])),
        (L["tl_recent_items"], str(tl["recent_total"])),
        (L["tl_timelines"], str(tl["anchors_total"])),
        (L["cov_systemd_cron"], "%d / %d" % (st["systemd_units"], st["cron_files"])),
        (L["cov_listeners_containers"], "%d / %d" % (st["listeners"], st["containers"])),
        (L["cov_processes"], "%d (%d)" % (st["processes_inspected"], st["processes_unreadable_exe"])),
        (L["cov_staging_webroot"], "%d%s / %d" % (
            st["staging_files_checked"], "+" if st["staging_truncated"] else "", st["webroot_files_checked"])),
        (L["cov_kernel_modules"], str(st["kernel_modules"])),
    ]
    summary_html = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(k), esc(v)) for k, v in summary_rows)
    head = (
        '<section id="section-3-timeline" class="section"><h2>%s</h2>'
        '<h3>%s</h3><div class="table-wrap"><table><tbody>%s</tbody></table></div>'
        % (esc(L["section_3"]), esc(L["tl_summary_header"]), summary_html)
    )
    recent = tl["recent"]
    anchors = tl["anchors"]
    recent_total = tl["recent_total"]
    anchors_total = tl["anchors_total"]
    footer_parts: List[str] = []
    if not recent:
        footer_parts.append('<p class="note">%s</p>' % esc(L["tl_no_recent"]))
    if not anchors:
        footer_parts.append('<p class="note">%s</p>' % esc(L["tl_no_timeline"]))
    footer = "".join(footer_parts) + "</section>"

    recent_head = (
        '<h3>%s</h3><div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["tl_recent"]), esc(L["tl_time"]), esc(L["tl_kind"]), esc(L["tl_path"]))
    ) if recent else ""
    recent_note_max = ('<tr><td colspan="3">%s</td></tr>' % L["truncated_showing"].format(
        shown=recent_total, total=recent_total)) if recent else ""
    anchor_note_max = ('<p class="truncation-note">%s</p>' % L["truncated_showing"].format(
        shown=anchors_total, total=anchors_total)) if anchors else ""
    base = head + (recent_head + "</tbody></table></div>" if recent else "") + footer
    room = budget - len(base.encode("utf-8")) - len(recent_note_max.encode("utf-8")) - len(anchor_note_max.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report section 3 fixed shell exceeds its byte budget")

    chunks: List[str] = [head]
    if recent:
        chunks.append(recent_head)
        shown = 0
        for r in recent:
            frag = "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(r["time"] or L["not_applicable"]), esc(r["kind"]), esc(r["path_display"]))
            size = len(frag.encode("utf-8"))
            if size > room:
                break
            chunks.append(frag)
            room -= size
            shown += 1
        if shown < recent_total:
            note = L["truncated_showing"].format(shown=shown, total=recent_total)
            if len(note.encode("utf-8")) > len(recent_note_max.encode("utf-8")) + 4:
                raise ReportError(5, "report section 3 recent truncation note exceeded its reserve")
            chunks.append('<tr><td colspan="3">%s</td></tr>' % esc(note))
        chunks.append("</tbody></table></div>")

    shown_anchors = 0
    anchors_exhausted = False
    for anchor in anchors:
        if anchors_exhausted:
            break
        err_html = '<p class="note">%s</p>' % esc(L["tl_error"].format(error=anchor["error"])) if anchor["error"] else ""
        ev_shown = 0
        summary_text = L["tl_timeline"].format(window=anchor["window_min"], center=anchor["center"])
        opener = '<details class="timeline-anchor"><summary>%s</summary>%s' % (esc(summary_text), err_html)
        opener += (
            '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
            % (esc(L["tl_time"]), esc(L["tl_kind"]), esc(L["tl_path"]))
        ) if anchor["events"] else ""
        closed_empty = '</details>'
        close_table = '</tbody></table></div></details>'
        full_note = L["truncated_showing"].format(shown=anchor["events_total"], total=anchor["events_total"])
        reserve_note_row = ('<tr><td colspan="3">%s</td></tr>' % full_note) if anchor["events"] else ""
        # Reserve the worst-case per-anchor truncation row and closing wrapper up front.
        min_block_reserved = opener + reserve_note_row + (close_table if anchor["events"] else closed_empty)
        if len(min_block_reserved.encode("utf-8")) > room:
            anchors_exhausted = True
            break
        chunks.append(opener)
        room -= len(opener.encode("utf-8"))
        ev_total = anchor["events_total"]
        tail_reserve = len((reserve_note_row + close_table).encode("utf-8")) if anchor["events"] else len(closed_empty.encode("utf-8"))
        for ev in anchor["events"]:
            frag = "<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(ev["time"] or L["not_applicable"]), esc(ev["kind"]), esc(ev["path_display"]))
            size = len(frag.encode("utf-8"))
            if size + tail_reserve > room:
                break
            chunks.append(frag)
            room -= size
            ev_shown += 1
        if anchor["events"] and ev_shown < ev_total:
            note = L["truncated_showing"].format(shown=ev_shown, total=ev_total)
            note_row = '<tr><td colspan="3">%s</td></tr>' % esc(note)
            chunks.append(note_row)
            room -= len(note_row.encode("utf-8"))
            chunks.append(close_table)
            room -= len(close_table.encode("utf-8"))
            shown_anchors += 1
            anchors_exhausted = True
            break
        if anchor["events"]:
            chunks.append(close_table)
            room -= len(close_table.encode("utf-8"))
        else:
            chunks.append(closed_empty)
            room -= len(closed_empty.encode("utf-8"))
        shown_anchors += 1

    if anchors and shown_anchors < anchors_total:
        note = L["truncated_showing"].format(shown=shown_anchors, total=anchors_total)
        chunks.append('<p class="truncation-note">%s</p>' % esc(note))
    chunks.append(footer)
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 3 exceeds its byte budget")
    return out


def _render_next_steps_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    head = ('<section id="section-6-next-steps" class="section"><h2>%s</h2>'
            '<p class="note readonly-boundary">%s</p>' % (esc(L["section_6"]), esc(L["read_only_boundary"])))
    steps = view["next_steps"]
    step_parts: List[Dict[str, Any]] = []
    base_bits = [head]
    reserve = 0
    for step in steps:
        items = step["items"]
        title_html = "<h3>%s</h3>" % esc(step["title"])
        if items:
            base_bits.append(title_html + '<ul></ul>')
            max_note = '<p class="truncation-note">%s</p>' % esc(
                L["truncated_showing"].format(shown=len(items), total=len(items)))
            reserve += len(max_note.encode("utf-8"))
            step_parts.append({"title": title_html, "items": items, "empty": False})
        else:
            base_bits.append(title_html + '<p class="note">%s</p>' % esc(L["none"]))
            step_parts.append({"title": title_html, "items": [], "empty": True})
    base_bits.append("</section>")
    room = budget - len("".join(base_bits).encode("utf-8")) - reserve
    if room < 0:
        raise ReportError(5, "report section 6 fixed shell exceeds its byte budget")
    chunks: List[str] = [head]
    exhausted = False
    for part in step_parts:
        if part["empty"]:
            chunks.append(part["title"] + '<p class="note">%s</p>' % esc(L["none"]))
            continue
        items = part["items"]
        chunks.append(part["title"] + "<ul>")
        shown = 0
        for item in items:
            if exhausted:
                break
            frag = "<li>%s</li>" % esc(item)
            size = len(frag.encode("utf-8"))
            if size > room:
                exhausted = True
                break
            chunks.append(frag)
            room -= size
            shown += 1
        chunks.append("</ul>")
        if shown < len(items):
            chunks.append('<p class="truncation-note">%s</p>' % esc(
                L["truncated_showing"].format(shown=shown, total=len(items))))
    chunks.append("</section>")
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 6 exceeds its byte budget")
    return out


def _render_incident_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    out = (
        '<section id="section-7-incident-response" class="section conditional">'
        '<h2>%s</h2>'
        '<p class="note"><strong>%s</strong></p><p>%s</p>'
        '<ol>'
        '<li><strong>%s</strong> — %s</li>'
        '<li><strong>%s</strong> — %s</li>'
        '<li><strong>%s</strong><ul><li>%s</li><li>%s</li><li>%s</li></ul></li>'
        '<li><strong>%s</strong> — %s</li>'
        '</ol></section>'
        % (esc(L["section_7"]), esc(L["ir_caution"]), esc(L["ir_intro"]),
           esc(L["ir_step1_title"]), esc(L["ir_step1_body"]),
           esc(L["ir_step2_title"]), esc(L["ir_step2_body"]),
           esc(L["ir_step3_title"]), esc(L["ir_step3_sub1"]), esc(L["ir_step3_sub2"]), esc(L["ir_step3_sub3"]),
           esc(L["ir_step4_title"]), esc(L["ir_step4_body"]))
    )
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report section 7 exceeds its byte budget")
    return out


def _render_diff_html(view: Dict[str, Any], budget: int) -> str:
    L = view["labels"]
    diff = view["diff"]
    if diff is None:
        return ""
    if diff.get("error"):
        out = ('<section id="baseline-diff" class="section conditional"><h2>%s</h2>'
               '<p class="note">%s</p></section>'
               % (esc(L["baseline_diff"]), esc(L["diff_error"].format(error=diff["error"]))))
        if len(out.encode("utf-8")) > budget:
            raise ReportError(5, "report baseline diff error exceeds its byte budget")
        return out
    head = ('<section id="baseline-diff" class="section conditional"><h2>%s</h2>'
            '<p class="meta">%s</p>'
            % (esc(L["baseline_diff"]),
               esc(L["diff_summary"].format(added=diff["total_added"], removed=diff["total_removed"]))))
    notes_html = "".join(
        '<p class="note"><strong>%s:</strong> %s</p>' % (esc(L["diff_notes"]), esc(n))
        for n in diff["notes"])
    if not diff["has_changes"]:
        out = head + notes_html + '<p class="note">%s</p></section>' % esc(L["diff_unchanged"])
        if len(out.encode("utf-8")) > budget:
            raise ReportError(5, "report baseline diff fixed shell exceeds its byte budget")
        return out
    table_head = (
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>'
        % (esc(L["diff_category"]), esc(L["status"]), esc(L["diff_item"]))
    )
    total_items = diff["item_total"]
    max_note_row = '<tr><td colspan="3">%s</td></tr>' % L["truncated_showing"].format(shown=total_items, total=total_items)
    base = head + notes_html + table_head + max_note_row + "</tbody></table></div></section>"
    room = budget - len(base.encode("utf-8"))
    if room < 0:
        raise ReportError(5, "report baseline diff fixed shell exceeds its byte budget")
    chunks: List[str] = [head, notes_html, table_head]
    shown = 0
    exhausted = False
    for entry in diff["entries"]:
        for direction, label_added in (("added", L["diff_added"]), ("removed", L["diff_removed"])):
            if exhausted:
                break
            for item in entry[direction]:
                frag = "<tr><td>%s</td><td>%s</td><td><code>%s</code></td></tr>" % (
                    esc(entry["label"]), esc(label_added), esc(item))
                size = len(frag.encode("utf-8"))
                if size > room:
                    exhausted = True
                    break
                chunks.append(frag)
                room -= size
                shown += 1
        if exhausted:
            break
    if shown < total_items:
        note = '<tr><td colspan="3">%s</td></tr>' % esc(
            L["truncated_showing"].format(shown=shown, total=total_items))
        chunks.append(note)
    chunks.append("</tbody></table></div></section>")
    out = "".join(chunks)
    if len(out.encode("utf-8")) > budget:
        raise ReportError(5, "report baseline diff exceeds its byte budget")
    return out


def render_html(view: Dict[str, Any]) -> str:
    L = view["labels"]
    counts = view["counts"]
    shell_head = (
        '<!DOCTYPE html>\n<html lang="%s">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="%s">\n'
        '<title>%s</title>\n<style>%s</style>\n</head>\n<body data-label-copy="%s" data-label-copied="%s" data-label-copy-failed="%s">\n'
        '<main id="security-report" class="report" data-report-schema="1">\n'
        % (esc(view["lang"]), CSP, esc(view["title"]), _CSS,
           esc(L["copy"]), esc(L["copied"]), esc(L["copy_failed"]))
    )
    shell_tail = (
        '</main>\n<span id="copy-status" class="copy-status" role="status" aria-live="polite"></span>\n'
        '<script>%s</script>\n</body>\n</html>\n' % _JS
    )
    if len((shell_head + shell_tail).encode("utf-8")) > 32 * 1024:
        raise ReportError(5, "report shell exceeds its byte budget")

    verdict_cls = "verdict-" + view["verdict_key"]
    header_html = (
        '<header id="report-header" class="report-header">'
        '<div class="title-block"><h1 class="title">%s</h1><p class="meta mono">%s</p></div>'
        '<div class="verdict-block">'
        '<span class="badge verdict %s">%s</span>'
        '<span class="badge severity-summary mono">HIGH: %d | MEDIUM: %d | LOW: %d</span>'
        '<span class="badge confidence">%s: %s</span>'
        '<p class="verdict-summary">%s</p><p class="confidence-reason">%s</p>'
        '</div></header>'
        % (esc(view["title"]), esc(_meta_line(view)), verdict_cls, esc(view["verdict"]),
           counts["HIGH"], counts["MEDIUM"], counts["LOW"],
           esc(L["confidence"]), esc(view["confidence_label"]), esc(view["summary"]), esc(view["reason"]))
    )

    pkg = view["packages"]
    if pkg is not None:
        pkg_kpi_value = "%d / %d" % (
            pkg["stats"]["total_vulns"], pkg["stats"]["total_os_security_updates"])
        pkg_kpi_sub = L["kpi_pkg_sub"].format(
            installed=pkg["stats"]["total_installed"], mode=pkg["mode"] or L["unknown"])
    else:
        pkg_kpi_value = L["not_applicable"]
        pkg_kpi_sub = L["cov_not_run"]
    tl_stats = view["timeline"]["stats"]
    kpi_html = (
        '<section id="kpis" class="kpi-grid" aria-label="%s">'
        '<div class="kpi kpi-high"><div class="kpi-label">HIGH</div><div class="kpi-value">%d</div>'
        '<div class="kpi-sub">%s</div></div>'
        '<div class="kpi kpi-medium"><div class="kpi-label">MEDIUM</div><div class="kpi-value">%d</div>'
        '<div class="kpi-sub">%s</div></div>'
        '<div class="kpi kpi-low"><div class="kpi-label">LOW</div><div class="kpi-value">%d</div>'
        '<div class="kpi-sub">%s</div></div>'
        '<div class="kpi kpi-packages"><div class="kpi-label">%s</div><div class="kpi-value">%s</div>'
        '<div class="kpi-sub">%s</div></div>'
        '<div class="kpi kpi-credentials"><div class="kpi-label">%s</div><div class="kpi-value">0</div>'
        '<div class="kpi-sub">%s</div></div>'
        '<div class="kpi kpi-runtime"><div class="kpi-label">%s</div><div class="kpi-value">%s</div>'
        '<div class="kpi-sub">%s</div></div>'
        '</section>'
        % (
            esc(L["kpis"]),
            counts["HIGH"], esc(L["kpi_high_sub_zero"] if counts["HIGH"] == 0 else L["kpi_high_sub_nonzero"]),
            counts["MEDIUM"], esc(L["kpi_medium_sub"]),
            counts["LOW"], esc(L["kpi_low_sub"]),
            esc(L["kpi_vulns_updates"]), esc(pkg_kpi_value), esc(pkg_kpi_sub),
            esc(L["secrets_opened"]), esc(L["kpi_secrets_sub"]),
            esc(L["kpi_runtime"]), esc(view["meta"]["duration_text"]),
            esc(L["kpi_runtime_sub"].format(
                procs=tl_stats["processes_inspected"], listeners=tl_stats["listeners"],
                containers=tl_stats["containers"])),
        )
    )
    cov_html = '<section id="coverage" class="coverage-strip"><div class="coverage-grid">' + "".join(
        '<div class="coverage-item"><span class="coverage-label">%s</span><span class="coverage-value">%s</span></div>'
        % (esc(item["label"]), esc(item["value"])) for item in view["coverage_items"]
    ) + '</div></section>'
    s1_rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        esc(r["control"]), esc(r["status"]), esc(r["assessment"])) for r in view["baseline_rows"])
    s1_html = (
        '<section id="section-1-baseline" class="section"><h2>%s</h2>'
        '<div class="table-wrap"><table><thead><tr><th>%s</th><th>%s</th><th>%s</th></tr></thead>'
        '<tbody>%s</tbody></table></div></section>'
        % (esc(L["section_1"]), esc(L["control"]), esc(L["status"]), esc(L["assessment"]), s1_rows)
    )
    top_block = header_html + kpi_html + cov_html
    if len((top_block + s1_html).encode("utf-8")) > 44 * 1024:
        raise ReportError(5, "report header/kpi/coverage/baseline block exceeds its byte budget")

    diff_html = _render_diff_html(view, 36 * 1024)
    s2_html = _render_section2_html(view, 168 * 1024)
    s3_html = _render_timeline_html(view, 52 * 1024)
    s4_html = _render_packages_html(view, 44 * 1024)
    s5_html = _render_skills_html(view, 48 * 1024)
    s6_html = _render_next_steps_html(view, 24 * 1024)
    s7_html = _render_incident_html(view, 16 * 1024) if view["verdict_key"] == "compromised" else ""

    doc = (
        shell_head + header_html + kpi_html + cov_html + diff_html + s1_html
        + s2_html + s3_html + s4_html + s5_html + s6_html + s7_html + shell_tail
    )
    doc = scan.redact_known(doc)
    if not doc.endswith("\n"):
        doc += "\n"
    if len(doc.encode("utf-8")) > HTML_MAX_BYTES:
        raise ReportError(5, "rendered HTML exceeds the 500 KiB byte limit")
    return doc


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------
def _single_line(value: Any) -> str:
    s = "" if value is None else str(value)
    s = s.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    for ch in ("\u2028", "\u2029", "\u0085"):
        s = s.replace(ch, " ")
    s = re.sub(r"\s+", " ", s).strip()
    return s


def md_text(value: Any) -> str:
    """Single-line Markdown-safe text; can never start a heading/list/alert block."""
    s = _single_line(value)
    s = s.replace("\\", "\\\\")
    for ch in ("`", "*", "_", "[", "]", "<", ">", "|", "#", "~"):
        s = s.replace(ch, "\\" + ch)
    if s[:1] in ("-", "+", "="):
        s = "\\" + s
    return s


def md_code(value: Any, *, table: bool = False) -> str:
    s = _single_line(value)
    longest = 0
    run = 0
    for ch in s:
        if ch == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * (longest + 1)
    if table:
        s = s.replace("|", "\\|")
    if s.startswith("`") or s.endswith("`"):
        s = " " + s + " "
    return fence + s + fence


def _md_alert(marker: str, lines: List[str]) -> str:
    body = "".join("> %s\n" % line for line in lines)
    return "> [!%s]\n%s" % (marker, body)


def _md_diff_section(diff: Dict[str, Any], L: Dict[str, str], out: List[str]) -> None:
    out.append("## %s" % md_text(L["baseline_diff"]))
    out.append("")
    if diff.get("error"):
        out.append(md_text(L["diff_error"].format(error=diff["error"])))
        out.append("")
        return
    out.append(md_text(L["diff_summary"].format(added=diff["total_added"], removed=diff["total_removed"])))
    out.append("")
    for note in diff["notes"]:
        out.append("- **%s:** %s" % (md_text(L["diff_notes"]), md_text(note)))
    if diff["notes"]:
        out.append("")
    if not diff["has_changes"]:
        out.append(md_text(L["diff_unchanged"]))
        out.append("")
        return
    out.append("| %s | %s | %s |" % (md_text(L["diff_category"]), md_text(L["status"]), md_text(L["diff_item"])))
    out.append("| :--- | :--- | :--- |")
    for entry in diff["entries"]:
        for direction, label_added in (("added", L["diff_added"]), ("removed", L["diff_removed"])):
            for item in entry[direction]:
                out.append("| %s | %s | %s |" % (
                    md_text(entry["label"]), md_text(label_added), md_code(item, table=True)))
    out.append("")
    if diff["item_total"] > sum(len(e["added"]) + len(e["removed"]) for e in diff["entries"]):
        shown = sum(len(e["added"]) + len(e["removed"]) for e in diff["entries"])
        out.append(md_text(L["truncated_showing"].format(shown=shown, total=diff["item_total"])))
        out.append("")


def render_markdown(view: Dict[str, Any]) -> str:
    L = view["labels"]
    counts = view["counts"]
    out: List[str] = []
    out.append("# %s\n" % md_text(view["title"]))
    out.append("")
    marker = "NOTE" if view["verdict_key"] == "clean" else "WARNING" if view["verdict_key"] == "review" else "CAUTION"
    out.append(_md_alert(marker, [
        "**%s: %s** | **%s: %s**" % (
            md_text(L["verdict_label"]), md_text(view["verdict"]),
            md_text(L["confidence"]), md_text(view["confidence_label"])),
        "%s %s | **HIGH: %d | MEDIUM: %d | LOW: %d** | **%s: 0**" % (
            md_text(view["summary"]), md_text(view["reason"]),
            counts["HIGH"], counts["MEDIUM"], counts["LOW"], md_text(L["secrets_opened"])),
    ]))
    out.append("")
    m = view["meta"]
    out.append("- **%s:** v%s | %s %s | %s %s" % (
        md_text(L["meta_scanner"]), md_text(m["version"]),
        md_text(L["meta_scan_time"]), md_text(m["scan_time"]),
        md_text(L["meta_duration"]), md_text(m["duration_text"])))
    out.append("- **%s:** %s (%s %s, %s) | **%s:** %s | **%s:** %s | **%s:** %s (%s: %s) | **%s:** %s" % (
        md_text(L["meta_os"]), md_text(m["distro"]), md_text(L["meta_kernel"]),
        md_text(m["kernel"]), md_text(m["arch"]),
        md_text(L["meta_virt"]), md_text(m["virtualization"]),
        md_text(L["meta_container"]), md_text(m["container_type"]),
        md_text(L["meta_user"]), md_text(m["user"]), md_text(L["meta_root"]), md_text(m["root_label"]),
        md_text(L["meta_privacy"]), md_text(m["privacy_label"])))
    out.append("")
    out.append("## %s" % md_text(L["coverage"]))
    out.append("")
    for item in view["coverage_items"]:
        out.append("- **%s:** %s" % (md_text(item["label"]), md_text(item["value"])))
    out.append("")

    if view["diff"] is not None:
        _md_diff_section(view["diff"], L, out)

    out.append("## %s" % md_text(L["section_1"]))
    out.append("")
    out.append("| %s | %s | %s |" % (md_text(L["control"]), md_text(L["status"]), md_text(L["assessment"])))
    out.append("| :--- | :--- | :--- |")
    for r in view["baseline_rows"]:
        out.append("| %s | %s | %s |" % (md_text(r["control"]), md_text(r["status"]), md_text(r["assessment"])))
    out.append("")

    out.append("## %s" % md_text(L["section_2"]))
    out.append("")
    out.append("**HIGH: %d | MEDIUM: %d | LOW: %d**" % (counts["HIGH"], counts["MEDIUM"], counts["LOW"]))
    out.append("")
    for w in view["warnings"]:
        out.append("- %s" % md_text(w))
    if view["warnings"]:
        out.append("")
    priority = [f for f in view["findings"] if f["severity"] in ("HIGH", "MEDIUM")]
    low = [f for f in view["findings"] if f["severity"] == "LOW"]
    out.append("### %s" % md_text(L["priority_findings"]))
    out.append("")
    if priority:
        for f in priority:
            title = md_text(f["title"])
            path_bit = (" — %s" % md_code(f["path"])) if f["path"] else ""
            out.append("- **[%s] %s**%s" % (f["severity"], title, path_bit))
            out.append("  - **%s:** %s" % (md_text(L["f_category"]), md_text(f["category"])))
            out.append("  - **%s:** %s" % (md_text(L["f_code"]), md_text(f["code"])))
            out.append("  - **%s:** %s" % (md_text(L["f_timestamp"]), md_text(f["time"] or L["not_applicable"])))
            out.append("  - **%s:** %s" % (md_text(L["evidence"]), md_text(f["evidence"])))
            out.append("  - **%s:** %s" % (md_text(L["f_disposition"]), md_text(f["disposition_label"])))
            out.append("  - **%s:** %s" % (md_text(L["triage_assessment"]), md_text(f["assessment"])))
            if f["recommended_action"]:
                out.append("  - **%s:** %s" % (md_text(L["recommended_action"]), md_text(f["recommended_action"])))
    elif not view["findings"]:
        out.append(md_text(L["empty_no_findings"]))
    else:
        out.append(md_text(L["empty_no_priority"]))
    out.append("")
    out.append("### %s" % md_text(L["low_findings"]))
    out.append("")
    if low:
        for f in low:
            path_bit = (" — %s" % md_code(f["path"])) if f["path"] else ""
            out.append("- **[LOW] %s**%s — %s (%s: %s; %s: %s; %s: %s)" % (
                md_text(f["title"]), path_bit, md_text(f["assessment"]),
                md_text(L["f_category"]), md_text(f["category"]), md_text(L["f_code"]), md_text(f["code"]),
                md_text(L["evidence"]), md_text(f["evidence"])))
    else:
        out.append(md_text(L["none"]))
    if view["findings_total"] > len(view["findings"]):
        out.append("")
        out.append(md_text(L["truncated_showing"].format(shown=len(view["findings"]), total=view["findings_total"])))
    out.append("")

    tl = view["timeline"]
    st = tl["stats"]
    out.append("## %s" % md_text(L["section_3"]))
    out.append("")
    out.append("| %s | %s |" % (md_text(L["tl_summary_header"]), ""))
    out.append("| :--- | :--- |")
    summary_rows = [
        (L["tl_suspected"], view["suspected_time"]),
        (L["cov_since_days"], str(tl["since_days"])),
        (L["tl_recent_items"], str(tl["recent_total"])),
        (L["tl_timelines"], str(tl["anchors_total"])),
        (L["cov_systemd_cron"], "%d / %d" % (st["systemd_units"], st["cron_files"])),
        (L["cov_listeners_containers"], "%d / %d" % (st["listeners"], st["containers"])),
        (L["cov_processes"], "%d (%d)" % (st["processes_inspected"], st["processes_unreadable_exe"])),
        (L["cov_staging_webroot"], "%d%s / %d" % (
            st["staging_files_checked"], "+" if st["staging_truncated"] else "", st["webroot_files_checked"])),
        (L["cov_kernel_modules"], str(st["kernel_modules"])),
    ]
    for k, v in summary_rows:
        out.append("| %s | %s |" % (md_text(k), md_text(v)))
    out.append("")
    if tl["recent"]:
        out.append("### %s" % md_text(L["tl_recent"]))
        out.append("")
        out.append("| %s | %s | %s |" % (md_text(L["tl_time"]), md_text(L["tl_kind"]), md_text(L["tl_path"])))
        out.append("| :--- | :--- | :--- |")
        for r in tl["recent"]:
            out.append("| %s | %s | %s |" % (
                md_text(r["time"] or L["not_applicable"]), md_text(r["kind"]),
                md_code(r["path_display"], table=True)))
        out.append("")
        if tl["recent_total"] > len(tl["recent"]):
            out.append(md_text(L["truncated_showing"].format(shown=len(tl["recent"]), total=tl["recent_total"])))
            out.append("")
    else:
        out.append(md_text(L["tl_no_recent"]))
        out.append("")
    if tl["anchors"]:
        for anchor in tl["anchors"]:
            out.append("### %s" % md_text(L["tl_timeline"].format(
                window=anchor["window_min"], center=anchor["center"])))
            out.append("")
            out.append("- **%s:** %s" % (md_text(L["tl_center"]), md_text(anchor["center"])))
            out.append("- **%s:** %s" % (md_text(L["tl_window"]), md_text(anchor["window_min"])))
            if anchor["error"]:
                out.append("- %s" % md_text(L["tl_error"].format(error=anchor["error"])))
            if anchor["events"]:
                out.append("")
                out.append("| %s | %s | %s |" % (md_text(L["tl_time"]), md_text(L["tl_kind"]), md_text(L["tl_path"])))
                out.append("| :--- | :--- | :--- |")
                for ev in anchor["events"]:
                    out.append("| %s | %s | %s |" % (
                        md_text(ev["time"] or L["not_applicable"]), md_text(ev["kind"]),
                        md_code(ev["path_display"], table=True)))
                if anchor["events_total"] > len(anchor["events"]):
                    out.append("")
                    out.append(md_text(L["truncated_showing"].format(
                        shown=len(anchor["events"]), total=anchor["events_total"])))
            out.append("")
        if tl["anchors_total"] > len(tl["anchors"]):
            out.append(md_text(L["truncated_showing"].format(
                shown=len(tl["anchors"]), total=tl["anchors_total"])))
            out.append("")
    else:
        out.append(md_text(L["tl_no_timeline"]))
        out.append("")

    out.append("## %s" % md_text(L["section_4"]))
    out.append("")
    pkg = view["packages"]
    if pkg is None:
        out.append(md_text(L["pkg_skipped"]))
    else:
        out.append("| %s | %s |" % (md_text(L["pkg_metric"]), md_text(L["pkg_value"])))
        out.append("| :--- | :--- |")
        for k, v in _pkg_metric_rows(pkg, L):
            out.append("| %s | %s |" % (md_text(k), md_text(v)))
        out.append("")
        if pkg["ecosystems"]:
            out.append("### %s" % md_text(L["pkg_ecosystem"]))
            out.append("")
            out.append("| %s | %s | %s | %s | %s | %s | %s |" % (
                md_text(L["pkg_ecosystem"]), md_text(L["pkg_installed"]), md_text(L["pkg_outdated"]),
                md_text(L["pkg_vulns"]), md_text(L["pkg_deprecated"]), md_text(L["pkg_disabled"]),
                md_text(L["pkg_truncated"])))
            out.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
            for e in pkg["ecosystems"]:
                out.append("| %s | %d | %d | %d | %d | %d | %d |" % (
                    md_text(e["ecosystem"]), e["installed"], e["outdated"], e["vulns"],
                    e["deprecated"], e["disabled"], e["truncated"]))
            out.append("")
            if pkg["ecosystems_total"] > len(pkg["ecosystems"]):
                out.append(md_text(L["truncated_showing"].format(
                    shown=len(pkg["ecosystems"]), total=pkg["ecosystems_total"])))
                out.append("")
        if pkg["updates"]:
            out.append("### %s" % md_text(L["pkg_updates"]))
            out.append("")
            out.append("| %s | %s | %s | %s | %s | %s |" % (
                md_text(L["pkg_ecosystem"]), md_text(L["pkg_name"]), md_text(L["pkg_version"]),
                md_text(L["pkg_latest"]), md_text(L["pkg_source"]), md_text(L["pkg_security"])))
            out.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
            for u in pkg["updates"]:
                out.append("| %s | %s | %s | %s | %s | %s |" % (
                    md_text(u["ecosystem"]), md_text(u["name"]), md_text(u["version"]),
                    md_text(u["latest_version"]), md_text(u["source"]), md_text(u["security_text"])))
            out.append("")
            if pkg["updates_total"] > len(pkg["updates"]):
                out.append(md_text(L["truncated_showing"].format(
                    shown=len(pkg["updates"]), total=pkg["updates_total"])))
                out.append("")
        for note in pkg["coverage_notes"]:
            out.append("- **%s:** %s" % (md_text(L["pkg_coverage"]), md_text(note)))
        if pkg["errors"]:
            out.append("- **%s:** %s" % (md_text(L["pkg_errors"]), md_text("; ".join(pkg["errors"]))))
        if not pkg["ecosystems"] and not pkg["updates"]:
            out.append(md_text(L["pkg_empty"]))
        out.append("")
        out.append(md_text(L["pkg_verdict_isolation_caveat"]))
    out.append("")

    skills = view["skills"]
    out.append("## %s" % md_text(L["section_5"]))
    out.append("")
    if skills["mode"]:
        out.append("- **%s:** %s" % (md_text(L["skills_mode"]), md_text(skills["mode"])))
    for note in skills["coverage_notes"]:
        out.append("- %s" % md_text(note))
    if skills["errors"]:
        out.append("- **%s:** %s" % (md_text(L["skills_errors"]), md_text("; ".join(skills["errors"]))))
    if not skills["repos_present"]:
        out.append("")
        out.append(md_text(L["skills_skipped"]))
    if skills["items"]:
        out.append("")
        out.append("| %s | %s | %s | %s | %s |" % (
            md_text(L["skills_name"]), md_text(L["skills_path"]), md_text(L["skills_repo"]),
            md_text(L["skills_trust"]), md_text(L["skills_verdict"])))
        out.append("| :--- | :--- | :--- | :--- | :--- |")
        for skill in skills["items"]:
            trust_bits = []
            if skill["stars"] is not None:
                trust_bits.append(L["skills_stars"].format(n=int(skill["stars"])))
            if skill["trust"]:
                trust_bits.append(skill["trust"])
            if skill["repo_status"]:
                trust_bits.append(skill["repo_status"])
            verdict_bits = [L["skills_flagged"] if skill["flagged"] else L["skills_clean"],
                            L["skills_signals"].format(
                                findings=skill["findings_count"], scripts=skill["scripts"],
                                binaries=skill["binaries"])]
            if skill["finding_codes"]:
                verdict_bits.append(", ".join(skill["finding_codes"][:12]))
            if skill["truncated"]:
                verdict_bits.append(L["skills_truncated"])
            out.append("| %s | %s | %s | %s | %s |" % (
                md_text(skill["name"]), md_code(skill["path_display"], table=True),
                md_text(skill["repo_text"]), md_text(", ".join(trust_bits) or L["not_applicable"]),
                md_text(" — ".join(verdict_bits))))
        if skills["total"] > len(skills["items"]):
            out.append("")
            out.append(md_text(L["truncated_showing"].format(
                shown=len(skills["items"]), total=skills["total"])))
    else:
        out.append("")
        out.append(md_text(L["skills_empty"]))
    out.append("")

    out.append("## %s" % md_text(L["section_6"]))
    out.append("")
    out.append(_md_alert("IMPORTANT", [md_text(L["read_only_boundary"])]))
    out.append("")
    for idx, step in enumerate(view["next_steps"], 1):
        out.append("%d. **%s**" % (idx, md_text(step["title"])))
        if step["items"]:
            for item in step["items"]:
                out.append("   - %s" % md_text(item))
        else:
            out.append("   - %s" % md_text(L["none"]))
    out.append("")
    out.append(_md_alert("TIP", [md_text(L["tip_workflow"])]))
    out.append("")

    if view["verdict_key"] == "compromised":
        out.append("## %s" % md_text(L["section_7"]))
        out.append("")
        out.append(_md_alert("CAUTION", [md_text(L["ir_caution"])]))
        out.append("")
        out.append(md_text(L["ir_intro"]))
        out.append("")
        out.append("1. **%s** — %s" % (md_text(L["ir_step1_title"]), md_text(L["ir_step1_body"])))
        out.append("2. **%s** — %s" % (md_text(L["ir_step2_title"]), md_text(L["ir_step2_body"])))
        out.append("3. **%s**" % md_text(L["ir_step3_title"]))
        out.append("   - %s" % md_text(L["ir_step3_sub1"]))
        out.append("   - %s" % md_text(L["ir_step3_sub2"]))
        out.append("   - %s" % md_text(L["ir_step3_sub3"]))
        out.append("4. **%s** — %s" % (md_text(L["ir_step4_title"]), md_text(L["ir_step4_body"])))
        out.append("")

    doc = "\n".join(out)
    doc = scan.redact_known(doc)
    doc = doc.rstrip("\n") + "\n"
    return doc


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
class _RedactingArgumentParser(argparse.ArgumentParser):
    """ArgumentParser whose error output is always redacted before touching stderr."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, scan.redact_known(_one_line(message))))
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _RedactingArgumentParser(
        description="Deterministic Linux security scan report renderer (HTML + GFM Markdown).",
    )
    parser.add_argument("--scan-json", default="-", metavar="PATH",
                        help="Scan JSON input path ('-' means stdin; default).")
    parser.add_argument("--triage-json", default=None, metavar="PATH",
                        help="Optional triage overlay JSON path ('-' is not accepted).")
    parser.add_argument("--format", choices=["html", "markdown"], default="html",
                        help="Output format (default html).")
    parser.add_argument("--lang", choices=["en", "zh-TW"], default="en",
                        help="Label language (default en).")
    parser.add_argument("--output", default="-", metavar="PATH",
                        help="Output path ('-' means stdout; default).")
    parser.add_argument("--title", default=None, metavar="TEXT",
                        help="Override the visible/document title (1-120 characters).")
    parser.add_argument("--version", action="store_true",
                        help="Print version and exit.")
    return parser


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    return build_parser().parse_args(argv)


def _validate_output_arg(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if args.output != "-":
        expanded = os.path.expanduser(args.output)
        lower = expanded.lower()
        if args.format == "html" and not lower.endswith(".html"):
            raise ReportError(5, "HTML output filename must end in .html")
        if args.format == "markdown" and not (lower.endswith(".md") or lower.endswith(".markdown")):
            raise ReportError(5, "Markdown output filename must end in .md or .markdown")


def _same_file(a: str, b: str) -> bool:
    if not a or not b or a == "-" or b == "-":
        return False
    pa = os.path.abspath(os.path.expanduser(a))
    pb = os.path.abspath(os.path.expanduser(b))
    try:
        if os.path.exists(pa) and os.path.exists(pb) and os.path.samefile(pa, pb):
            return True
    except OSError:
        pass
    return os.path.realpath(pa) == os.path.realpath(pb)


def run(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        sys.stdout.write("%s\n" % VERSION)
        return 0
    if args.triage_json == "-":
        parser.error("--triage-json does not accept '-' (stdin belongs to --scan-json)")
    if args.title is not None:
        title = args.title.strip()
        if not (1 <= len(title) <= 120):
            parser.error("--title must be 1-120 code points after trimming")
    else:
        title = None
    scan_value = read_json_document(args.scan_json, kind="scan", max_bytes=MAX_SCAN_BYTES)
    validate_scan_document(scan_value)
    triage_value = None
    if args.triage_json is not None:
        triage_value = read_json_document(args.triage_json, kind="triage", max_bytes=MAX_TRIAGE_BYTES)
        validate_triage_document(triage_value, args.lang)
    if args.output != "-":
        if _same_file(args.output, args.scan_json) or _same_file(args.output, args.triage_json or ""):
            raise ReportError(5, "output path aliases an input path")
    _validate_output_arg(args, parser)
    view = normalize_report(scan_value, triage_value, args.lang, title)
    if view.get("stale_warning_stderr"):
        sys.stderr.write("render_report.py: %s\n" % scan.redact_known(_one_line(view["stale_warning_stderr"])))
    if args.format == "html":
        rendered = render_html(view)
    else:
        rendered = render_markdown(view)
    data = rendered.encode("utf-8")
    write_output(args.output, data)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    try:
        return run(argv)
    except ReportError as exc:
        sys.stderr.write("render_report.py: %s\n" % scan.redact_known(_one_line(exc.message)))
        return exc.code
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover - defensive last resort
        sys.stderr.write("render_report.py: %s: %s\n" % (
            type(exc).__name__, scan.redact_known(_one_line(str(exc)))))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
