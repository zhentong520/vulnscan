# -*- coding: utf-8 -*-
"""run_scan.py — 单命令扫描编排器（CLI 版，无 Web/DB 依赖）。

用法:
    python run_scan.py --target <本地目录 | http(s)://URL> \
        [--engines gitleaks,osv-scanner,trivy,nuclei] \
        --out-dir <输出目录> [--authorized] [--project <名称>]
        [--scan-tools-dir <引擎二进制所在目录>] [--not-covered "说明1,说明2"]

行为:
  - 本地目录目标 → gitleaks(密钥) / osv-scanner(SCA) / trivy(SCA+IaC)
  - URL 目标 → nuclei（Web DAST，必须 --authorized 确认已获授权）
  - 引擎原始 JSON → 聚合去重定级(findings.json) → Markdown + HTML 双报告
  - 单引擎失败不阻塞其他引擎，失败原因写入报告元信息

退出码: 0 成功 / 2 参数或闸门拒绝 / 3 所有引擎失败
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ENGINES = ("gitleaks", "osv-scanner", "trivy", "nuclei")
WEB_ENGINES = ("nuclei",)
DIR_ENGINES = ("gitleaks", "osv-scanner", "trivy")
EXE_MAP = {"gitleaks": "gitleaks.exe", "osv-scanner": "osv.exe",
           "trivy": "trivy.exe", "nuclei": "nuclei.exe"}

TOOLS_DIR = Path(__file__).resolve().parent   # 聚合/渲染脚本与本脚本同目录


def _direct_env():
    """osv-scanner / nuclei 必须直连——剔除所有 proxy 环境变量。"""
    return {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


def find_exe(engine: str, scan_tools_dir: str = "") -> Path | None:
    """定位引擎二进制：--scan-tools-dir → $VULNSCAN_SCAN_TOOLS_DIR → PATH。"""
    name = EXE_MAP.get(engine)
    if not name:
        return None
    for base in (scan_tools_dir, os.environ.get("VULNSCAN_SCAN_TOOLS_DIR", "")):
        if base:
            p = Path(base) / "bin" / name
            if p.exists():
                return p
            p = Path(base) / name
            if p.exists():
                return p
    return shutil.which(name) or shutil.which(Path(name).stem) or None


def is_web_target(target: str) -> bool:
    return str(target).strip().lower().startswith(("http://", "https://"))


def validate(target: str, engines: list[str], authorized: bool) -> str:
    """授权闸门 + 引擎/目标匹配校验。通过返回归一化 target，否则抛 ValueError。"""
    target = str(target).strip()
    if not engines:
        raise ValueError("至少选择一个引擎")
    if is_web_target(target):
        if not authorized:
            raise ValueError("Web 扫描必须先确认已获得目标站点授权"
                             "（仅限自有/已书面授权资产，重跑时加 --authorized）")
        bad = [e for e in engines if e not in WEB_ENGINES]
        if bad:
            raise ValueError(f"URL 目标仅支持 nuclei 引擎，请移除: {', '.join(bad)}")
    else:
        if "nuclei" in engines:
            raise ValueError("nuclei 仅用于 Web 站点扫描：目标请填写 http(s):// URL")
        target = str(Path(target).resolve())
        if not Path(target).is_dir():
            raise ValueError(f"目标目录不存在: {target}")
    return target


# ---------------------------------------------------------------- engine runners
# 返回 (ok, note)；exit 1 在 SCA/gitleaks/nuclei 里表示「发现了问题」，属正常完成。

def run_gitleaks(exe, target, out_json):
    cmd = [str(exe), "detect", "--source", str(target), "--no-banner", "--redact",
           "--report-format", "json", "--report-path", str(out_json)]
    if not (Path(target) / ".git").exists():
        cmd.append("--no-git")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    if r.returncode in (0, 1) and out_json.exists():
        return True, ""
    return False, f"gitleaks exit={r.returncode}: {(r.stderr or r.stdout)[-300:]}"


def run_osv(exe, target, out_json):
    cmd = [str(exe), "scan", "source", "-r", str(target),
           "--format", "json", "--output", str(out_json)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, env=_direct_env())
    if r.returncode in (0, 1) and out_json.exists():
        return True, ""
    return False, f"osv-scanner exit={r.returncode}: {(r.stderr or r.stdout)[-300:]}"


def run_trivy(exe, target, out_json):
    cmd = [str(exe), "fs", "--scanners", "vuln,misconfig",
           "--db-repository", "public.ecr.aws/aquasecurity/trivy-db:2",
           "--format", "json", "--output", str(out_json), "--quiet", str(target)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, env=_direct_env())
    if r.returncode == 0 and out_json.exists():
        return True, ""
    return False, f"trivy exit={r.returncode}: {(r.stderr or r.stdout)[-300:]}"


def run_nuclei(exe, target, out_json):
    """Web DAST（仅限已授权目标）。降噪：排除 dos/intrusive/fuzz，限速 60，直连。"""
    cmd = [str(exe), "-u", target, "-j", "-o", str(out_json),
           "-severity", "low,medium,high,critical",
           "-exclude-tags", "intrusive,dos,fuzz",
           "-rl", "60", "-duc", "-silent", "-nc", "-stats"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=3600, env=_direct_env())
    if r.returncode in (0, 1) and out_json.exists():
        return True, ""
    return False, f"nuclei exit={r.returncode}: {(r.stderr or r.stdout)[-300:]}"


RUNNERS = {"gitleaks": run_gitleaks, "osv-scanner": run_osv,
           "trivy": run_trivy, "nuclei": run_nuclei}


# ---------------------------------------------------------------- pipeline

def aggregate(inputs, out_findings: Path):
    r = subprocess.run(
        ["python", str(TOOLS_DIR / "aggregate_findings.py"),
         "--inputs", *inputs, "--out", str(out_findings)],
        capture_output=True, text=True, timeout=600)
    if not out_findings.exists():
        raise RuntimeError(f"聚合失败: {r.stdout[-300:]} {r.stderr[-300:]}")


def render(out_findings: Path, project, engines_ran, out_md: Path, out_html: Path,
           not_covered: str):
    common = ["--findings", str(out_findings), "--project", project,
              "--engines", ",".join(engines_ran)]
    if not_covered:
        common += ["--not-covered", not_covered]
    subprocess.run(["python", str(TOOLS_DIR / "render_report.py"),
                    *common, "--out", str(out_md)],
                   capture_output=True, text=True, timeout=600)
    subprocess.run(["python", str(TOOLS_DIR / "render_report_html.py"),
                    *common, "--out", str(out_html)],
                   capture_output=True, text=True, timeout=600)


def main() -> int:
    ap = argparse.ArgumentParser(description="漏洞扫描单命令编排器（仅限自有/已授权资产）")
    ap.add_argument("--target", required=True, help="本地目录或 http(s)://URL")
    ap.add_argument("--engines", default="",
                    help="逗号分隔，默认自动选择（目录→gitleaks,osv-scanner,trivy；URL→nuclei）")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--authorized", action="store_true",
                    help="确认已获得目标站点授权（URL 目标必填）")
    ap.add_argument("--project", default="")
    ap.add_argument("--scan-tools-dir", default="", help="引擎二进制目录（含 bin/ 或直接放 exe）")
    ap.add_argument("--not-covered", default="", help="未覆盖项说明（逗号分隔）")
    args = ap.parse_args()

    engines = [e.strip() for e in args.engines.split(",") if e.strip() in ENGINES] \
        if args.engines.strip() else []
    if not engines:
        engines = list(WEB_ENGINES) if is_web_target(args.target) else list(DIR_ENGINES)

    try:
        target = validate(args.target, engines, args.authorized)
    except ValueError as e:
        print(f"[闸门] 拒绝: {e}", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir).resolve()
    raw = out_dir / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    project = args.project or target

    ran, notes = [], []
    for eng in engines:
        exe = find_exe(eng, args.scan_tools_dir)
        if not exe:
            notes.append(f"{eng}: 未找到可执行文件，跳过")
            print(f"[-] {eng}: 未找到 {EXE_MAP.get(eng)}（--scan-tools-dir 或 PATH）")
            continue
        print(f"[+] {eng} 扫描中: {target}")
        t0 = time.time()
        ok, note = RUNNERS[eng](exe, target, raw / f"{eng}.json")
        dt = time.time() - t0
        if ok:
            ran.append(eng)
            print(f"    完成（{dt:.0f}s）")
        else:
            notes.append(f"{eng}: {note}")
            print(f"    失败: {note}")

    if not ran:
        print("所有引擎均失败: " + "; ".join(notes), file=sys.stderr)
        return 3

    findings = out_dir / "findings.json"
    aggregate([str(raw / f"{e}.json") for e in ran if (raw / f"{e}.json").exists()], findings)
    out_md, out_html = out_dir / "vuln-report.md", out_dir / "vuln-report.html"
    render(findings, project, ran, out_md, out_html, args.not_covered or
           ("; ".join(notes) if notes else ""))

    data = json.loads(findings.read_text(encoding="utf-8"))
    stats = data.get("stats", {})
    print("\n===== 扫描完成 =====")
    print(f"引擎: {', '.join(ran)}   发现（去重）: {stats.get('total', 0)}")
    print(f"  by severity: {stats.get('by_severity', {})}")
    if notes:
        print(f"  引擎备注: {'; '.join(notes)}")
    print(f"报告: {out_md}\n      {out_html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
