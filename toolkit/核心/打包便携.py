#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成可搬迁便携包 zip，并可选在解压副本中验证搬迁可运行性。"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PACK_DIR = ROOT / "便携包"
ZIP_PATH = PACK_DIR / "演进工作台_便携包.zip"
MANIFEST_PATH = PACK_DIR / "便携包清单.json"
VERIFY_DIR = ROOT / "records" / "便携性验证"
EXCLUDE_TOP = {"便携包", "__pycache__", ".git", "独立复验材料"}
EXCLUDE_REL_PREFIXES = {"records/便携性验证"}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_files() -> list[Path]:
    files = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT)
        parts = rel.parts
        if any(part in EXCLUDE_TOP for part in parts):
            continue
        srel = rel.as_posix()
        if any(srel == pref or srel.startswith(pref + "/") for pref in EXCLUDE_REL_PREFIXES):
            continue
        if p.suffix in (".pyc", ".pyo"):
            continue
        files.append(p)
    return files


def build() -> dict[str, Any]:
    PACK_DIR.mkdir(parents=True, exist_ok=True)
    files = iter_files()
    with zipfile.ZipFile(ZIP_PATH, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in files:
            rel = p.relative_to(ROOT).as_posix()
            zf.write(p, arcname="演进工作台/" + rel)
    zip_sha = sha256_file(ZIP_PATH)
    manifest = {
        "schema_version": "1.0",
        "created_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "zip_path": "便携包/演进工作台_便携包.zip",
        "zip_bytes": ZIP_PATH.stat().st_size,
        "zip_sha256": zip_sha,
        "file_count": len(files),
        "excludes": ["便携包/", "records/便携性验证/", "__pycache__/", "*.pyc"],
        "note": "解压后得到 演进工作台/ 目录；无需固定盘符路径，核心脚本按自身位置相对定位；可直接打开 入口.html。",
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[打包] {ZIP_PATH} files={len(files)} bytes={manifest['zip_bytes']} sha256={zip_sha[:16]}…")
    return manifest


def verify_relocation() -> dict[str, Any]:
    if VERIFY_DIR.exists():
        shutil.rmtree(VERIFY_DIR)
    extract_dir = VERIFY_DIR / "解压"
    extract_dir.mkdir(parents=True)
    with zipfile.ZipFile(ZIP_PATH) as zf:
        zf.extractall(extract_dir)
    app = extract_dir / "演进工作台"
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "verified_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "moved_to": str(extract_dir / "演进工作台"),
        "commands": [],
        "all_ok": False,
    }
    env = dict(**__import__("os").environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    def run(label: str, args: list[str]) -> int:
        r = subprocess.run([sys.executable] + args, cwd=str(app), capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=120)
        report["commands"].append({"label": label, "args": args, "exit": r.returncode, "stdout_tail": r.stdout[-1000:], "stderr_tail": r.stderr[-600:]})
        return r.returncode

    rc1 = run("搬迁副本自检", ["核心/自检.py"])
    rc2 = run("搬迁副本离线巡查（不联网）", ["核心/演进巡查.py", "patrol", "--once", "--mode", "real", "--offline", "--quiet"])
    rc3 = run("搬迁副本评审总览", ["核心/评审流程.py", "check-all", "--quiet"])
    selfcheck = json.loads((app / "证据" / "自检结果.json").read_text(encoding="utf-8")) if (app / "证据" / "自检结果.json").exists() else {}
    latest_log = json.loads((app / "证据" / "巡查日志" / "最新巡查_real.json").read_text(encoding="utf-8")) if (app / "证据" / "巡查日志" / "最新巡查_real.json").exists() else {}
    report["portal_sha256_original"] = sha256_file(ROOT / "入口.html")
    report["portal_sha256_moved"] = sha256_file(app / "入口.html") if (app / "入口.html").exists() else None
    report["moved_selfcheck_all_ok"] = selfcheck.get("all_ok") is True
    report["moved_offline_log"] = {
        "degraded": latest_log.get("degraded"),
        "network_used": latest_log.get("network_used"),
        "cached": latest_log.get("summary", {}).get("cached"),
        "deduped": latest_log.get("summary", {}).get("deduped"),
        "rule_changed_by_patrol": latest_log.get("invariants", {}).get("rule_changed_by_patrol"),
    }
    report["all_ok"] = (rc1 == 0 and rc2 == 0 and rc3 == 0 and report["moved_selfcheck_all_ok"] and report["portal_sha256_original"] == report["portal_sha256_moved"]
                        and report["moved_offline_log"].get("degraded") is True and report["moved_offline_log"].get("network_used") is False)
    VERIFY_DIR.mkdir(parents=True, exist_ok=True)
    (VERIFY_DIR / "搬迁验证.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[搬迁验证] {'OK' if report['all_ok'] else 'FAILED'}；报告: {VERIFY_DIR / '搬迁验证.json'}")
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-relocation", action="store_true")
    args = ap.parse_args()
    build()
    if args.verify_relocation:
        rep = verify_relocation()
        return 0 if rep["all_ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())