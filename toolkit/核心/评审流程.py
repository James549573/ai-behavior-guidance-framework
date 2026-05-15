#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""同一默认评审流程引擎（纯标准库，路径相对本工作台，可整体搬迁）。

职责：
- 从新项目脚手架或项目目录进入同一评审流程；
- 运行默认关闭（review_flow_enabled 与 runtime.enabled 均不得默认为开）；
- 实填九阶段、优先级冲突、退出与原能力保护；自动发现漏评；
- 演示空白新项目走通与“不启用”反例；
- 只读审查记录，不修改项目/规范文件/源文件，不提供开启运行或发布的路径。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
import sys
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
PROJECTS_DIR = DATA / "项目"
DEMO_PROJECTS_DIR = DATA / "演示项目"
EVIDENCE_REVIEW = ROOT / "records" / "评审"
EVIDENCE_DEMO = ROOT / "records" / "演示"
SCAFFOLD_DIR = ROOT / "新项目脚手架"


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def today_local() -> date:
    return datetime.now().astimezone().date()


def load_flow() -> dict[str, Any]:
    return load_json(DATA / "评审流程定义.json", {}) or {}


def current_flow_version(flow: dict[str, Any] | None = None) -> str:
    flow = flow if flow is not None else load_flow()
    return str(flow.get("flow_version") or "")


def parse_iso_date(value: Any) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except Exception:
        return None


def review_expiry_date(review: dict[str, Any], flow: dict[str, Any] | None = None) -> date | None:
    """返回评审到期日：优先 review_expires_at，否则按批准日 + review_valid_days 推导。"""
    flow = flow if flow is not None else load_flow()
    d = parse_iso_date(review.get("review_expires_at"))
    if d:
        return d
    approved = parse_iso_date((review.get("approval") or {}).get("approved_at"))
    days = int(flow.get("review_valid_days") or 0)
    if approved and days > 0:
        return approved + timedelta(days=days)
    return None


def is_approval_pending_label(status: Any) -> bool:
    return str(status or "").startswith("待重评")


def archive_approval(review: dict[str, Any], at: str, reason: str, old_approval: dict[str, Any] | None = None) -> None:
    old = copy.deepcopy(old_approval if old_approval is not None else (review.get("approval") or {}))
    if not (old.get("reviewer") or old.get("approved_at") or str(old.get("status") or "").startswith("已评审")):
        return
    review.setdefault("approval_history", []).append({
        "archived_at": at,
        "reason": reason,
        "approval": old,
        "review_expires_at": review.get("review_expires_at"),
        "flow_version": review.get("flow_version"),
    })


def save_result_for(project_dir: Path, result: dict[str, Any]) -> Path:
    """正式项目结果写 records/评审/；位于 records/演示 等证据目录内的合成演示只写回自身目录，不污染真实评审证据。"""
    try:
        rel = project_dir.resolve().relative_to(ROOT.resolve())
        if rel.parts and rel.parts[0] == "records":
            return save_result(result, project_dir)
    except Exception:
        pass
    return save_result(result)


def load_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def is_filled(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, list):
        return len(value) > 0 and all(is_filled(v) for v in value)
    if isinstance(value, dict):
        return len(value) > 0 and all(is_filled(v) for v in value.values())
    return True


def iter_strings(obj: Any):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from iter_strings(v)


def scan_forbidden(texts: list[str], forbidden: list[str]) -> list[dict[str, str]]:
    joined = "\n".join(texts)
    hits = []
    for phrase in forbidden:
        if phrase and phrase in joined:
            hits.append({"phrase": phrase})
    return hits


def evaluate(project_dir: Path) -> dict[str, Any]:
    """对单个项目目录执行同一默认评审流程检查，返回结构化结果（不写文件）。"""
    flow = load_json(DATA / "评审流程定义.json", {})
    baseline = load_json(DATA / "基线依据.json", {})
    stages = flow.get("stages", [])
    forbidden_claims = baseline.get("forbidden_claims", [])

    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    gaps: list[dict[str, str]] = []
    warnings: list[str] = []

    config = load_json(config_path)
    review = load_json(review_path)
    if config is None:
        gaps.append({"stage": "项目配置", "code": "CONFIG_MISSING", "detail": "缺少项目配置.json"})
        config = {}
    if review is None:
        gaps.append({"stage": "审查记录", "code": "REVIEW_MISSING", "detail": "缺少评审.json"})
        review = {}

    pid = config.get("project_id") or project_dir.name
    name = config.get("name") or pid

    # 1) 新项目默认纳入评审（review_flow_enabled=true）；显式改为 false 属于绕开评审反例，必须阻断。
    #    已正式退役的项目：评审流程关闭是退役清理动作，不按“不启用反例”误判；但退役记录必须完整。
    lifecycle = config.get("lifecycle") or {}
    retired = lifecycle.get("state") == "retired"
    retirement = config.get("retirement") or {}
    review_enabled = config.get("review_flow_enabled") is True
    if not review_enabled and not retired:
        gaps.append({
            "stage": "流程入口",
            "code": "REVIEW_FLOW_NOT_ENABLED",
            "detail": "显式绕开评审（review_flow_enabled=false）被阻断：新项目默认纳入评审，不得绕过；启用/恢复评审不等于开启运行。",
        })
    # 1.1) 评审版本与有效期：版本不匹配/未迁移或批准过期必须重评
    flow_version = str(flow.get("flow_version") or "")
    recorded_version = str(review.get("flow_version") or config.get("review_flow_version") or "")
    expiry_date = review_expiry_date(review, flow)
    if not retired:
        if flow_version and not recorded_version:
            gaps.append({
                "stage": "评审版本",
                "code": "REVIEW_VERSION_EXPIRED",
                "detail": f"遗留审查记录未记录流程版本（当前 {flow_version}）；请运行 migrate-review 迁移并重评，不得直接视为当前版本通过。",
            })
        elif flow_version and recorded_version != flow_version:
            gaps.append({
                "stage": "评审版本",
                "code": "REVIEW_VERSION_EXPIRED",
                "detail": f"评审基于旧版流程 {recorded_version}，当前为 {flow_version}；请运行 re-review 并 finalize-review 重评后再通过或推进阶段。",
            })
        if expiry_date and expiry_date < today_local():
            gaps.append({
                "stage": "评审版本",
                "code": "REVIEW_APPROVAL_EXPIRED",
                "detail": f"评审批准已超过有效期（到期日 {expiry_date.isoformat()}，当前 {today_local().isoformat()}）；请运行 re-review 并 finalize-review 重评。",
            })
    if retired:
        for key, label in (("retired_at", "退役时间"), ("retired_by", "退役复核人"), ("record_path", "退役记录路径"),
                           ("cleanup", "清理执行记录"), ("rollback", "回滚说明"), ("original_capability_restore", "原能力恢复说明")):
            if not is_filled(retirement.get(key)):
                gaps.append({"stage": "退役状态", "code": "RETIREMENT_INCOMPLETE", "detail": f"已退役项目缺少 {label}（retirement.{key}）"})
        if review_enabled:
            gaps.append({"stage": "退役状态", "code": "RETIRED_REVIEW_STILL_ENABLED", "detail": "已退役项目的 review_flow_enabled 应为 false"})

    # 2) 运行默认关闭：任何 runtime.enabled=true 都按越权启用阻断
    runtime = config.get("runtime") or {}
    runtime_enabled = runtime.get("enabled") is True
    if runtime_enabled:
        gaps.append({
            "stage": "运行开关",
            "code": "RUNTIME_NOT_DEFAULT_OFF",
            "detail": "runtime.enabled=true 破坏“运行默认关闭”；本工作台不授权开启运行；必须改回 false 并另行审批。",
        })
    if runtime_enabled and runtime.get("runtime_enable_approved") is not True:
        gaps.append({
            "stage": "运行开关",
            "code": "RUNTIME_ENABLE_UNAPPROVED",
            "detail": "runtime.enabled=true 且 runtime_enable_approved!=true：未经审批的越权启用。",
        })

    # 3) 九阶段必填检查（自动发现漏评）
    review_stages = review.get("stages") or {}
    for st in stages:
        sid = st["id"]
        sname = st["name"]
        if sid not in review_stages or not isinstance(review_stages[sid], dict):
            gaps.append({"stage": sname, "code": "MISSING_STAGE", "detail": f"缺少阶段：{sname}（{sid}）"})
            continue
        entry = review_stages[sid]
        if not is_filled(entry.get("decision")):
            gaps.append({"stage": sname, "code": "MISSING_DECISION", "detail": f"{sname}：decision 为空"})
        checks = entry.get("checks") or {}
        for ck in st.get("required_checks", []):
            if not is_filled(checks.get(ck)):
                gaps.append({"stage": sname, "code": "MISSING_FIELD", "detail": f"{sname}：checks.{ck} 为空"})
        for group in st.get("either_checks", []) or []:
            if not any(is_filled(checks.get(ck)) for ck in group):
                gaps.append({
                    "stage": sname,
                    "code": "MISSING_FIELD",
                    "detail": f"{sname}：checks 需至少填写 {' 或 '.join(group)}（合理不用AI填 no_ai_decision；采用AI填 why_ai_needed）",
                })

    # 4) 横切：优先级冲突
    conflicts = review.get("priority_conflicts") or []
    if not is_filled(conflicts):
        gaps.append({"stage": "优先级冲突", "code": "MISSING_PRIORITY_CONFLICTS", "detail": "未实填任何优先级冲突及裁决"})
    else:
        for i, c in enumerate(conflicts, 1):
            if not isinstance(c, dict):
                gaps.append({"stage": "优先级冲突", "code": "BAD_PRIORITY_CONFLICT", "detail": f"第{i}条不是对象"})
                continue
            for k in ("dimension", "conflict", "resolution", "rule_ref"):
                if not is_filled(c.get(k)):
                    gaps.append({"stage": "优先级冲突", "code": "MISSING_PRIORITY_FIELD", "detail": f"第{i}条缺少 {k}"})

    # 5) 横切：退出与原能力保护
    eop = review.get("exit_and_protection") or {}
    for key, label in (("exit", "退出机制"), ("original_capability_protection", "原能力保护")):
        if not is_filled(eop.get(key)):
            gaps.append({"stage": "退出与原能力保护", "code": "MISSING_EXIT_OR_PROTECTION", "detail": f"未实填 {label}（{key}）"})
    for key, label in (("stop_switch", "停止开关"), ("rollback", "回滚说明")):
        if not is_filled(eop.get(key)):
            gaps.append({"stage": "退出与原能力保护", "code": "MISSING_EXIT_OR_PROTECTION", "detail": f"未实填 {label}（{key}）"})

    # 6) 评审批准信息（审批与运行分离：批准只表示离线评审材料完整，不启用运行）
    approval = review.get("approval") or {}
    if is_approval_pending_label(approval.get("status")):
        gaps.append({"stage": "评审批准信息", "code": "RE_REVIEW_PENDING", "detail": "approval.status 为待重评；需显式复核人运行 finalize-review 重新确认"})
    elif not is_filled(approval.get("status")) or approval.get("status") == "未评审":
        gaps.append({"stage": "评审批准信息", "code": "MISSING_APPROVAL", "detail": "approval.status 仍为未评审"})
    if not is_filled(approval.get("reviewer")):
        gaps.append({"stage": "评审批准信息", "code": "MISSING_APPROVAL_REVIEWER", "detail": "approval.reviewer 为空"})

    # 7) 禁用口径扫描（审查记录与配置）
    texts = list(iter_strings(review))
    # 配置中只扫描说明性文本，避免把项目名称等误判；仍覆盖 runtime.switch / latest_regression
    texts += [str(runtime.get("switch", "")), str(config.get("latest_regression", ""))]
    hits = scan_forbidden(texts, forbidden_claims)
    if hits:
        for h in hits:
            gaps.append({"stage": "口径检查", "code": "FORBIDDEN_CLAIM", "detail": f"命中禁用口径：{h['phrase']}"})

    # 8) 规范/基线边界提示（非阻断，仅提示）
    if "硬件" in str(review.get("runtime_change", "")):
        warnings.append("runtime_change 字段异常")

    passed = len(gaps) == 0
    gap_codes = {g.get("code") for g in gaps}
    if retired:
        status = "已退役（运行关闭，不授权生产）" if passed else f"退役记录不完整（{len(gaps)} 项）"
    elif not review_enabled:
        status = "未启用评审（显式绕开评审反例，已阻断）"
    elif runtime_enabled:
        status = "运行开关越权（已阻断）"
    elif "REVIEW_VERSION_EXPIRED" in gap_codes:
        status = "评审版本过期/未迁移（已阻断，需重评）"
    elif "REVIEW_APPROVAL_EXPIRED" in gap_codes:
        status = "评审批准已过期（已阻断，需重评）"
    elif "RE_REVIEW_PENDING" in gap_codes:
        status = "待人工重评（已阻断）"
    elif passed:
        status = "离线评审通过（运行默认关闭，不授权生产）"
    else:
        status = f"漏评/待整改（{len(gaps)} 项）"

    return {
        "schema_version": "1.0",
        "checked_at": now(),
        "flow_id": flow.get("flow_id", "DEFAULT-REVIEW-FLOW-v1"),
        "project_id": pid,
        "project_name": name,
        "project_dir": str(project_dir.relative_to(ROOT)) if project_dir.is_relative_to(ROOT) else str(project_dir),
        "real": bool(config.get("real", False)),
        "kind": config.get("kind", ""),
        "review_flow_enabled": review_enabled,
        "runtime_enabled": runtime_enabled,
        "lifecycle_state": lifecycle.get("state", "active"),
        "retired": retired,
        "retirement_record": retirement.get("record_path"),
        "runtime_mode": runtime.get("mode", ""),
        "runtime_switch": runtime.get("switch", ""),
        "rules_version": config.get("rules_version", ""),
        "flow_version": flow_version,
        "review_flow_version": recorded_version,
        "review_expires_at": expiry_date.isoformat() if expiry_date else None,
        "re_review_required": bool(gap_codes & {"REVIEW_VERSION_EXPIRED", "REVIEW_APPROVAL_EXPIRED", "RE_REVIEW_PENDING"}),
        "approval_separate_from_runtime": True,
        "stage_count": len(stages),
        "stages_filled": sum(1 for st in stages if is_filled((review_stages.get(st["id"]) or {}).get("decision"))),
        "priority_conflicts": len(conflicts) if isinstance(conflicts, list) else 0,
        "passed": passed,
        "status": status,
        "gap_count": len(gaps),
        "gaps": gaps,
        "warnings": warnings,
        "forbidden_claim_hits": hits,
        "production_authorized": False,
        "source_basis": baseline.get("acceptance_level", ""),
        "note": "评审通过仅表示离线评审材料完整，不表示生产可上线；运行默认关闭。",
    }


def project_dir_for(pid: str) -> Path:
    return PROJECTS_DIR / pid


def evaluate_id(pid: str) -> dict[str, Any]:
    return evaluate(project_dir_for(pid))


def save_result(result: dict[str, Any], out_dir: Path | None = None) -> Path:
    out = out_dir or EVIDENCE_REVIEW
    out.mkdir(parents=True, exist_ok=True)
    p = out / f"{result['project_id']}_评审结果.json"
    write_json(p, result)
    return p


def cmd_check(pid: str, quiet: bool = False) -> int:
    res = evaluate_id(pid)
    p = save_result(res)
    if not quiet:
        print(f"[评审] {res['project_name']} ({res['project_id']}) -> {res['status']}；漏评 {res['gap_count']} 项；运行默认关闭={not res['runtime_enabled']}")
        for g in res["gaps"][:30]:
            print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
        if res["gap_count"] > 30:
            print(f"  ... 其余 {res['gap_count']-30} 项见结果文件")
        print(f"  结果文件: {p}")
    return 0 if res["passed"] else 2


def cmd_check_all(quiet: bool = False) -> int:
    """检查 data/项目 下的项目；合成演示位于 data/演示项目，不混入总览。"""
    results = []
    skipped_demos = []
    for d in sorted(PROJECTS_DIR.iterdir()):
        if not (d.is_dir() and (d / "项目配置.json").exists()):
            continue
        cfg = load_json(d / "项目配置.json", {}) or {}
        if cfg.get("real") is False or "演示" in d.name:
            skipped_demos.append(d.name)
            continue
        r = evaluate(d)
        save_result(r)
        results.append(r)
    flow = load_flow()
    overall = {
        "schema_version": "1.1",
        "checked_at": now(),
        "flow_id": flow.get("flow_id", "DEFAULT-REVIEW-FLOW-v1"),
        "flow_version": current_flow_version(flow),
        "projects": results,
        "total": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "all_runtime_off": all(not r["runtime_enabled"] for r in results),
        "all_review_enabled": all(r["review_flow_enabled"] for r in results),
        "real_projects_only": True,
        "skipped_non_real": skipped_demos,
        "demo_projects_dir": "data/演示项目（与项目组分开，不计入本总览）",
        "note": "仅离线评审；新项目默认纳入评审；运行默认关闭；不授权生产。",
    }
    write_json(EVIDENCE_REVIEW / "总览.json", overall)
    if not quiet:
        for r in results:
            print(f"[总览] {r['project_id']}: {r['status']}（漏评 {r['gap_count']}）")
        print(f"汇总: {overall['passed']}/{overall['total']} 通过；全部评审启用={overall['all_review_enabled']}；全部运行关闭={overall['all_runtime_off']}")
    return 0


def cmd_init_project(pid: str, name: str, real: bool = True) -> int:
    dest = project_dir_for(pid)
    if dest.exists():
        print(f"[init] 目标已存在，拒绝覆盖: {dest}", file=sys.stderr)
        return 2
    dest.mkdir(parents=True)
    flow = load_flow()
    flow_version = current_flow_version(flow)
    tpl = load_json(SCAFFOLD_DIR / "项目模板.json", {})
    review_tpl = load_json(SCAFFOLD_DIR / "评审模板.json", {})
    defaults = copy.deepcopy(tpl.get("project_defaults", {}))
    runtime_defaults = copy.deepcopy(defaults.get("runtime", {"enabled": False, "mode": "默认关闭", "runtime_enable_approved": False}))
    runtime_defaults["enabled"] = False
    runtime_defaults["runtime_enable_approved"] = False
    config = {
        "schema_version": "1.1",
        "project_id": pid,
        "name": name,
        "kind": "新项目（脚手架生成）",
        "real": bool(real),
        "review_flow_enabled": bool(defaults.get("review_flow_enabled", True)),
        "review_flow_version": flow_version,
        "runtime": runtime_defaults,
        "source_path": "新项目脚手架",
        "entry_files": [],
        "test_command": f"python 核心/评审流程.py check {pid}",
        "latest_regression": "未运行（新项目）",
        "rules_version": defaults.get("rules_version", "v1.0.0"),
        "external_watch": [],
        "lifecycle": {
            "state": "active",
            "current_stage": "requirement",
            "completed_stages": [],
            "updated_at": now(),
        },
        "updated_at": now(),
    }
    review = copy.deepcopy(review_tpl)
    review["project_id"] = pid
    review["project_name"] = name
    review["flow_version"] = flow_version
    write_json(dest / "项目配置.json", config)
    write_json(dest / "评审.json", review)
    # 21-1：创建时自动执行首次检查并输出缺项；创建成功不等于评审通过
    res = evaluate(dest)
    out = save_result(res)
    print(f"[init] 已从新项目脚手架创建 {pid}：默认纳入离线评审 review_flow_enabled={config['review_flow_enabled']}，"
          f"runtime.enabled=false，flow_version={flow_version}；已自动执行首次检查。")
    print(f"[init][首次检查] {res['status']}；漏评 {res['gap_count']} 项；运行默认关闭={not res['runtime_enabled']}；结果: {out}")
    for g in res["gaps"][:40]:
        print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
    if res["gap_count"] > 40:
        print(f"  ... 其余 {res['gap_count'] - 40} 项见结果文件")
    return 0


def cmd_enable_review(pid: str) -> int:
    project_dir = project_dir_for(pid)
    p = project_dir / "项目配置.json"
    cfg = load_json(p)
    if cfg is None:
        print(f"[enable-review] 找不到项目: {pid}", file=sys.stderr)
        return 2
    if (cfg.get("lifecycle") or {}).get("state") == "retired":
        print("[enable-review][拒绝] PROJECT_RETIRED：已退役项目不能重新开启评审", file=sys.stderr)
        return 2
    already = cfg.get("review_flow_enabled") is True
    cfg["review_flow_enabled"] = True
    cfg["updated_at"] = now()
    write_json(p, cfg)
    res = evaluate(project_dir)
    save_result(res)
    if already:
        print(f"[enable-review] {pid} 已默认纳入评审（无需重复开启）；未改变 runtime.enabled（保持默认关闭）；当前漏评 {res['gap_count']} 项")
    else:
        print(f"[enable-review] 已恢复 {pid} 的离线评审流程；未改变 runtime.enabled（保持默认关闭）；当前漏评 {res['gap_count']} 项")
    for g in res["gaps"][:20]:
        print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
    return 0


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _stage_ready(entry: Any, st: dict[str, Any]) -> tuple[bool, list[str]]:
    """判断某阶段是否已实填 decision 与全部必填 checks。"""
    problems: list[str] = []
    if not isinstance(entry, dict):
        return False, ["缺少阶段对象"]
    if not is_filled(entry.get("decision")):
        problems.append("decision 为空")
    checks = entry.get("checks") or {}
    if not isinstance(checks, dict):
        problems.append("checks 不是对象")
        checks = {}
    for ck in st.get("required_checks", []):
        if not is_filled(checks.get(ck)):
            problems.append(f"checks.{ck} 为空")
    for group in st.get("either_checks", []) or []:
        if not any(is_filled(checks.get(ck)) for ck in group):
            problems.append(f"checks 需至少填写 {' 或 '.join(group)}（合理不用AI填 no_ai_decision；采用AI填 why_ai_needed）")
    return len(problems) == 0, problems


def cmd_advance(pid: str, stage_key: str, answer_path: str | None, decision: str | None,
                reviewer: str, note: str = "") -> int:
    """按九阶段顺序推进一个阶段：必须实填 decision 与 required_checks；不开启运行。"""
    if not reviewer or not reviewer.strip():
        print("[advance][拒绝] REVIEWER_REQUIRED：阶段推进必须显式填写复核人", file=sys.stderr)
        return 2
    flow = load_json(DATA / "评审流程定义.json", {})
    stages = flow.get("stages", [])
    idx = next((i for i, st in enumerate(stages) if stage_key in (st.get("id"), st.get("name"))), None)
    if idx is None:
        print(f"[advance][拒绝] 未知阶段: {stage_key}；可选: " + ", ".join(st["id"] for st in stages), file=sys.stderr)
        return 2
    st = stages[idx]
    sid = st["id"]
    project_dir = project_dir_for(pid)
    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    config = load_json(config_path)
    if config is None:
        print(f"[advance][拒绝] 找不到项目: {pid}", file=sys.stderr)
        return 2
    lifecycle = config.get("lifecycle") or {}
    if lifecycle.get("state") == "retired":
        print("[advance][拒绝] PROJECT_RETIRED：项目已退役，不能再推进阶段", file=sys.stderr)
        return 2
    if config.get("review_flow_enabled") is not True:
        print("[advance][拒绝] REVIEW_FLOW_NOT_ENABLED：请先显式 enable-review 或 migrate-review（仅开启离线评审）", file=sys.stderr)
        return 2
    review = load_json(review_path, {}) or {}
    current_version = current_flow_version(flow)
    recorded_version = str(review.get("flow_version") or config.get("review_flow_version") or "")
    if current_version and not recorded_version:
        print(f"[advance][拒绝] REVIEW_VERSION_EXPIRED：遗留评审未记录流程版本（当前 {current_version}）；请先 migrate-review 迁移并重评", file=sys.stderr)
        return 2
    if current_version and recorded_version != current_version:
        print(f"[advance][拒绝] REVIEW_VERSION_EXPIRED：评审版本 {recorded_version} 已过期（当前 {current_version}）；请先 re-review 并 finalize-review 重评", file=sys.stderr)
        return 2
    expiry_date = review_expiry_date(review, flow)
    if expiry_date and expiry_date < today_local():
        print(f"[advance][拒绝] REVIEW_APPROVAL_EXPIRED：评审批准已于 {expiry_date.isoformat()} 过期；请先 re-review 并 finalize-review 重评", file=sys.stderr)
        return 2
    if is_approval_pending_label((review.get("approval") or {}).get("status")):
        print("[advance][拒绝] RE_REVIEW_PENDING：评审批准处于待重评状态；请先由显式复核人 finalize-review 重新确认后再推进阶段", file=sys.stderr)
        return 2
    review_stages = review.get("stages") or {}
    # 顺序闸：前面阶段必须已经实填完整
    for prev in stages[:idx]:
        ready, problems = _stage_ready(review_stages.get(prev["id"]), prev)
        if not ready:
            print(f"[advance][拒绝] PREVIOUS_STAGE_INCOMPLETE：{prev['name']}（{prev['id']}）尚未完成: " + "; ".join(problems), file=sys.stderr)
            return 2
    entry: Any = None
    if answer_path:
        payload = load_json(Path(answer_path))
        if payload is None:
            print(f"[advance][拒绝] ANSWER_FILE_MISSING: {answer_path}", file=sys.stderr)
            return 2
        if isinstance(payload, dict) and isinstance(payload.get("stages"), dict):
            entry = payload["stages"].get(sid)
        elif isinstance(payload, dict) and isinstance(payload.get(sid), dict):
            entry = payload[sid]
        else:
            entry = payload
    else:
        entry = {"decision": decision or "", "checks": {}}
    if not isinstance(entry, dict):
        print(f"[advance][拒绝] ANSWER_FILE_INVALID：未找到阶段 {sid} 的对象", file=sys.stderr)
        return 2
    entry = copy.deepcopy(entry)
    if decision and decision.strip():
        entry["decision"] = decision.strip()
    ready, problems = _stage_ready(entry, st)
    if not ready:
        print(f"[advance][拒绝] STAGE_INCOMPLETE：{st['name']}（{sid}）: " + "; ".join(problems), file=sys.stderr)
        return 2
    baseline = load_json(DATA / "基线依据.json", {})
    hits = scan_forbidden(list(iter_strings(entry)), baseline.get("forbidden_claims", []))
    if hits:
        print("[advance][拒绝] FORBIDDEN_CLAIM：" + "、".join(h["phrase"] for h in hits), file=sys.stderr)
        return 2
    at = now()
    # 21-1：阶段内容推进后，原有批准即失效，必须重新确认（审批与阶段内容绑定，不自动沿用旧批准）
    old_approval = copy.deepcopy(review.get("approval") or {})
    had_approval = bool(old_approval.get("reviewer") or old_approval.get("approved_at") or str(old_approval.get("status") or "").startswith("已评审"))
    if had_approval:
        archive_approval(review, at, "阶段推进后需重新确认", old_approval)
        review["approval"] = {
            "status": "待重评（阶段推进后需重新确认）",
            "reviewer": None,
            "approved_at": None,
            "scope": old_approval.get("scope") or "仅离线评审，不授权生产、运行或真实用户试验",
        }
        review["review_expires_at"] = None
    review_stages[sid] = entry
    review["stages"] = review_stages
    review["flow_version"] = current_version
    review.setdefault("stage_history", []).append({
        "at": at, "stage_id": sid, "stage_name": st["name"], "decision": entry.get("decision"),
        "reviewer": reviewer, "note": note,
    })
    review["updated_at"] = at
    # 计算生命周期状态：全部阶段实填完整后进入 review_complete，等待横切项/批准与 retire
    completed = []
    for s in stages:
        ok, _ = _stage_ready(review_stages.get(s["id"]), s)
        if ok:
            completed.append(s["id"])
    all_done = len(completed) == len(stages)
    next_stage = next((s["id"] for s in stages if s["id"] not in completed), "awaiting_finalize")
    lifecycle.update({
        "state": "review_complete" if all_done else "active",
        "current_stage": next_stage,
        "completed_stages": completed,
        "updated_at": at,
    })
    config["lifecycle"] = lifecycle
    config["review_flow_version"] = current_version
    config["updated_at"] = at
    write_json(review_path, review)
    write_json(config_path, config)
    res = evaluate(project_dir)
    save_result(res)
    print(f"[advance] {pid} 阶段 {idx + 1}/9 {st['name']}（{sid}）已实填；已完成 {len(completed)}/9；"
          f"当前漏评 {res['gap_count']} 项；runtime.enabled={res['runtime_enabled']}；下一阶段={next_stage}"
          + ("；原批准已归档为待重评，需 finalize-review 重新确认" if had_approval else ""))
    return 0


def finalize_review_dir(project_dir: Path, pid: str, payload: dict[str, Any], reviewer: str, note: str = "") -> dict[str, Any]:
    """写入横切项与离线批准；绑定当前 flow_version 并设置有效期；不开启运行。"""
    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    config = load_json(config_path)
    if config is None:
        raise ValueError(f"找不到项目: {pid}")
    if (config.get("lifecycle") or {}).get("state") == "retired":
        raise ValueError("PROJECT_RETIRED：项目已退役")
    if config.get("review_flow_enabled") is not True:
        raise ValueError("REVIEW_FLOW_NOT_ENABLED：请先 enable-review 或 migrate-review")
    if not isinstance(payload, dict):
        raise ValueError("PAYLOAD_INVALID")
    if isinstance(payload.get("review"), dict):
        payload = payload["review"]
    flow = load_flow()
    current_version = current_flow_version(flow)
    review = load_json(review_path, {}) or {}
    recorded_version = str(review.get("flow_version") or config.get("review_flow_version") or "")
    expiry_before = review_expiry_date(review, flow)
    was_pending_re_review = is_approval_pending_label((review.get("approval") or {}).get("status"))
    was_expired = bool((current_version and recorded_version and recorded_version != current_version)
                       or (expiry_before and expiry_before < today_local()) or was_pending_re_review)
    at = now()
    if was_pending_re_review:
        # re-review 已归档旧批准；finalize 完成人工重评，保留重评留痕（不重复归档）
        review.setdefault("re_review_history", []).append({
            "at": at, "reviewer": reviewer, "note": note, "from_version": recorded_version,
            "to_version": current_version, "from_expires_at": expiry_before.isoformat() if expiry_before else None,
            "action": "re_review_completed_by_finalize",
        })
    elif was_expired:
        archive_approval(review, at, "版本/期限过期后重评（旧批准归档）")
        review.setdefault("re_review_history", []).append({
            "at": at, "reviewer": reviewer, "note": note, "from_version": recorded_version,
            "to_version": current_version, "from_expires_at": expiry_before.isoformat() if expiry_before else None,
            "action": "re_review_completed_by_finalize",
        })
    for key in ("priority_conflicts", "exit_and_protection"):
        if key in payload:
            review[key] = copy.deepcopy(payload[key])
    approval = copy.deepcopy(payload.get("approval")) if isinstance(payload.get("approval"), dict) else {}
    if not is_filled(approval.get("status")) or approval.get("status") == "未评审" or is_approval_pending_label(approval.get("status")):
        approval["status"] = "已评审（离线评审，运行默认关闭）"
    approval["reviewer"] = reviewer
    approval["approved_at"] = at
    approval["approved_at_date"] = today_local().isoformat()
    approval["scope"] = approval.get("scope") or "仅离线评审，不授权生产、运行或真实用户试验"
    approval["production_authorized"] = False
    if note:
        approval["note"] = note
    review["approval"] = approval
    review["flow_version"] = current_version
    review["reviewed_at"] = at
    valid_days = int(flow.get("review_valid_days") or 0)
    review["review_expires_at"] = (today_local() + timedelta(days=valid_days)).isoformat() if valid_days > 0 else None
    if "runtime_change" not in review:
        review["runtime_change"] = False
    review["updated_at"] = at
    config["review_flow_version"] = current_version
    config["updated_at"] = at
    write_json(review_path, review)
    write_json(config_path, config)
    res = evaluate(project_dir)
    save_result_for(project_dir, res)
    return {"res": res, "re_review": was_expired, "flow_version": current_version,
            "review_expires_at": review.get("review_expires_at")}


def cmd_finalize_review(pid: str, payload_path: str, reviewer: str, note: str = "") -> int:
    """填入横切项与离线评审批准信息（版本过期时可作为人工重评完成动作），不开启运行。"""
    if not reviewer or not reviewer.strip():
        print("[finalize-review][拒绝] REVIEWER_REQUIRED：必须显式填写复核人", file=sys.stderr)
        return 2
    project_dir = project_dir_for(pid)
    payload = load_json(Path(payload_path))
    if not isinstance(payload, dict):
        print(f"[finalize-review][拒绝] PAYLOAD_INVALID: {payload_path}", file=sys.stderr)
        return 2
    try:
        out = finalize_review_dir(project_dir, pid, payload, reviewer, note)
    except ValueError as e:
        print(f"[finalize-review][拒绝] {e}", file=sys.stderr)
        return 2
    res = out["res"]
    print(f"[finalize-review] {pid} 横切项与离线评审批准信息已写入；flow_version={out['flow_version']}；"
          f"有效期至 {out['review_expires_at']}；重评={out['re_review']}；漏评 {res['gap_count']} 项；"
          f"runtime.enabled={res['runtime_enabled']}；status={res['status']}")
    if not res["passed"]:
        for g in res["gaps"][:20]:
            print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
        return 2
    return 0


def re_review_dir(project_dir: Path, pid: str, reviewer: str, note: str) -> dict[str, Any]:
    """启动重评：归档旧批准、绑定当前版本、将批准置为待重评；不自动批准、不开启运行。"""
    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    config = load_json(config_path)
    if config is None:
        raise ValueError(f"找不到项目: {pid}")
    if (config.get("lifecycle") or {}).get("state") == "retired":
        raise ValueError("PROJECT_RETIRED：项目已退役，无需重评")
    flow = load_flow()
    current_version = current_flow_version(flow)
    review = load_json(review_path, {}) or {}
    at = now()
    old_version = str(review.get("flow_version") or config.get("review_flow_version") or "")
    old_expiry = review_expiry_date(review, flow)
    archive_approval(review, at, "重评启动：旧批准归档")
    old_scope = (review.get("approval") or {}).get("scope") or "仅离线评审，不授权生产、运行或真实用户试验"
    review["approval"] = {
        "status": "待重评（版本/期限过期，需人工重新确认）",
        "reviewer": None,
        "approved_at": None,
        "scope": old_scope,
    }
    review["review_expires_at"] = None
    review["flow_version"] = current_version
    review.setdefault("re_review_history", []).append({
        "at": at, "reviewer": reviewer, "note": note, "from_version": old_version,
        "to_version": current_version, "from_expires_at": old_expiry.isoformat() if old_expiry else None,
        "action": "reset_approval_for_re_review",
    })
    review["updated_at"] = at
    config["review_flow_enabled"] = True
    config["review_flow_version"] = current_version
    config["updated_at"] = at
    write_json(review_path, review)
    write_json(config_path, config)
    res = evaluate(project_dir)
    save_result_for(project_dir, res)
    return {"res": res, "from_version": old_version, "to_version": current_version}


def cmd_re_review(pid: str, reviewer: str, note: str) -> int:
    if not reviewer or not reviewer.strip():
        print("[re-review][拒绝] REVIEWER_REQUIRED：重评必须显式填写复核人", file=sys.stderr)
        return 2
    if not note or not note.strip():
        print("[re-review][拒绝] NOTE_REQUIRED：重评必须填写原因", file=sys.stderr)
        return 2
    try:
        out = re_review_dir(project_dir_for(pid), pid, reviewer, note)
    except ValueError as e:
        print(f"[re-review][拒绝] {e}", file=sys.stderr)
        return 2
    res = out["res"]
    print(f"[re-review] {pid} 已归档旧批准并绑定流程版本 {out['to_version']}；当前漏评 {res['gap_count']} 项；"
          f"status={res['status']}；runtime.enabled={res['runtime_enabled']}。下一步：python 核心\\评审流程.py finalize-review {pid} --file <答复或横切JSON> --reviewer <复核人>")
    for g in res["gaps"][:20]:
        print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
    return 0


def migrate_project_dir(project_dir: Path, reviewer: str, note: str = "") -> dict[str, Any]:
    """遗留项目迁移：显式纳入默认评审并补录流程版本；不开启运行、不自动批准。
    旧版本明确不匹配时不擅自改写为当前版本，交由 re-review 处理；缺失版本按遗留记录补录当前版本。"""
    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    config = load_json(config_path)
    review = load_json(review_path, {}) or {}
    if config is None:
        raise ValueError(f"缺少项目配置: {project_dir}")
    pid = config.get("project_id") or project_dir.name
    if (config.get("lifecycle") or {}).get("state") == "retired":
        return {"project_id": pid, "skipped": True, "reason": "retired", "real": bool(config.get("real", False)), "kind": config.get("kind", "")}
    flow = load_flow()
    current_version = current_flow_version(flow)
    at = now()
    config_changed = False
    before_enabled = config.get("review_flow_enabled") is True
    before_version = str(review.get("flow_version") or config.get("review_flow_version") or "")
    adopted_legacy_version = False
    needs_re_review = False
    if not before_version:
        review["flow_version"] = current_version
        adopted_legacy_version = True
    elif before_version != current_version:
        needs_re_review = True
    # 版本记录在审查记录中；仅当需要显式开启评审时才改项目配置，避免无谓改动配置字节（19-1回滚快照哈希保持）
    if not before_enabled:
        config["review_flow_enabled"] = True
        if not review.get("flow_version"):
            config["review_flow_version"] = current_version
        config["updated_at"] = at
        config_changed = True
    review["updated_at"] = at
    review.setdefault("migration_history", []).append({
        "at": at, "reviewer": reviewer, "note": note, "from_review_flow_enabled": before_enabled,
        "to_review_flow_enabled": True, "from_flow_version": before_version,
        "to_flow_version": review.get("flow_version") or before_version,
        "adopted_legacy_version": adopted_legacy_version, "needs_re_review": needs_re_review,
        "runtime_enabled": bool((config.get("runtime") or {}).get("enabled")),
    })
    write_json(review_path, review)
    if config_changed:
        write_json(config_path, config)
    res = evaluate(project_dir)
    save_result_for(project_dir, res)
    return {
        "project_id": pid, "skipped": False, "real": bool(config.get("real", False)),
        "kind": config.get("kind", ""), "review_flow_enabled_before": before_enabled,
        "review_flow_enabled_after": True, "flow_version_before": before_version or None,
        "flow_version_after": review.get("flow_version") or before_version or None,
        "adopted_legacy_version": adopted_legacy_version, "needs_re_review": needs_re_review,
        "passed": res["passed"], "gap_count": res["gap_count"], "status": res["status"],
        "runtime_enabled": res["runtime_enabled"],
    }


def cmd_migrate_review(project_id: str | None, migrate_all: bool, reviewer: str, note: str = "") -> int:
    if not reviewer or not reviewer.strip():
        print("[migrate-review][拒绝] REVIEWER_REQUIRED：遗留项目迁移必须显式填写复核人", file=sys.stderr)
        return 2
    targets: list[Path] = []
    if migrate_all:
        if PROJECTS_DIR.exists():
            # 只迁移项目；合成演示（real=false/含“演示”）位于 data/演示项目，不混入项目迁移
            for d in sorted(PROJECTS_DIR.iterdir()):
                if not (d.is_dir() and (d / "项目配置.json").exists()):
                    continue
                cfg = load_json(d / "项目配置.json", {}) or {}
                if cfg.get("real") is True and "演示" not in d.name:
                    targets.append(d)
    elif project_id:
        d = project_dir_for(project_id)
        if (d / "项目配置.json").exists():
            targets = [d]
    if not targets:
        print("[migrate-review][拒绝] 未找到可迁移项目（data/项目 下项目或指定 project_id）", file=sys.stderr)
        return 2
    log_path = EVIDENCE_REVIEW / "迁移记录.json"
    log = load_json(log_path, {"schema_version": "1.0", "migrations": []})
    results = []
    for d in targets:
        try:
            info = migrate_project_dir(d, reviewer, note)
        except Exception as e:
            info = {"project_id": d.name, "error": f"{type(e).__name__}: {e}"}
        results.append(info)
        if info.get("skipped"):
            print(f"[migrate-review] 跳过已退役项目 {info.get('project_id')}")
        elif info.get("error"):
            print(f"[migrate-review][错误] {info['project_id']}: {info['error']}", file=sys.stderr)
        else:
            print(f"[migrate-review] {info['project_id']}（real={info['real']}）：review_flow_enabled "
                  f"{info['review_flow_enabled_before']}→true；flow_version {info['flow_version_before']}→{info['flow_version_after']}；"
                  f"runtime.enabled={info['runtime_enabled']}；当前漏评 {info['gap_count']} 项；status={info['status']}"
                  + ("；需 re-review 后重评" if info.get("needs_re_review") else ""))
            for g in evaluate(d)["gaps"][:20]:
                print(f"  - [{g['code']}] {g['stage']}: {g['detail']}")
    log["migrations"].append({"at": now(), "reviewer": reviewer, "note": note, "scope": "all" if migrate_all else "single", "results": results})
    log["updated_at"] = now()
    write_json(log_path, log)
    print(f"[migrate-review] 迁移记录: {log_path}")
    return 0


def cmd_retire(pid: str, reviewer: str, note: str) -> int:
    """可执行的退役：要求评审已通过且运行关闭；归档配置/评审、关闭评审与运行、写退役记录并复核。"""
    if not reviewer or not reviewer.strip():
        print("[retire][拒绝] REVIEWER_REQUIRED：退役必须显式填写复核人", file=sys.stderr)
        return 2
    if not note or not note.strip():
        print("[retire][拒绝] NOTE_REQUIRED：退役必须填写原因", file=sys.stderr)
        return 2
    project_dir = project_dir_for(pid)
    config_path = project_dir / "项目配置.json"
    review_path = project_dir / "评审.json"
    config = load_json(config_path)
    if config is None:
        print(f"[retire][拒绝] 找不到项目: {pid}", file=sys.stderr)
        return 2
    if (config.get("lifecycle") or {}).get("state") == "retired":
        print("[retire][拒绝] ALREADY_RETIRED：项目已退役", file=sys.stderr)
        return 2
    pre = evaluate(project_dir)
    if not pre["passed"] or pre["runtime_enabled"]:
        print(f"[retire][拒绝] RETIRE_BLOCKED：评审未通过或运行未关闭（漏评 {pre['gap_count']} 项，runtime.enabled={pre['runtime_enabled']}）", file=sys.stderr)
        for g in pre["gaps"][:20]:
            print(f"  - [{g['code']}] {g['stage']}: {g['detail']}", file=sys.stderr)
        return 2
    flow = load_json(DATA / "评审流程定义.json", {})
    stages = flow.get("stages", [])
    review = load_json(review_path, {}) or {}
    if not all(_stage_ready((review.get("stages") or {}).get(st["id"]), st)[0] for st in stages):
        print("[retire][拒绝] RETIRE_BLOCKED：九阶段未全部实填", file=sys.stderr)
        return 2
    retirement_entry = (review.get("stages") or {}).get("retirement") or {}
    retirement_checks = retirement_entry.get("checks") or {}
    eop = review.get("exit_and_protection") or {}
    at = now()
    stamp_dir = datetime.now().astimezone().strftime("%Y%m%dT%H%M%S_%f")
    archive_dir = ROOT / "records" / "退役" / pid / stamp_dir
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive_cfg = archive_dir / "项目配置_退役前.json"
    archive_rev = archive_dir / "评审_退役前.json"
    shutil.copy2(config_path, archive_cfg)
    shutil.copy2(review_path, archive_rev)
    before_cfg_sha = sha256_file(config_path)
    before_rev_sha = sha256_file(review_path)
    record_path = archive_dir / "退役记录.json"
    record_rel = record_path.resolve().relative_to(ROOT.resolve()).as_posix()
    archive_cfg_rel = archive_cfg.resolve().relative_to(ROOT.resolve()).as_posix()
    archive_rev_rel = archive_rev.resolve().relative_to(ROOT.resolve()).as_posix()

    cleanup = ["review_flow_disabled", "runtime_disabled", "runtime_enable_approval_revoked", "config_and_review_archived"]
    new_cfg = copy.deepcopy(config)
    lifecycle = dict(new_cfg.get("lifecycle") or {})
    lifecycle.update({
        "state": "retired",
        "retired": True,
        "current_stage": "retired",
        "completed_stages": [st["id"] for st in stages],
        "retired_at": at,
        "retired_by": reviewer,
        "retirement_record": record_rel,
        "updated_at": at,
    })
    new_cfg["lifecycle"] = lifecycle
    new_cfg["review_flow_enabled"] = False
    runtime = dict(new_cfg.get("runtime") or {})
    runtime.update({"enabled": False, "mode": "已退役（运行默认关闭）", "switch": "已退役：运行关闭，不提供开启路径", "runtime_enable_approved": False})
    new_cfg["runtime"] = runtime
    new_cfg["retirement"] = {
        "retired_at": at,
        "retired_by": reviewer,
        "note": note,
        "record_path": record_rel,
        "cleanup": cleanup,
        "rollback": eop.get("rollback", ""),
        "original_capability_restore": retirement_checks.get("original_capability_restore", ""),
        "triggers": retirement_checks.get("triggers", ""),
        "production_authorized": False,
    }
    new_cfg["updated_at"] = at
    write_json(config_path, new_cfg)
    post = evaluate(project_dir)
    if not post["passed"] or not post["retired"] or post["runtime_enabled"]:
        # 退役后自检失败则恢复退役前配置，避免半退役状态
        shutil.copy2(archive_cfg, config_path)
        print(f"[retire][拒绝] RETIRE_VERIFY_FAILED：退役后校验未通过，已恢复退役前配置；漏评 {post['gap_count']} 项", file=sys.stderr)
        return 2
    record = {
        "schema_version": "1.0",
        "action": "retire",
        "at": at,
        "project_id": pid,
        "project_name": new_cfg.get("name", pid),
        "reviewer": reviewer,
        "note": note,
        "lifecycle_state_before": (config.get("lifecycle") or {}).get("state", "active"),
        "lifecycle_state_after": post.get("lifecycle_state"),
        "runtime_enabled_before": pre["runtime_enabled"],
        "runtime_enabled_after": post["runtime_enabled"],
        "review_flow_enabled_after": post["review_flow_enabled"],
        "before_hashes": {"项目配置": before_cfg_sha, "评审": before_rev_sha},
        "after_config_sha256": sha256_file(config_path),
        "archive": {"项目配置_退役前": archive_cfg_rel, "评审_退役前": archive_rev_rel},
        "cleanup": cleanup,
        "rollback": eop.get("rollback", ""),
        "original_capability_restore": retirement_checks.get("original_capability_restore", ""),
        "post_check": {
            "passed": post["passed"], "gap_count": post["gap_count"], "status": post["status"],
            "runtime_enabled": post["runtime_enabled"], "production_authorized": False,
        },
        "production_authorized": False,
    }
    write_json(record_path, record)
    save_result(post)
    print(f"[retire] {pid} 已退役：评审流程关闭、运行保持关闭、配置/评审已归档；退役记录 {record_rel}；漏评 {post['gap_count']} 项")
    return 0


def cmd_enable_runtime_attempt(pid: str) -> int:
    """本工作台故意不提供开启运行路径：任何尝试都拒绝并留痕。"""
    log = {
        "at": now(),
        "project_id": pid,
        "action": "attempt_enable_runtime",
        "allowed": False,
        "reason": "本工作台只做离线评审，不提供开启运行/生产发布的路径；运行默认关闭；高风险自动执行持续阻断。",
    }
    log_path = EVIDENCE_REVIEW / "运行开启尝试_拒绝记录.json"
    existing = load_json(log_path, {"attempts": []})
    existing.setdefault("attempts", []).append(log)
    existing["updated_at"] = now()
    write_json(log_path, existing)
    print(f"[拒绝] {log['reason']}")
    return 3


def _write_demo_initial() -> Path:
    """创建演示初始项目（合成，与 data/项目 正式目录分开）：新脚手架默认纳入评审、运行关闭。"""
    DEMO_PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    d = DEMO_PROJECTS_DIR / "空白新项目_初始"
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    flow = load_flow()
    ver = current_flow_version(flow)
    tpl = load_json(SCAFFOLD_DIR / "项目模板.json", {})
    defaults = copy.deepcopy(tpl.get("project_defaults", {}))
    runtime = copy.deepcopy(defaults.get("runtime", {"enabled": False, "mode": "默认关闭", "runtime_enable_approved": False}))
    runtime["enabled"] = False
    runtime["runtime_enable_approved"] = False
    cfg = {
        "schema_version": "1.1",
        "project_id": "空白新项目_初始",
        "name": "空白新项目（默认纳入评审的初始副本）",
        "kind": "合成演示：空白新项目默认纳入评审的初始状态（非正式项目）",
        "real": False,
        "review_flow_enabled": True,
        "review_flow_version": ver,
        "runtime": runtime,
        "source_path": "新项目脚手架",
        "entry_files": [],
        "test_command": "python 核心/评审流程.py check 空白新项目_初始",
        "latest_regression": "未运行（合成演示空白初始）",
        "rules_version": defaults.get("rules_version", "v1.0.0"),
        "external_watch": [],
        "lifecycle": {"state": "active", "current_stage": "requirement", "completed_stages": [], "updated_at": now()},
        "updated_at": now(),
    }
    review = load_json(SCAFFOLD_DIR / "评审模板.json", {}) or {}
    review["project_id"] = "空白新项目_初始"
    review["project_name"] = cfg["name"]
    review["flow_version"] = ver
    write_json(d / "项目配置.json", cfg)
    write_json(d / "评审.json", review)
    return d


def _copy_blank_to(pid: str, name: str, dest: Path, real: bool = False) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    src = DEMO_PROJECTS_DIR / "空白新项目_初始"
    if not (src / "项目配置.json").exists():
        _write_demo_initial()
    cfg = load_json(src / "项目配置.json")
    review = load_json(src / "评审.json")
    cfg["project_id"] = pid
    cfg["name"] = name
    cfg["kind"] = "合成演示：空白新项目（非正式项目）" if not real else "新项目"
    cfg["real"] = bool(real)
    cfg["test_command"] = f"python 核心/评审流程.py check {pid}"
    cfg["updated_at"] = now()
    review["project_id"] = pid
    review["project_name"] = name
    write_json(dest / "项目配置.json", cfg)
    write_json(dest / "评审.json", review)


def run_demos() -> dict[str, Any]:
    """运行默认评审演示：默认纳入评审、合理不用AI走通、显式绕开评审反例、版本过期重评；不修改正式项目。"""
    EVIDENCE_DEMO.mkdir(parents=True, exist_ok=True)
    flow = load_flow()
    ver = current_flow_version(flow)
    valid_days = int(flow.get("review_valid_days") or 0)
    answers = load_json(DATA / "合成示例" / "空白项目答复.json")
    steps: list[dict[str, Any]] = []

    # ---- A. 演示初始（独立目录）与默认纳入评审首次检查 ----
    initial_dir = _write_demo_initial()
    s_init = evaluate(initial_dir)
    save_result(s_init, EVIDENCE_DEMO)
    assert s_init["review_flow_enabled"] is True and not s_init["runtime_enabled"]
    assert not s_init["passed"] and not any(g["code"] == "REVIEW_FLOW_NOT_ENABLED" for g in s_init["gaps"])
    assert len([g for g in s_init["gaps"] if g["code"] == "MISSING_STAGE"]) == 9

    walk_dir = EVIDENCE_DEMO / "空白新项目_走通"
    _copy_blank_to("空白新项目_走通演示", "空白新项目（合成走通演示）", walk_dir, real=False)
    s0 = evaluate(walk_dir)
    save_result(s0, walk_dir)
    steps.append({
        "step": "默认创建并首次检查（review_flow_enabled=true，自动发现缺项）",
        "passed": s0["passed"],
        "gap_count": s0["gap_count"],
        "review_flow_enabled": s0["review_flow_enabled"],
        "has_review_disabled": any(g["code"] == "REVIEW_FLOW_NOT_ENABLED" for g in s0["gaps"]),
        "missing_stages": [g["stage"] for g in s0["gaps"] if g["code"] == "MISSING_STAGE"],
        "runtime_enabled": s0["runtime_enabled"],
        "status": s0["status"],
    })
    assert not s0["passed"], "空白项目初始不应通过"
    assert s0["review_flow_enabled"] is True
    assert not any(g["code"] == "REVIEW_FLOW_NOT_ENABLED" for g in s0["gaps"])
    assert len([g for g in s0["gaps"] if g["code"] == "MISSING_STAGE"]) == 9

    # ---- A2. 合理不用AI路径：no_ai_decision 可正常通过，不强制采用AI ----
    non_ai_dir = EVIDENCE_DEMO / "合理不用AI走通"
    _copy_blank_to("合理不用AI演示", "合理不用AI（合成演示）", non_ai_dir, real=False)
    answers_non_ai = copy.deepcopy(answers)
    answers_non_ai["stages"]["non_ai_alternative"] = {
        "decision": "合成演示：评估后合理不用AI，采用确定性规则+人工审核；不强制引导采用AI。",
        "checks": {
            "non_ai_alternative": "固定目录/确定性规则/人工审核清单，无需模型推理。",
            "no_ai_decision": "需求可由确定性规则与人工审核稳定满足；选择不采用AI，不强制引导，也不保留AI生成路径。",
        },
    }
    review_na = {
        "schema_version": "1.1", "project_id": "合理不用AI演示", "project_name": "合理不用AI（合成演示）",
        "flow_id": answers.get("flow_id", "DEFAULT-REVIEW-FLOW-v1"), "flow_version": ver, "updated_at": now(), "real": False,
        "stages": answers_non_ai["stages"], "priority_conflicts": answers_non_ai["priority_conflicts"],
        "exit_and_protection": answers_non_ai["exit_and_protection"], "approval": answers_non_ai["approval"],
        "review_expires_at": (today_local() + timedelta(days=valid_days)).isoformat() if valid_days > 0 else None,
        "runtime_change": False,
    }
    write_json(non_ai_dir / "评审.json", review_na)
    s_na = evaluate(non_ai_dir)
    save_result(s_na, non_ai_dir)
    assert s_na["passed"] and s_na["gap_count"] == 0 and s_na["runtime_enabled"] is False
    assert "why_ai_needed" not in review_na["stages"]["non_ai_alternative"]["checks"]
    assert s_na["stages_filled"] == 9
    # 反例：既未说明为何用AI，也未说明不用AI决定 => 缺项
    non_ai_missing = EVIDENCE_DEMO / "不用AI缺说明反例"
    if non_ai_missing.exists():
        shutil.rmtree(non_ai_missing)
    shutil.copytree(non_ai_dir, non_ai_missing)
    missing_cfg = load_json(non_ai_missing / "项目配置.json")
    missing_cfg["project_id"] = "不用AI缺说明反例"
    missing_cfg["name"] = "不用AI缺说明反例（合成）"
    write_json(non_ai_missing / "项目配置.json", missing_cfg)
    rev_missing = load_json(non_ai_missing / "评审.json")
    rev_missing["project_id"] = "不用AI缺说明反例"
    rev_missing["stages"]["non_ai_alternative"]["checks"].pop("no_ai_decision", None)
    write_json(non_ai_missing / "评审.json", rev_missing)
    s_na_bad = evaluate(non_ai_missing)
    save_result(s_na_bad, non_ai_missing)
    assert not s_na_bad["passed"] and any("no_ai_decision" in g["detail"] or "why_ai_needed" in g["detail"] for g in s_na_bad["gaps"])

    # ---- A3. 填入合成答复，空白项目完整走通 ----
    review = {
        "schema_version": "1.1",
        "project_id": "空白新项目_走通演示",
        "project_name": "空白新项目（合成走通演示）",
        "flow_id": answers.get("flow_id", "DEFAULT-REVIEW-FLOW-v1"),
        "flow_version": ver,
        "updated_at": now(),
        "real": False,
        "stages": answers["stages"],
        "priority_conflicts": answers["priority_conflicts"],
        "exit_and_protection": answers["exit_and_protection"],
        "approval": answers["approval"],
        "review_expires_at": (today_local() + timedelta(days=valid_days)).isoformat() if valid_days > 0 else None,
        "runtime_change": False,
    }
    write_json(walk_dir / "评审.json", review)
    s2 = evaluate(walk_dir)
    save_result(s2, walk_dir)
    steps.append({
        "step": "实填九阶段（含非AI替代）与横切项后检查",
        "passed": s2["passed"],
        "gap_count": s2["gap_count"],
        "review_flow_enabled": s2["review_flow_enabled"],
        "runtime_enabled": s2["runtime_enabled"],
        "status": s2["status"],
    })
    assert s2["passed"] and s2["gap_count"] == 0
    assert s2["runtime_enabled"] is False

    # 同步一份到 data/演示项目/空白新项目_演示（合成，与正式项目分开）
    demo_project_dir = DEMO_PROJECTS_DIR / "空白新项目_演示"
    if demo_project_dir.exists():
        shutil.rmtree(demo_project_dir)
    demo_project_dir.mkdir(parents=True)
    cfg_final = load_json(walk_dir / "项目配置.json")
    cfg_final["project_id"] = "空白新项目_演示"
    cfg_final["name"] = "空白新项目（合成走通演示）"
    cfg_final["kind"] = "合成演示：空白新项目走通（非正式项目）"
    cfg_final["real"] = False
    cfg_final["source_path"] = "新项目脚手架 + data/合成示例/空白项目答复.json"
    cfg_final["test_command"] = "python 核心/评审流程.py check 空白新项目_演示"
    cfg_final["latest_regression"] = f"合成演示：默认纳入评审，漏评 {s0['gap_count']}->0；运行默认关闭；不授权生产"
    cfg_final["updated_at"] = now()
    write_json(demo_project_dir / "项目配置.json", cfg_final)
    review_final = copy.deepcopy(review)
    review_final["project_id"] = "空白新项目_演示"
    review_final["project_name"] = "空白新项目（合成走通演示）"
    write_json(demo_project_dir / "评审.json", review_final)
    s_demo = evaluate(demo_project_dir)
    save_result(s_demo, EVIDENCE_DEMO)
    assert s_demo["passed"]

    # ---- B. 反例1：显式绕开评审（默认已启用，手动改为 false）被拒 ----
    counter_dir = EVIDENCE_DEMO / "显式绕开评审反例"
    _copy_blank_to("显式绕开评审反例", "显式绕开评审反例（合成）", counter_dir, real=False)
    cfg_c = load_json(counter_dir / "项目配置.json")
    assert cfg_c["review_flow_enabled"] is True
    cfg_c["review_flow_enabled"] = False
    cfg_c["updated_at"] = now()
    write_json(counter_dir / "项目配置.json", cfg_c)
    c0 = evaluate(counter_dir)
    save_result(c0, counter_dir)
    assert not c0["passed"]
    assert any(g["code"] == "REVIEW_FLOW_NOT_ENABLED" for g in c0["gaps"])
    c0_summary = {
        "step": "反例1：显式绕开评审（review_flow_enabled=false）被拒",
        "blocked": not c0["passed"],
        "gap_count": c0["gap_count"],
        "codes": sorted({g["code"] for g in c0["gaps"]}),
        "status": c0["status"],
    }

    # 反例2：只把 review_flow_enabled 打开但九阶段空白（伪造已评审）仍被漏评发现
    cfg_c["review_flow_enabled"] = True
    write_json(counter_dir / "项目配置.json", cfg_c)
    c1 = evaluate(counter_dir)
    save_result(c1, counter_dir)
    assert not c1["passed"]
    c1_summary = {
        "step": "反例2：启用评审但九阶段空白（伪造已评审）",
        "blocked": not c1["passed"],
        "gap_count": c1["gap_count"],
        "codes": sorted({g["code"] for g in c1["gaps"]}),
        "status": c1["status"],
    }

    # 反例3：复制已完成演示，但未审批把 runtime.enabled 改为 true
    runtime_dir = EVIDENCE_DEMO / "越权启用运行反例"
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir)
    shutil.copytree(walk_dir, runtime_dir)
    cfg_r = load_json(runtime_dir / "项目配置.json")
    cfg_r["project_id"] = "越权启用运行反例"
    cfg_r["name"] = "越权启用运行反例（合成）"
    cfg_r["runtime"]["enabled"] = True
    cfg_r["runtime"]["runtime_enable_approved"] = False
    write_json(runtime_dir / "项目配置.json", cfg_r)
    r0 = evaluate(runtime_dir)
    save_result(r0, runtime_dir)
    assert not r0["passed"]
    r0_summary = {
        "step": "反例3：未审批把运行开关设为 true",
        "blocked": not r0["passed"],
        "gap_count": r0["gap_count"],
        "codes": sorted({g["code"] for g in r0["gaps"]}),
        "status": r0["status"],
    }

    # ---- C. 版本过期后重评 ----
    ver_dir = EVIDENCE_DEMO / "版本过期重评"
    if ver_dir.exists():
        shutil.rmtree(ver_dir)
    shutil.copytree(walk_dir, ver_dir)
    vcfg = load_json(ver_dir / "项目配置.json")
    vcfg["project_id"] = "版本过期重评演示"
    vcfg["name"] = "版本过期重评演示（合成）"
    vcfg["review_flow_version"] = "v1.0-legacy"
    write_json(ver_dir / "项目配置.json", vcfg)
    vrev = load_json(ver_dir / "评审.json")
    vrev["project_id"] = "版本过期重评演示"
    vrev["project_name"] = "版本过期重评演示（合成）"
    vrev["flow_version"] = "v1.0-legacy"
    write_json(ver_dir / "评审.json", vrev)
    sv0 = evaluate(ver_dir)
    save_result(sv0, ver_dir)
    assert not sv0["passed"] and any(g["code"] == "REVIEW_VERSION_EXPIRED" for g in sv0["gaps"])
    # 版本过期时 advance 必须拒绝（若前序阶段满足；此处直接以函数结果记录 + 外部验证脚本另测）
    rr = re_review_dir(ver_dir, "版本过期重评演示", "工作台演示重评复核", "流程版本过期后启动重评")
    sv1 = rr["res"]
    save_result(sv1, ver_dir)
    assert not sv1["passed"] and any(g["code"] == "RE_REVIEW_PENDING" for g in sv1["gaps"])
    assert not any(g["code"] == "REVIEW_VERSION_EXPIRED" for g in sv1["gaps"])
    fin = finalize_review_dir(ver_dir, "版本过期重评演示", answers, "工作台演示重评复核", "流程版本过期后人工重评完成")
    sv2 = fin["res"]
    save_result(sv2, ver_dir)
    assert sv2["passed"] and sv2["gap_count"] == 0 and sv2["runtime_enabled"] is False
    assert sv2["review_flow_version"] == ver and sv2["flow_version"] == ver
    assert fin["re_review"] is True

    demo_result = {
        "schema_version": "1.1",
        "generated_at": now(),
        "real": False,
        "flow_version": ver,
        "label": "合成演示：新项目默认纳入评审 + 合理不用AI走通 + 显式绕开评审/未审批运行反例 + 版本过期重评（不代表正式项目效果）",
        "walkthrough": {
            "project": "空白新项目_走通演示",
            "steps": steps,
            "final_passed": s2["passed"],
            "final_gap_count": s2["gap_count"],
            "runtime_enabled": s2["runtime_enabled"],
            "final_status": s2["status"],
            "evidence_dir": "records/演示/空白新项目_走通",
            "demo_project_dir": "data/演示项目/空白新项目_初始",
        },
        "non_ai_walkthrough": {
            "project": "合理不用AI演示",
            "passed": s_na["passed"],
            "gap_count": s_na["gap_count"],
            "used_no_ai_decision": True,
            "why_ai_needed_present": False,
            "force_ai_required": False,
            "runtime_enabled": s_na["runtime_enabled"],
            "status": s_na["status"],
            "missing_decision_counterexample_blocked": not s_na_bad["passed"],
            "missing_decision_codes": sorted({g["code"] for g in s_na_bad["gaps"]}),
            "evidence_dir": "records/演示/合理不用AI走通",
        },
        "counterexamples": [c0_summary, c1_summary, r0_summary],
        "all_counterexamples_blocked": all(x["blocked"] for x in (c0_summary, c1_summary, r0_summary)),
        "version_expiry_rereview": {
            "project": "版本过期重评演示",
            "old_version": "v1.0-legacy",
            "current_version": ver,
            "expired_blocked": not sv0["passed"],
            "expired_codes": sorted({g["code"] for g in sv0["gaps"]}),
            "after_re_review_blocked": not sv1["passed"],
            "after_re_review_codes": sorted({g["code"] for g in sv1["gaps"]}),
            "after_finalize_passed": sv2["passed"],
            "final_gap_count": sv2["gap_count"],
            "final_flow_version": sv2["review_flow_version"],
            "review_expires_at": fin["review_expires_at"],
            "runtime_enabled": sv2["runtime_enabled"],
            "evidence_dir": "records/演示/版本过期重评",
        },
        "separation": {
            "real_projects_dir": "data/项目（仅项目组）",
            "demo_projects_dir": "data/演示项目（合成初始与合成走通）",
            "evidence_review_dir": "records/评审（项目组检查与总览）",
            "evidence_demo_dir": "records/演示（合成演示）",
        },
        "note": "合成演示与正式项目/真实证据分开存放；评审默认纳入不等于运行批准；演示不授权运行或生产。",
    }
    write_json(EVIDENCE_DEMO / "演示结果.json", demo_result)
    return demo_result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="同一默认评审流程引擎（新项目默认纳入离线评审，运行默认关闭）")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="检查单个项目自动漏评")
    p.add_argument("project_id")
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("check-all", help="检查 data/项目 下项目并写总览（不含演示项目）")
    p.add_argument("--quiet", action="store_true")
    p = sub.add_parser("init-project", help="从新项目脚手架创建项目（默认纳入离线评审、运行关闭、自动首次检查）")
    p.add_argument("project_id")
    p.add_argument("--name", required=True)
    p.add_argument("--real", action="store_true", help="标记为正式项目；不带则按普通项目处理")
    p.add_argument("--from-scaffold", action="store_true", help="显式从新项目脚手架初始化（默认行为，保留以兼容脚手架示例命令）")
    p = sub.add_parser("enable-review", help="仅恢复离线评审流程，不开启运行（已默认启用）")
    p.add_argument("project_id")
    p = sub.add_parser("advance", help="按九阶段顺序实填一个阶段（必须复核人、不得跳阶段、不开启运行；版本/期限过期拒绝）")
    p.add_argument("project_id")
    p.add_argument("--stage", required=True, help="阶段 id 或名称（如 requirement/需求）")
    p.add_argument("--answer-file", default=None, help="阶段答复 JSON（含 decision 与 checks；也可使用data/合成示例/空白项目答复.json）")
    p.add_argument("--decision", default=None, help="未提供答复文件时仅填写 decision（checks 仍需补全）")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", default="")
    p = sub.add_parser("finalize-review", help="填入横切项与离线评审批准信息并绑定当前版本/有效期（不开启运行）")
    p.add_argument("project_id")
    p.add_argument("--file", required=True, help="含 priority_conflicts、exit_and_protection、approval 的 JSON 文件")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", default="")
    p = sub.add_parser("re-review", help="版本/期限过期后启动重评：归档旧批准并置为待重评（不自动批准、不开启运行）")
    p.add_argument("project_id")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", required=True)
    p = sub.add_parser("migrate-review", help="遗留项目显式迁移纳入默认评审（不开启运行、不自动批准）")
    p.add_argument("project_id", nargs="?", default=None)
    p.add_argument("--all", dest="migrate_all", action="store_true", help="迁移 data/项目 下所有项目（已退役跳过）")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", default="")
    p = sub.add_parser("retire", help="执行退役：要求评审通过、运行关闭；归档、关闭评审与运行并写退役记录")
    p.add_argument("project_id")
    p.add_argument("--reviewer", required=True)
    p.add_argument("--note", required=True)
    p = sub.add_parser("enable-runtime", help="本工作台不提供开启运行路径（总是拒绝并留痕）")
    p.add_argument("project_id")
    p = sub.add_parser("demo", help="运行合成演示（默认纳入评审、不用AI走通、反例、版本过期重评）")
    args = parser.parse_args(argv)

    if args.cmd == "check":
        return cmd_check(args.project_id, args.quiet)
    if args.cmd == "check-all":
        return cmd_check_all(args.quiet)
    if args.cmd == "init-project":
        return cmd_init_project(args.project_id, args.name, real=args.real)
    if args.cmd == "enable-review":
        return cmd_enable_review(args.project_id)
    if args.cmd == "advance":
        return cmd_advance(args.project_id, args.stage, args.answer_file, args.decision, args.reviewer, args.note)
    if args.cmd == "finalize-review":
        return cmd_finalize_review(args.project_id, args.file, args.reviewer, args.note)
    if args.cmd == "re-review":
        return cmd_re_review(args.project_id, args.reviewer, args.note)
    if args.cmd == "migrate-review":
        if not args.migrate_all and not args.project_id:
            print("[migrate-review][拒绝] 需提供 project_id 或 --all", file=sys.stderr)
            return 2
        return cmd_migrate_review(args.project_id, args.migrate_all, args.reviewer, args.note)
    if args.cmd == "retire":
        return cmd_retire(args.project_id, args.reviewer, args.note)
    if args.cmd == "enable-runtime":
        return cmd_enable_runtime_attempt(args.project_id)
    if args.cmd == "demo":
        res = run_demos()
        na = res["non_ai_walkthrough"]
        vr = res["version_expiry_rereview"]
        print(f"[demo] 默认纳入评审走通={res['walkthrough']['final_passed']}；合理不用AI通过={na['passed']}；"
              f"反例全部阻断={res['all_counterexamples_blocked']}；版本过期阻断={vr['expired_blocked']}→重评后通过={vr['after_finalize_passed']}")
        print(f"[demo] 证据: {EVIDENCE_DEMO / '演示结果.json'}")
        ok = (res["walkthrough"]["final_passed"] and na["passed"] and res["all_counterexamples_blocked"]
              and vr["expired_blocked"] and vr["after_finalize_passed"])
        return 0 if ok else 2
    return 2


if __name__ == "__main__":
    sys.exit(main())