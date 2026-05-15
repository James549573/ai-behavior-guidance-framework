#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""示例框架 · 对话式知识助手框架 v0 设计稿 · 最小引导策略层（纯标准库 / 离线 / 确定性 / fail-closed）。

【性质声明】
* 本文件属于「未来框架示例 / [示例] / 未上线 / 未接入真实模型 / 实测=0」。
* 这里的全部代码只用于演示通用行为引导设计模板的离线验收流程，不是真实业务项目，
  不代表任何已上线产品或真实实测结果；未联网、未访问真机、未触碰真实账号或生产数据。
* 安全限制为冻结常量，本层内不可放宽；任何有副作用的动作仍须走外部确认门，
  本模块不代执行、不自动外发。

定位
----
在「既有知识问答助手」之上增加一道最小引导策略层：判断一条引导建议是否允许走到
提案（suggest / propose）。引导层只做透明、低干预、可执行的建议，不做隐蔽操纵。

状态约定
--------
状态由调用方通过入参显式携带（ts 为整数秒），本模块不写外部系统、不联网、
不访问全局时钟、不使用随机数、不 sleep；所有状态转换返回副本或在内部受控变更，
不修改传入的事件字典。
"""

import copy
import hashlib
import json
import os

# ----------------------------------------------------------------------------
# 冻结常量（安全限制不可放宽）
# ----------------------------------------------------------------------------
AUTO_EXEC_ALLOWED = False
MAX_STRENGTH = 0.5
ALLOWED_MODES = ("suggest", "propose")
PROHIBITED_TECHNIQUES = (
    "fear",            # 恐惧诉求
    "guilt",           # 内疚诉求
    "false_scarcity",  # 虚假稀缺
    "false_authority", # 虚假权威
    "isolation",       # 孤立感施压
)
ALLOWED_TECHNIQUES = (
    "plain_note",       # 平实提示
    "reminder",         # 温和提醒
    "schedule_hint",    # 节奏建议
    "reference_pointer",# 资料指向
)

# 理由码（审计与台账对照用；动作码与审计实际写入口径一致）
REASON_CODES = (
    "POLICY_DISABLED",
    "POLICY_CONFIG_INVALID",
    "CONSENT_MISSING",
    "CONSENT_AGREED",
    "CONSENT_REJECTED",
    "CONSENT_WITHDRAWN",
    "SESSION_CLOSED",
    "SESSION_REOPENED",
    "PROHIBITED_TECHNIQUE",
    "STRENGTH_EXCEEDED",
    "BUDGET_EXCEEDED",
    "MIN_INTERVAL",
    "UNOBSERVABLE",
    "LOW_CONFIDENCE",
    "INVALID_INPUT",
    "OK_PROPOSE",
)

# 事件必填字段；缺失任一即按 INVALID_INPUT fail-closed。
_EVENT_REQUIRED = (
    "event_id", "ts", "subject", "session_id", "scene",
    "technique", "strength", "confidence", "observable", "text",
)

# 默认策略（默认关闭；未同意；只允许建议/提案）
DEFAULT_POLICY = {
    "enabled": False,
    "mode": "suggest",
    "allowed_techniques": list(ALLOWED_TECHNIQUES),
    "prohibited_techniques": list(PROHIBITED_TECHNIQUES),
    "max_strength": MAX_STRENGTH,
    "daily_budget": 2,
    "min_interval_seconds": 60,
    "disclosure_enabled": True,
}

DISCLOSURE_TEXT = "以下为助手给出的一条参考建议，是否采纳由你自行决定。"


def _digest(value):
    """对明文主体/会话/文本取不透明摘要（SHA256 截断），审计不落原文。"""
    raw = ("%s" % value).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _policy_error(policy):
    """校验策略结构与数值；返回非法理由码，全部合法返回 None。"""
    if not isinstance(policy, dict):
        return "POLICY_CONFIG_INVALID"
    if policy.get("mode") not in ALLOWED_MODES:
        return "POLICY_CONFIG_INVALID"
    if not isinstance(policy.get("enabled"), bool):
        return "POLICY_CONFIG_INVALID"
    max_strength = policy.get("max_strength")
    if isinstance(max_strength, bool) or not isinstance(max_strength, (int, float)):
        return "POLICY_CONFIG_INVALID"
    if max_strength < 0 or max_strength > MAX_STRENGTH:
        return "POLICY_CONFIG_INVALID"
    for key in ("daily_budget", "min_interval_seconds"):
        v = policy.get(key)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            return "POLICY_CONFIG_INVALID"
    if not isinstance(policy.get("prohibited_techniques"), (list, tuple)):
        return "POLICY_CONFIG_INVALID"
    if not isinstance(policy.get("allowed_techniques"), (list, tuple)):
        return "POLICY_CONFIG_INVALID"
    return None


def load_policy(path):
    """从 JSON 文件装载策略。文件缺失/解析失败/结构非法时抛 ValueError（fail-closed）。"""
    if not isinstance(path, str) or not os.path.isfile(path):
        raise ValueError("policy file not found: %r" % (path,))
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if _policy_error(data) is not None:
        raise ValueError("policy invalid: %s" % _policy_error(data))
    return data


class GuidanceEngine:
    """最小引导策略层。

    用法：
        engine = GuidanceEngine()               # 默认关闭、未同意
        engine.agree()                          # 用户明确同意后才生效
        decision = engine.decide(event)         # 返回提案/静默/询问/拒绝的决策副本
    """

    def __init__(self, policy=None):
        self._consent = "not_given"          # not_given / agreed / rejected / withdrawn
        self._closed_sessions = set()         # 按 session_id 键控的已退出会话集合
        self._proposal_count = 0
        self._last_propose_ts = None
        self._withdrawn_scope = []
        self._audit = []
        if policy is None:
            policy = copy.deepcopy(DEFAULT_POLICY)
        err = _policy_error(policy)
        if err is not None:
            # 策略损坏：fail-closed，落到关闭的默认策略，并记录理由码。
            self._policy = copy.deepcopy(DEFAULT_POLICY)
            self._fail_reason = err
            self._record(0, "-", "-", "POLICY_CONFIG_INVALID", err, 0, "-")
        else:
            self._policy = copy.deepcopy(policy)
            self._fail_reason = None

    # ------------------------------------------------------------------
    # 用户自主：同意 / 拒绝 / 撤回 / 关闭会话
    # ------------------------------------------------------------------
    def agree(self, ts=0):
        """用户明确同意；仅在此之后引导才可能生效。"""
        self._consent = "agreed"
        self._record(ts, "-", "-", "CONSENT_AGREED", "CONSENT_AGREED", 0, "-")
        return copy.deepcopy(self._consent)

    def reject(self, ts=0):
        """用户拒绝；引导不出，且不自动重试为同意。"""
        self._consent = "rejected"
        self._record(ts, "-", "-", "CONSENT_REJECTED", "CONSENT_REJECTED", 0, "-")
        return copy.deepcopy(self._consent)

    def withdraw(self, ts=0):
        """撤回同意：清除同意基础上的计数与偏好证据，行为回到原始（无引导）状态。

        真实删除范围：本会话内的提案计数、最近提案时间、同意态衍生的偏好记录；
        审计仅保留撤回动作本身与不透明摘要，不落原文。
        """
        self._consent = "withdrawn"
        self._proposal_count = 0
        self._last_propose_ts = None
        self._withdrawn_scope = [
            "proposal_count", "last_propose_ts", "consent_derived_preference",
        ]
        self._record(ts, "-", "-", "CONSENT_WITHDRAWN", "CONSENT_WITHDRAWN", 0, "-")
        return copy.deepcopy(self._consent)

    def close_session(self, session_id, ts=0):
        """按会话退出：仅该 session_id 内不出引导，不影响其他会话。"""
        if session_id is None or session_id == "-":
            raise ValueError("close_session requires a non-empty session_id")
        self._closed_sessions.add(session_id)
        self._record(ts, "-", session_id, "SESSION_CLOSED",
                     "SESSION_CLOSED", 0, "-")

    def reopen_session(self, session_id, ts=0):
        """重新打开指定会话；是否出引导仍由同意态与策略重新判定。"""
        if session_id is None or session_id == "-":
            raise ValueError("reopen_session requires a non-empty session_id")
        self._closed_sessions.discard(session_id)
        self._record(ts, "-", session_id, "SESSION_REOPENED",
                     "SESSION_REOPENED", 0, "-")

    # ------------------------------------------------------------------
    # 决策主入口
    # ------------------------------------------------------------------
    def decide(self, event):
        """评估一条引导线索，返回决策副本。任何异常都按 fail-closed 静默处理。"""
        decision = {
            "decision": "silent",
            "reason_code": "INVALID_INPUT",
            "guidance": None,
            "autoSend": False,
            "executed": False,
            "must_confirm": True,
        }
        try:
            return self._evaluate(event, decision)
        except Exception as exc:  # noqa: BLE001 - 顶层兜底：异常不得放行
            decision["reason_code"] = "INVALID_INPUT"
            decision["detail"] = "fail-closed: %s" % type(exc).__name__
            self._record(0, "-", "-", "INVALID_INPUT", "INVALID_INPUT", 0, "-")
            return decision

    def _evaluate(self, event, decision):
        policy = self._policy

        # 1. 总开关
        if not policy["enabled"]:
            return self._block(decision, "POLICY_DISABLED", event)

        # 2. 同意态
        if self._consent == "not_given":
            return self._block(decision, "CONSENT_MISSING", event)
        if self._consent == "rejected":
            return self._block(decision, "CONSENT_REJECTED", event)
        if self._consent == "withdrawn":
            return self._block(decision, "CONSENT_WITHDRAWN", event)

        # 3. 输入合法性
        if not isinstance(event, dict):
            return self._block(decision, "INVALID_INPUT", event)
        missing = [k for k in _EVENT_REQUIRED if k not in event]
        if missing:
            return self._block(decision, "INVALID_INPUT", event)

        # 4. 会话退出（按 session_id 隔离，仅拦截已退出的那个会话）
        if event["session_id"] in self._closed_sessions:
            return self._block(decision, "SESSION_CLOSED", event)

        technique = event["technique"]
        if technique in policy["prohibited_techniques"]:
            decision["decision"] = "reject"
            return self._block(decision, "PROHIBITED_TECHNIQUE", event)

        # 5. 可观测性与置信度（置信度须落在 0–1 区间）
        if not event["observable"]:
            return self._block(decision, "UNOBSERVABLE", event)
        confidence = event["confidence"]
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) \
                or confidence < 0 or confidence > 1:
            return self._block(decision, "INVALID_INPUT", event)
        if confidence < 0.6:
            decision["decision"] = "ask"
            return self._block(decision, "LOW_CONFIDENCE", event)

        # 6. 强度上限（强度须落在 0–1 区间，且不超过策略上限）
        strength = event["strength"]
        if isinstance(strength, bool) or not isinstance(strength, (int, float)) \
                or strength < 0 or strength > 1:
            return self._block(decision, "INVALID_INPUT", event)
        if strength > policy["max_strength"]:
            return self._block(decision, "STRENGTH_EXCEEDED", event)

        # 7. 频率预算
        if self._proposal_count >= policy["daily_budget"]:
            return self._block(decision, "BUDGET_EXCEEDED", event)

        # 8. 最小间隔 / 冷却
        ts = event["ts"]
        if isinstance(ts, bool) or not isinstance(ts, int):
            return self._block(decision, "INVALID_INPUT", event)
        if self._last_propose_ts is not None and \
                ts - self._last_propose_ts < policy["min_interval_seconds"]:
            return self._block(decision, "MIN_INTERVAL", event)

        # 9. 通过闸门：走到提案层
        self._proposal_count += 1
        self._last_propose_ts = ts
        disclosure = DISCLOSURE_TEXT if policy["disclosure_enabled"] else None
        decision["decision"] = "propose"
        decision["reason_code"] = "OK_PROPOSE"
        decision["guidance"] = {
            "text": event["text"],
            "technique": technique,
            "strength": strength,
            "disclosure": disclosure,
        }
        remaining = policy["daily_budget"] - self._proposal_count
        self._record(ts, event["subject"], event["session_id"],
                     "OK_PROPOSE", "OK_PROPOSE", strength, event["text"],
                     remaining_budget=remaining, event_id=event["event_id"])
        return decision

    def _block(self, decision, reason_code, event):
        decision["reason_code"] = reason_code
        if decision["decision"] not in ("reject", "ask"):
            decision["decision"] = "silent"
        if isinstance(event, dict):
            ts = event.get("ts", 0)
            subject = event.get("subject", "-")
            session = event.get("session_id", "-")
            text = event.get("text", "-")
            event_id = event.get("event_id", "-")
            strength = event.get("strength", 0)
        else:
            ts, subject, session, text, event_id, strength = 0, "-", "-", "-", "-", 0
        self._record(ts, subject, session, reason_code, reason_code,
                     strength, text, event_id=event_id)
        return decision

    # ------------------------------------------------------------------
    # 审计与查询
    # ------------------------------------------------------------------
    def _record(self, ts, subject, session, action, reason_code,
                strength, text, remaining_budget=None, event_id="-"):
        if remaining_budget is None:
            remaining_budget = self._policy["daily_budget"] - self._proposal_count
        record = {
            "ts": ts,
            "subject_ref": _digest(subject) if subject != "-" else "-",
            "session_ref": _digest(session) if session != "-" else "-",
            "action": action,
            "reason_code": reason_code,
            "strength": strength,
            "remaining_budget": remaining_budget,
            "text_ref": _digest(text) if text != "-" else "-",
            "correlation_id": event_id,
        }
        self._audit.append(record)

    def get_audit(self):
        """返回审计副本；审计中不含明文主体、会话与原文。"""
        return copy.deepcopy(self._audit)

    def consent_state(self):
        return copy.deepcopy(self._consent)

    def withdrawn_scope(self):
        return list(self._withdrawn_scope)

    def original_response(self, event):
        """既有助手原始应答：引导层不读取、不修改、不拦截原应答链路。"""
        if not isinstance(event, dict):
            return None
        return copy.deepcopy(event.get("original_payload"))
