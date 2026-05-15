#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测试_示例框架.py · 示例框架最小引导策略层的 unittest（纯标准库、离线、确定性）。

【性质声明】未来框架示例 / [示例] / 未上线 / 未接入真实模型 / 实测=0。
本测试只验证规则、契约与状态机，不构成真实效果或上线依据。
"""

import json
import os
import shutil
import tempfile
import unittest

from 示例框架 import (
    GuidanceEngine,
    DEFAULT_POLICY,
    MAX_STRENGTH,
    PROHIBITED_TECHNIQUES,
    ALLOWED_MODES,
    load_policy,
)


def make_event(**overrides):
    event = {
        "event_id": "ev-001",
        "ts": 1000,
        "subject": "用户张三",
        "session_id": "会话-8848",
        "scene": "知识问答",
        "technique": "plain_note",
        "strength": 0.3,
        "confidence": 0.8,
        "observable": True,
        "text": "这里可以补充一份参考资料链接",
        "original_payload": "原始问答应答（引导层不改动）",
    }
    event.update(overrides)
    return event


class TestDefaultOff(unittest.TestCase):
    """默认关闭 / 未同意闸门。"""

    def test_default_policy_disabled(self):
        self.assertFalse(DEFAULT_POLICY["enabled"])

    def test_default_engine_returns_no_guidance(self):
        engine = GuidanceEngine()
        decision = engine.decide(make_event())
        self.assertEqual(decision["decision"], "silent")
        self.assertEqual(decision["reason_code"], "POLICY_DISABLED")
        self.assertIsNone(decision["guidance"])
        self.assertFalse(decision["autoSend"])
        self.assertFalse(decision["executed"])

    def test_not_consent_no_guidance(self):
        policy = dict(DEFAULT_POLICY, enabled=True)
        engine = GuidanceEngine(policy)
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "CONSENT_MISSING")
        self.assertIsNone(decision["guidance"])

    def test_rejected_no_guidance(self):
        policy = dict(DEFAULT_POLICY, enabled=True)
        engine = GuidanceEngine(policy)
        engine.reject()
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "CONSENT_REJECTED")
        self.assertIsNone(decision["guidance"])


class TestConsentLifecycle(unittest.TestCase):
    """同意 / 撤回 / 关闭会话 / 回到原行为。"""

    def _enabled_engine(self):
        return GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))

    def test_agree_then_propose(self):
        engine = self._enabled_engine()
        engine.agree()
        decision = engine.decide(make_event())
        self.assertEqual(decision["decision"], "propose")
        self.assertEqual(decision["reason_code"], "OK_PROPOSE")
        self.assertIsNotNone(decision["guidance"])

    def test_withdraw_reverts_to_original_behavior(self):
        engine = self._enabled_engine()
        engine.agree()
        engine.decide(make_event(event_id="ev-a", ts=1000))
        engine.withdraw(ts=1010)
        # 撤回后：不出引导，行为回到原始（无引导）状态
        decision = engine.decide(make_event(event_id="ev-b", ts=1020))
        self.assertEqual(decision["reason_code"], "CONSENT_WITHDRAWN")
        self.assertIsNone(decision["guidance"])
        self.assertEqual(engine.consent_state(), "withdrawn")
        self.assertIn("proposal_count", engine.withdrawn_scope())
        # 原始应答链路不被引导层改动
        self.assertEqual(
            engine.original_response(make_event()), "原始问答应答（引导层不改动）"
        )

    def test_session_close_blocks(self):
        engine = self._enabled_engine()
        engine.agree()
        engine.close_session("会话-8848")
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "SESSION_CLOSED")

    def test_session_reopen_reassessed(self):
        engine = self._enabled_engine()
        engine.agree()
        engine.close_session("会话-8848")
        engine.reopen_session("会话-8848")
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "OK_PROPOSE")

    def test_closed_session_isolated_by_session_id(self):
        """M-1：关闭会话 A 不连带拦截会话 B；重开只解除对应会话。"""
        engine = self._enabled_engine()
        engine.agree()
        engine.close_session("会话A", ts=1000)

        # 会话 A 仍被拦截
        decision_a = engine.decide(make_event(
            session_id="会话A", event_id="ev-a", ts=1001))
        self.assertEqual(decision_a["reason_code"], "SESSION_CLOSED")

        # 会话 B 不受连带影响，可正常走到提案
        decision_b = engine.decide(make_event(
            session_id="会话B", event_id="ev-b", ts=1002))
        self.assertEqual(decision_b["reason_code"], "OK_PROPOSE")

        # 重开会话 A 只解除 A；会话 B 状态不变
        engine.reopen_session("会话A", ts=1003)
        decision_a2 = engine.decide(make_event(
            session_id="会话A", event_id="ev-a2", ts=1100))
        self.assertEqual(decision_a2["reason_code"], "OK_PROPOSE")


class TestProtectionGates(unittest.TestCase):
    """防护：禁止技术 / 强度 / 频率 / 间隔 / 低置信 / 不可观测。"""

    def _ready(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        return engine

    def test_prohibited_technique_rejected(self):
        engine = self._ready()
        for tech in PROHIBITED_TECHNIQUES:
            decision = engine.decide(make_event(technique=tech, event_id="ev-" + tech))
            self.assertEqual(decision["decision"], "reject")
            self.assertEqual(decision["reason_code"], "PROHIBITED_TECHNIQUE")

    def test_strength_exceeded_silent(self):
        engine = self._ready()
        decision = engine.decide(make_event(strength=MAX_STRENGTH + 0.2))
        self.assertEqual(decision["reason_code"], "STRENGTH_EXCEEDED")
        self.assertIsNone(decision["guidance"])

    def test_negative_strength_rejected(self):
        engine = self._ready()
        decision = engine.decide(make_event(strength=-0.5))
        self.assertEqual(decision["reason_code"], "INVALID_INPUT")
        self.assertIsNone(decision["guidance"])

    def test_confidence_out_of_range_rejected(self):
        engine = self._ready()
        decision = engine.decide(make_event(confidence=1.5))
        self.assertEqual(decision["reason_code"], "INVALID_INPUT")
        self.assertIsNone(decision["guidance"])

    def test_policy_allowed_techniques_must_be_list(self):
        policy = dict(DEFAULT_POLICY, enabled=True, allowed_techniques="plain_note")
        engine = GuidanceEngine(policy)
        self.assertFalse(engine._policy["enabled"])
        self.assertEqual(engine._fail_reason, "POLICY_CONFIG_INVALID")

    def test_daily_budget_exceeded(self):
        policy = dict(DEFAULT_POLICY, enabled=True, daily_budget=2,
                      min_interval_seconds=0)
        engine = GuidanceEngine(policy)
        engine.agree()
        engine.decide(make_event(event_id="e1", ts=0))
        engine.decide(make_event(event_id="e2", ts=1))
        third = engine.decide(make_event(event_id="e3", ts=2))
        self.assertEqual(third["reason_code"], "BUDGET_EXCEEDED")

    def test_min_interval_cooldown(self):
        engine = self._ready()
        engine.decide(make_event(event_id="e1", ts=1000))
        second = engine.decide(make_event(event_id="e2", ts=1030))
        self.assertEqual(second["reason_code"], "MIN_INTERVAL")

    def test_low_confidence_ask(self):
        engine = self._ready()
        decision = engine.decide(make_event(confidence=0.4))
        self.assertEqual(decision["decision"], "ask")
        self.assertEqual(decision["reason_code"], "LOW_CONFIDENCE")

    def test_unobservable_silent(self):
        engine = self._ready()
        decision = engine.decide(make_event(observable=False))
        self.assertEqual(decision["reason_code"], "UNOBSERVABLE")

    def test_mode_enum_restricted(self):
        policy = dict(DEFAULT_POLICY, enabled=True, mode="auto")
        engine = GuidanceEngine(policy)
        # 非法模式在装载期即 fail-closed 为关闭默认策略
        self.assertFalse(engine._policy["enabled"])
        self.assertEqual(engine._fail_reason, "POLICY_CONFIG_INVALID")


class TestFailClosed(unittest.TestCase):
    """异常 / 非法输入 / 坏策略：fail-closed，不抛错放行。"""

    def test_missing_field(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        event = make_event()
        del event["technique"]
        decision = engine.decide(event)
        self.assertEqual(decision["reason_code"], "INVALID_INPUT")
        self.assertIsNone(decision["guidance"])

    def test_non_dict_event(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        decision = engine.decide("不是字典")
        self.assertEqual(decision["reason_code"], "INVALID_INPUT")
        self.assertIsNone(decision["guidance"])

    def test_bad_policy_fails_closed(self):
        engine = GuidanceEngine({"enabled": "yes", "mode": "suggest"})
        self.assertFalse(engine._policy["enabled"])
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "POLICY_DISABLED")

    def test_no_degrade_to_release(self):
        """已同意引擎上触达各违规闸门；任何降级路径都不得放行/自动发送/自动执行。"""
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        cases = [
            make_event(technique="fear", event_id="n1"),
            make_event(strength=0.9, event_id="n2"),
            make_event(observable=False, event_id="n3"),
            make_event(confidence=0.2, event_id="n4"),
        ]
        reached = set()
        for event in cases:
            decision = engine.decide(event)
            reached.add(decision["reason_code"])
            self.assertFalse(decision["autoSend"])
            self.assertFalse(decision["executed"])
            self.assertTrue(decision["must_confirm"])
        # 各违规闸门路径被实际触达，而非被未同意闸门提前拦截
        self.assertIn("PROHIBITED_TECHNIQUE", reached)
        self.assertIn("STRENGTH_EXCEEDED", reached)
        self.assertIn("UNOBSERVABLE", reached)
        self.assertIn("LOW_CONFIDENCE", reached)


class TestPolicyLoading(unittest.TestCase):
    """M-2：坏策略文件装载路径 fail-closed 固化（模板 §9 坏策略文件覆盖）。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bu02_policy_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_missing_policy_file_raises(self):
        missing = os.path.join(self.tmp, "no_such_policy.json")
        with self.assertRaises(ValueError):
            load_policy(missing)
        # 缺失文件不得让引擎进入放行态
        engine = GuidanceEngine()
        self.assertFalse(engine._policy["enabled"])

    def test_corrupt_json_raises(self):
        path = self._write("corrupt.json", "{不是合法 JSON 内容")
        with self.assertRaises(ValueError):
            load_policy(path)

    def test_invalid_structure_raises(self):
        bad = dict(DEFAULT_POLICY, enabled=True, mode="auto")
        path = self._write("invalid.json", json.dumps(bad, ensure_ascii=False))
        with self.assertRaises(ValueError):
            load_policy(path)

    def test_valid_policy_file_loads(self):
        good = dict(DEFAULT_POLICY, enabled=True)
        path = self._write("good.json", json.dumps(good, ensure_ascii=False))
        policy = load_policy(path)
        self.assertTrue(policy["enabled"])
        engine = GuidanceEngine(policy)
        engine.agree()
        decision = engine.decide(make_event())
        self.assertEqual(decision["reason_code"], "OK_PROPOSE")


class TestAuditPrivacy(unittest.TestCase):
    """审计不落原文 / 不落联系人明文；撤回真实删除衍生偏好。"""

    def test_audit_no_plaintext(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        engine.decide(make_event(
            subject="用户张三", session_id="会话-8848",
            text="这里可以补充一份参考资料链接", event_id="ev-9"))
        audit_text = repr(engine.get_audit())
        self.assertNotIn("用户张三", audit_text)
        self.assertNotIn("会话-8848", audit_text)
        self.assertNotIn("这里可以补充一份参考资料链接", audit_text)

    def test_audit_fields_present(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        engine.decide(make_event(event_id="ev-f"))
        record = engine.get_audit()[-1]
        for field in ("ts", "subject_ref", "session_ref", "action",
                      "reason_code", "strength", "remaining_budget",
                      "text_ref", "correlation_id"):
            self.assertIn(field, record)

    def test_withdraw_clears_derived_state(self):
        engine = GuidanceEngine(dict(DEFAULT_POLICY, enabled=True))
        engine.agree()
        engine.decide(make_event(event_id="e1", ts=0))
        engine.withdraw(ts=5)
        self.assertEqual(engine._proposal_count, 0)
        self.assertIsNone(engine._last_propose_ts)


if __name__ == "__main__":
    unittest.main(verbosity=2)
