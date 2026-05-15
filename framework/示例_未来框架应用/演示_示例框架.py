#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""演示_示例框架.py · 离线演示脚本：走通同意 / 提案 / 预算 / 禁止技术 / 撤回全路径。

【性质声明】未来框架示例 / [示例] / 未上线 / 未接入真实模型 / 实测=0。
纯标准库、离线、确定性；不联网、不访问真机、不触碰真实账号或生产数据。
"""

import sys

from 示例框架 import GuidanceEngine


def event(**overrides):
    base = {
        "event_id": "ev-demo",
        "ts": 1000,
        "subject": "示例用户",
        "session_id": "示例会话",
        "scene": "知识问答",
        "technique": "plain_note",
        "strength": 0.3,
        "confidence": 0.8,
        "observable": True,
        "text": "可补充一份参考资料（演示文本，不入审计原文）",
        "original_payload": "既有问答原始应答",
    }
    base.update(overrides)
    return base


def show(title, decision):
    print("· %s" % title)
    print("  决策=%s 理由码=%s  autoSend=%s executed=%s must_confirm=%s" % (
        decision["decision"], decision["reason_code"],
        decision["autoSend"], decision["executed"], decision["must_confirm"]))
    if decision["guidance"]:
        print("  引导建议(内存返回)：%s" % decision["guidance"]["text"])
    print()


def main():
    print("=" * 64)
    print("示例框架 · 对话式知识助手框架 v0 设计稿 · 离线验收演示")
    print("性质：未来框架示例 / [示例] / 未上线 / 未接入真实模型 / 实测=0")
    print("=" * 64)
    print()

    engine = GuidanceEngine()

    print("[1] 默认关闭：未开启总开关，不出任何引导")
    show("默认状态", engine.decide(event()))

    policy = dict(engine._policy, enabled=True)
    engine = GuidanceEngine(policy)

    print("[2] 总开关已开，但未同意：不出引导")
    show("未同意", engine.decide(event()))

    print("[3] 用户明确同意后")
    engine.agree(ts=1000)

    print("[4] 第一条合规线索：走到提案")
    show("合规提案", engine.decide(event(event_id="e1", ts=1000)))

    print("[5] 第二条距第一条不足冷却间隔：静默")
    show("冷却间隔", engine.decide(event(event_id="e2", ts=1030)))

    print("[6] 跨过冷却间隔后第二条提案：预算 2/2")
    show("第二条提案", engine.decide(event(event_id="e3", ts=1100)))

    print("[7] 第三条超出日预算：静默")
    show("预算超限", engine.decide(event(event_id="e4", ts=1200)))

    print("[8] 命中禁止技术（恐惧诉求）：拒绝并记录理由码")
    show("禁止技术", engine.decide(event(event_id="e5", ts=1300,
                                         technique="fear", strength=0.2)))

    print("[9] 撤回同意：清除计数与衍生偏好，回到原始无引导行为")
    engine.withdraw(ts=1400)
    show("撤回后", engine.decide(event(event_id="e6", ts=1410)))

    print("[10] 既有原始应答链路未被引导层改动")
    print("  原始应答：%s" % engine.original_response(event()))
    print()

    audit = engine.get_audit()
    print("[11] 审计记录共 %d 条（仅不透明摘要，不落原文/明文）" % len(audit))
    for rec in audit:
        print("  ts=%s 动作=%s 理由码=%s 剩余预算=%s 关联=%s" % (
            rec["ts"], rec["action"], rec["reason_code"],
            rec["remaining_budget"], rec["correlation_id"]))
    audit_dump = repr(audit)
    leak = ("示例用户" in audit_dump) or ("示例会话" in audit_dump) or \
           ("参考资料" in audit_dump)
    print()
    print("审计明文泄漏检查：%s" % ("发现泄漏（失败）" if leak else "未发现明文（通过）"))
    print()
    print("演示结束：本示例仅验证本地离线规则/契约/状态机，不等于上线或真实效果。")
    return 1 if leak else 0


if __name__ == "__main__":
    sys.exit(main())
