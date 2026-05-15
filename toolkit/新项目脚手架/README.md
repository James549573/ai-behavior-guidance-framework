# 新项目脚手架

这是进入“同一默认评审流程”的最小空白模板：默认纳入离线评审（`review_flow_enabled=true`）、运行默认关闭（`runtime.enabled=false`），审批与运行分离。

- `review_flow_enabled: true`：新项目默认纳入评审，不再需要先手动开启；显式改为 `false` 属于绕开评审反例，会被 `REVIEW_FLOW_NOT_ENABLED` 阻断。
- `runtime.enabled: false`：引导运行默认关闭；本工作台不提供自动开启运行的路径，`enable-runtime` 总是拒绝并留痕。
- `review_flow_version` / 评审模板 `flow_version` 均为当前流程版本 `v1.1`，批准有效期 180 天。
- 模板不含任何项目实现、真实数据、账号或生产配置；示例数据与正式项目目录分开存放。

## 使用

在工作台根目录运行：

```powershell
# 1) 创建即默认纳入评审，自动执行首次检查并逐条输出缺项（创建成功不等于评审通过）
python 核心/评审流程.py init-project <项目ID> --name "项目名" --from-scaffold
# 2) 按九阶段顺序逐阶段实填（前序未完成/版本或期限过期会被拒；必须显式复核人）
python 核心/评审流程.py advance <项目ID> --stage requirement --answer-file <阶段答复.json> --reviewer "复核人"
# ... 依次推进 non_ai_alternative / selection / design / development / validation / release_review / monitoring / retirement
# 合理不用AI：答复中 non_ai_alternative.checks 只填 non_ai_alternative 与 no_ai_decision（不填 why_ai_needed）即可正常通过，不强制引导采用AI
python 核心/评审流程.py check <项目ID>
# 3) 填入横切项与离线评审批准信息（仅离线，绑定当前版本并设置180天有效期；不开启运行）
python 核心/评审流程.py finalize-review <项目ID> --file <横切与批准JSON> --reviewer "复核人"
# 4) 版本/批准过期后重评：re-review 归档旧批准置为待重评 → finalize-review 人工重新确认
python 核心/评审流程.py re-review <项目ID> --reviewer "复核人" --note "流程版本过期重评"
python 核心/评审流程.py finalize-review <项目ID> --file <横切与批准JSON> --reviewer "复核人" --note "重评完成"
# 5) 遗留项目迁移：显式纳入默认评审并补录流程版本；不自动批准、不开启运行
python 核心/评审流程.py migrate-review <项目ID> --reviewer "复核人" --note "遗留迁移"
# 6) 评审通过且运行关闭后执行退役：归档、关闭评审与运行、写退役记录并复核
python 核心/评审流程.py retire <项目ID> --reviewer "复核人" --note "退役原因"
```

`advance` 只写阶段评审材料、不开启运行，且在版本/期限过期时拒绝、在阶段推进后把原批准归档为待重评；`finalize-review` 只做离线批准信息与重评确认，不开启运行；`re-review` 不自动批准；`migrate-review` 只显式迁移与补录版本，不自动批准、不开启运行；`retire` 只做本地归档与关闭，不授权生产。九个阶段必填项与二选一规则见 `data/评审流程定义.json`。所有填入内容必须是项目真实决策；示例数据一律放 `数据/合成示例/` 并标注“合成”。

`init-project` 会在 `data/项目/<项目ID>/` 创建项目并自动执行首次检查，输出 `[init][首次检查] ... 漏评 N 项` 与缺项清单（空白初始为 16 项：9 个阶段缺失 + 1 优先级冲突 + 4 退出保护 + 2 审批信息）。

退役后：`lifecycle.state=retired`、`review_flow_enabled=false`、`runtime.enabled=false` 且不能再 `advance`；退役记录与配置/评审归档位于 `records/退役/<项目ID>/`。运行仍无开启路径，`enable-runtime` 总是拒绝并留痕。

入口页：`新项目脚手架/入口.html`（使用说明与默认评审步骤见本 README；工作台总入口可在运行 `python 核心/构建入口.py` 后生成）。