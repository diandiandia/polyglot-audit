# polyglot-audit 软件设计规格（v2.1）

> **文档元信息**
> - **系统版本**：`v2.1`（上游设计基线：[SYSTEM_DESIGN_V2_1.md](SYSTEM_DESIGN_V2_1.md)；派工与验收：[SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md](SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md)）。
> - **文档地位**：按"功能设计 → 系统架构（开发/逻辑/部署/模块视图 + 领域模型）→ 模块概要设计（实现机制、接口、关键类、时序图）"体例（参考阿里云《如何写软件设计文档》的五类文档框架合并成册），把系统设计落为可编码的软件设计；**取代并归档早期 [SOFTWARE_DESIGN.md](archive/SOFTWARE_DESIGN.md)、[DETAILED_SOFTWARE_DESIGN.md](archive/DETAILED_SOFTWARE_DESIGN.md) 与 [INTERFACE_CONTRACTS.md](archive/INTERFACE_CONTRACTS.md)**。**效力与裁决**：与设计基线冲突时一律以 `SYSTEM_DESIGN_V2_1.md` 为准；对设计条款的落地细化以〔实现细化〕标注；不得引入设计基线之外的新机制。
> - **实现状态声明**：代码基线 `2.1.0` 已按本文落地；逐条实现状态只以 [requirements_traceability_v2_1.json](requirements_traceability_v2_1.json) 的 `status`/`residual_gap` 为准，本文不重复声明。§3.3 模块清单、§4 代码块中的类/方法名与 §4.1 门面签名由 `tests/contracts/test_design_doc_consistency.py` 与代码机械比对，漂移即 CI 失败；§8 迁移映射为已完成迁移的历史记录。未经实测的宿主能力一律 `unknown`。
> - **安全约定**：本文不含任何真实被审计项目的名称、路径、标识符或结论，示例均为虚构。

---

## 1. 需求概述与设计输入

### 1.1 文档关系

| 文档 | 回答的问题 | 本文对其的态度 |
|---|---|---|
| `SYSTEM_DESIGN_V2_1.md` | 解决什么问题、边界在哪、机制与不变量 | **上游权威**，只引用不复制 |
| `SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md` | 派工边界（CON/SNP/LED/HST/ANA/KNW/RPT/INT/QAV）、验收与必败反例 | 下游验收依据，本文的模块设计须可映射到其责任域 |
| 本文 | **怎么建**：模块划分、接口、关键类、时序、失败语义 | — |

### 1.2 需求到软件设计的映射（追溯索引）

| 需求域 | 软件设计章节 |
|---|---|
| `CON` 契约与门禁 | §4.2、§6、§7 |
| `SNP` 快照与静态前端 | §4.3、§4.4 |
| `LED` 账本、锁与预算 | §4.5、§5.1、§5.2 |
| `HST` 宿主探测与引擎适配 | §4.6 |
| `ANA` S1～S4 分析流水线 | §4.7 |
| `KNW` 知识工程 | §4.8 |
| `RPT` 覆盖、报告与自审 | §4.9 |
| `INT` 入口、CLI 与发布集成 | §4.1、§2 |
| `QAV` 五层验证 | §9 |

---

## 2. 功能设计（系统行为）

### 2.1 双模式行为

- **`guide`**：纯只读问答。输入问题或代码片段 → 加载 `method.md` 与相关语言卡片 → 直接回答。**任何路径都不得创建 `<run-dir>`、`events.db` 或任何状态文件**；空输入、过短或无分析动作词的请求返回单一澄清问题。
- **`audit`**：只有用户明确给出审计目标与基本范围时才进入 `prepare`；模糊请求先澄清。

### 2.2 十二个命令的行为契约

| 命令 | 关键输入 | 行为 | 成功输出 | 失败语义（非零退出） |
|---|---|---|---|---|
| `guide` | `--query`（必填）、`--language`（默认 `python`） | 知识库检索 + 方法作答 | 答案（human/json） | 模糊请求 → 澄清问题（非错误） |
| `doctor` | `--host`（可选）、`--probe` | 只读探测 Python/解析前端/宿主 CLI/隔离与用量，输出能力矩阵（不建/不写 `<run-dir>`；指定 `--host` 时保留 `python_core`、`syntax_frontends` 及所选适配器） | `enforced`/`mitigated`/`unknown` 矩阵 | 探针异常 → 该维 `unknown`，不误标 `enforced` |
| `prepare` | `--target`、`--run-dir`、`--config`（均必填）；可选 `--snapshot-from`、`--link-prior-run`、`--enable-s4`、`--framework-pack DIR`（可重复，追加到 `RunConfig.framework_packs`） | 安全确认核验 → 三根校验 → 快照冻结/复用 → S0 索引 → 双分母计划 + 三桶预算（传 `--enable-s4` 或 `RunConfig.enable_s4` 时同步记 `authorize_s4`）→ 评 G0 | `run.json`（含 `est_hunt_packets`/`prepare_warnings` 快照字段）、`inventory/`、`plan/`、run 态 `ready`（回执附扇出估算与非阻断告警） | `safety_acceptance.user_approved` 未确认 → `SafetyApprovalRequiredError`；路径逃逸/非本地 FS/快照漂移/磁盘不足 → `prepare_failed` |
| `run` | `--run-dir`；可选 `--host`（`claude`/`codex`/`session`）、`--concurrency`、`--task-timeout`、`--max-tasks`、`--max-verify-tasks`、`--enable-s4` | `claude`/`codex` 取 `long` 锁 → AIMD 调度循环 → 消费 `control/` 收件箱；`session` 取 `short` 锁置 `active` 并返回 `next → submit` 协同循环指引 | 派发与提交持续落账 / `session` 指引 | 遇活跃 `long` 锁 → 立即拒启（报 holder PID） |
| `next` | `--run-dir`、`--batch`（默认 `1`） | 短锁事务：领取前自动回收过期 `in_session` 租约，预留 attempt、递增 generation、写 `claim.json` | `claims`（`task_id`/`attempt_id`/包路径，无 token）+ `remaining_pending`/`in_flight`/`budget_exhausted_buckets`/`stop_reason`/`guidance` | **按桶独立判定**：某类任务的桶耗尽 → 仅该类空批次并回传 `stop_reason="budget_exhausted"`（Hunt 桶 1 触顶不影响桶 2 Verify 照常领取）；队列全空 → `stop_reason="queue_drained"` |
| `submit` | `--attempt`、结果文件、`--dry-run`、`--status failed`（附 `--reason`〔实现细化：≤500 字符；`--no-retry` 显式声明不可重试〕，仅对 `in_flight` attempt 生效） | 成功路径：传输剥离 → 短锁事务内核验 `kind == task_kind`、attempt/摘要与语义 → 原子落账（`recon` 与 `hunt` 共享候选提取/入队；`--dry-run` 仅验不落账）；失败上报路径：同一事务记 `attempt_failed`——可重试失败任务置 `failed` 重排回队列可再领取，不可重试失败隔离并记诚实覆盖缺口 | 回执（幂等键 = `attempt_id`） | `STALE_ATTEMPT` / `CONTENT_CONFLICT` / `VALIDATION_REJECTED`（含 `task_kind_mismatch`，写 `validation.json`，可修后重交）；已提交 attempt 拒绝失败上报 |
| `status` | run | 只读投影查询 | 阶段/覆盖分层/三桶余额/能力未知项 | run 不存在 → 明确错误 |
| `pause` | `--run-dir`、`--reason`（默认 `user_requested`）、`--reclaim` | 零持有控制：长锁→投 `control/` 即返；无锁→短锁直写；`--reclaim` 立即失效/释放活跃 `in_session` 孤儿租约（无长锁时） | `paused` 确认 + 在途统计（`--reclaim` 附已释放租约数） | run 不存在或处于非法终态 → `StateError`（`paused` 态幂等） |
| `resume` | run、`--salvage`、`--top-up bucket=N`（可重复，多桶成对应用〔sf-001〕）、`--cede-verify N`、`--patch-holes`（〔sf-011〕缺口对账定向入队 `patch:` 任务，仅 `incomplete/paused/active` 合法；`incomplete` 的唯一消费路径；任务键按规范化缺段内容派生〔2026-12-12 外审：同请求重放零新增、同单元不同缺段为新请求，原序号键与已完成首批撞键〕，每单元限额只计在途任务） | 取 `short` 锁，完整性核验后恢复；`--salvage` 走事件重放；`--top-up` 仅加额不改状态；`--cede-verify` 把桶 2 终局残余显式让渡桶 3，不改状态；`--patch-holes` 不改状态，入队后经 `run` 激活（`incomplete → active`）消费 | 可派发确认 / `salvaged_from_corrupt` 标注 / 让渡回执 | 遇活跃长锁 → 拒启（`--top-up`/`--cede-verify`/`--patch-holes` 除外，投 `control/`）；同级 `short` 锁 → 有界退避；尚有桶 1/桶 2 未结任务时让渡 → `StateError`；账本损坏不可重放 → `corrupt` |
| `finalize` | run、`--adjudicate` | 短锁：评 G1–G2 定目标终态 → 暂存渲染 B1（含 `SECURITY-ISSUES.md` 与自动填充 `lessons.md`）/B2 → 评 G3–G4 → `fsync` + `rename` 原子多代发布；`--adjudicate` 先整批校验再进 `adjudicating`（§5.3） | `complete` 或 `incomplete(原因)`（正常交付退码 0）+ 新代次报告 | 活跃长锁 → 拒启；G3/G4 违例/快照篡改/不可写 → 失败或 `corrupt`（不损既有完好代次）；复核载荷非法或目标非 `E1` → `InvalidInputError`，Run 保持原终态 |
| `report` | run、`--export …`、`--merge-runs RUN_DIR...`、`--out-dir DIR` | 对卷宗只读（不取锁）；**仅显式 `--out-dir` 时**写出 `FINAL-*` 两个文件，且 `--out-dir` 解析后落在任一参与 run 的 `snapshot/` 或其审计 `target` 目录内（含相等）→ `InvalidInputError` 拒绝；`--merge-runs` 只读聚合多分区层 A/B1 卷宗生成合并报告 | 报告与结构化摘要 / 导出文件 / `FINAL-SECURITY-ISSUES.md` 与 `FINAL-LESSONS.md` | 无完整代次 → 明确错误；`--out-dir` 落保护区 → `InvalidInputError`（退出码 2） |
| `mcp` | stdio | JSON-RPC 2.0 四工具服务（`next`/`submit`/`status`/`read_artifact`） | 工具调用结果 | `read_artifact` 越权路径 → 拒绝 |

〔实现细化〕`--dry-run`（`submit`）与 `--format json|human`（除 `mcp` 外全体；`mcp` 的 stdout 承载 JSON-RPC 帧，仅接受 `json`）为命令面统一约定；失败退出码分段（`contracts/errors.py` 各类 `exit_code`）：1 = 内部故障 / 账本或快照损坏（`LedgerCorruptError`/`SnapshotDriftError`），2 = 用法、配置或版本不匹配错误（`InvalidInputError`/`SchemaLoadError`/`VersionMismatchError`），3 = 状态或幂等冲突（`StateError`/`LockHeldError`/`StaleAttemptError`/`ContentConflictError`/`BudgetExhaustedError`），4 = 校验或门禁拒绝（`ValidationRejected`/`GateFailedError`，可修复重交），5 = 环境、安全确认、三根隔离或探测失败（`SafetyApprovalRequiredError`/`PathEscapeError`/`FsUnsupportedError`/`HostAuthError`）。完整错误表见 §6。

### 2.3 audit 全旅程时序（关键用户路径）

```mermaid
sequenceDiagram
    actor U as 操作者/宿主会话
    participant CLI as 工具包 CLI（auditkit.app）
    participant DB as events.db（账本+锁）
    participant W as 只读 Worker
    U->>CLI: doctor → 能力矩阵（unknown 项须确认）
    U->>CLI: prepare（--snapshot-from 可选）
    CLI->>DB: G0 通过，run=ready
    U->>CLI: run（long 锁）或 next×N（in-session）
    loop S1 侦察 → S2 Hunt → S3a 连接/去重 → S3b Verify（可选 S4）
        CLI->>W: 提示包（untrusted_code/derived 定界 + output_contract）
        W-->>CLI: 结构化回执（候选/半链/例外/cards_cited）
        CLI->>DB: 单事务落账（done+覆盖+工件+下游入队）
    end
    U->>CLI: finalize
    CLI->>DB: G1–G4 → 层 B1/B2 脱敏渲染 → 原子发布 → complete/incomplete
    opt E1 补全
        U->>CLI: finalize --adjudicate（外部事实 + 增量额度）
        Note over CLI: 先整批校验：目标存在且为 E1、裁决合法、语义校验通过
        alt 任一条不合法
            CLI-->>U: InvalidInputError（Run 保持 complete/incomplete，可修正后重试）
        else 全部合法
            CLI->>DB: adjudicating → 独立复核 attempt → finalizing → 新代次重渲染
        end
    end
```

---

## 3. 系统架构设计

### 3.1 开发视图与技术路线

- **技术路线**：Python 3 标准库单包应用，零第三方依赖；单一入口 `skill/scripts/audit.py` → `auditkit` 包；SQLite（WAL）为唯一持久化；`flock` 做进程互斥；`subprocess` 拉起无头宿主 CLI；`json`/`hashlib`/`ast` 承载契约、指纹与精确索引。
- **组装规则**：CLI 与 MCP 是**传输外壳**，二者共用唯一应用服务门面 `auditkit.app.service.AuditService`（下称 Service），**禁止绕过 Service 直接写 SQLite**；所有状态变更都在 Service 方法内经 ledger 完成事务提交。
- **编码约定**〔实现细化〕：模块内禁用网络与任意 `exec`；仅 `analysis/` 与 `hosts/` 允许构造子进程，且分别严格限于 OS 沙箱动态复现（`S4`）与受控探测（`probes.json` 安全档）/无头宿主 CLI 调用（`ClaudeDriverAdapter`/`CodexDriverAdapter`）；唯一例外为 `snapshot/collector.py` 的隔离只读 `git` 元信息探测（强制禁系统/全局配置、`core.fsmonitor=false`、`core.hooksPath=/dev/null`、`protocol.file.allow=never` 与 `--no-optional-locks`）；路径一律经 `snapshot.paths` 规范化出口。

### 3.2 逻辑视图

沿用设计基线四层：交互与知识指令层（`skill/` 只读载荷）→ 接入与执行适配层（CLI/MCP/双引擎）→ 确定性核心服务层（S0–S6 流水线）→ 持久化与卷宗层（`events.db` + 三档卷宗）。控制流单向：**外壳 → Service → ledger（事务）/流水线 → 卷宗**；模型只以 Worker 身份在数据流末端出现。

组件图（箭头 = 允许的导入/调用方向，与 `contracts/dag_guard.py` 的 `ALLOWED_PACKAGE_DEPS` 一致；`contracts`、`knowledge` 为底层包，被多数包引用的边从略）：

```mermaid
flowchart LR
    subgraph Shell["传输外壳"]
        CLI["audit.py（argparse）"]
        MCP["hosts.mcp_adapter（stdio JSON-RPC）"]
    end
    APP["app.service.AuditService（唯一门面）"]
    subgraph Core["确定性核心"]
        SNP["snapshot"]
        INV["inventory"]
        ANA["analysis"]
        RPT["reporting"]
    end
    LED["ledger（唯一 SQLite 连接持有者）"]
    HST["hosts（doctor/probes/DriverAdapter）"]
    CON["contracts（Schema/门禁/错误/注册表/DAG 守卫）"]
    KNW["knowledge"]
    DB[("events.db + 卷宗")]
    WK["无头 claude/codex Worker 子进程"]
    CLI --> APP
    APP -.->|注入 SessionServiceProtocol 回调| MCP
    APP --> SNP & INV & ANA & RPT & LED & HST & KNW
    INV --> SNP
    ANA --> SNP & INV
    RPT -->|只读投影| LED
    LED --> DB
    HST -->|只读必选参数| WK
    APP & SNP & INV & ANA & RPT & LED & HST --> CON
```

### 3.3 模块视图（auditkit 包结构 = 单一负责人写入域）

```text
skill/scripts/audit.py            # 入口：argparse → Service 方法分发
skill/scripts/auditkit/
  app/        guide.py service.py release.py s6_metrics.py dossier_ops.py s4_ops.py
              dispatch_ops.py patch_ops.py prepare_ops.py pipeline_ops.py
              prepare_flow.py finalize_flow.py
                                                  # INT：门面、guide、发布准入汇总及准备/终局/调度/补洞/流水线/S4/S6/卷宗拆分模块
  contracts/  schema_validator.py semantic_validator.py gates.py errors.py types.py
              registry.py dag_guard.py            # CON：校验、x-* 剥离、门禁引擎、错误模型、注册表加载、包依赖 DAG 守卫
  snapshot/   collector.py manifest.py paths.py   # SNP：采集、清单/根哈希、路径规范
  inventory/  languages.py rules.py signals.py slicer.py components.py boundaries.py reconcile.py
                                                  # SNP：识别/信号/切块/组件/边界/对账
  ledger/     db.py event_store.py task_queue.py budget.py artifacts.py usage.py
              locks.py                            # LED：账本、锁（RunLock）与控制收件箱（ControlInbox）、三桶、多代工件
  hosts/      doctor.py probes.py probe_runtime.py capabilities.py claude_adapter.py codex_adapter.py proc_utils.py
              session_adapter.py mcp_adapter.py concurrency.py retry.py errors.py
              concurrency_probe.py
              driver_protocol.py                  # HST：探测、适配器、DriverAdapter 协议与工厂、AIMD、退避
  analysis/   packets.py hunter.py guards.py triage.py connector.py dedup.py verifier.py rating.py prover.py
                                                  # ANA：提示包、半链、连接、验证、定级（新增 prover.py 承接 S4）
  knowledge/  catalog.py admission.py             # KNW：目录生命周期、六检/三查准入
  reporting/  coverage.py generator.py secret_masker.py self_review.py cost.py i18n.py consolidate.py clusters.py
                                                  # RPT：覆盖纯函数、渲染、脱敏、自审、跨 Run 汇总
skill/schemas/        # 8 份顶层权威 Schema（已由 v1 的 22 份收敛合并）
skill/registry/       # schemas.json / events.json / probes.json（已落地，由 contracts/registry.py 加载校验）
skill/knowledge/             # 知识卡片与索引（载荷只读；Worker 提示模板由 analysis/packets.py 同源构建）
tests/<domain>/             # 各责任域测试独占写入
tools/                      # 操作者/交付侧工具（8 脚本，非运行时路径）
```

**tools/ 责任与约束（`SWR21-024`/`SWR21-025` 交付物）**：`consolidate_runs`（跨分区合并）、
`generate_release_evidence`（发布证据生成）、`check_payload_leak_zero`（载荷泄漏归零扫描）、
`anonymize_evidence`、`evaluate_holdout`、`fidelity_report`（跨 run 分保真度披露，只读卷宗、缺值 null+原因、零排名声明）、
`probe_isolation`、`run_all_tests`。
规则：仅标准库 + 第一方 `auditkit`（只读入口，零第三方依赖，纳入 `test_stdlib_only` 扫描）；
不得被 `skill/scripts` 反向导入；不参与 `dag_guard` 包间 DAG（工具是入口层，非运行时包）。

**包间依赖方向（严格无环 DAG，编译期纪律）**：
- `app` → `{contracts, ledger, snapshot, inventory, hosts, analysis, knowledge, reporting}`（全局编排，由 `app` 把 `hosts.probes` 探测能力与 `ledger` DTO 注入下层）
- `reporting` → `{contracts, ledger(只读投影), knowledge(目录基线)}`
- `analysis` → `{contracts, snapshot(只读), inventory(只读 call graph/路由), knowledge(索引)}`
- `inventory` → `{contracts, snapshot(只读), knowledge(信号规则)}`
- `hosts` → `{contracts}`（使用 `load_schema` / `strip_x_keys` 与 `probes` 契约）
- `ledger` → `{contracts}`；`snapshot` → `{contracts}`；`contracts` / `knowledge` 为无业务依赖底层包。
- **禁止反向依赖与跨包直连 SQLite**（仅 `ledger` 持有连接；`inventory` 不得反向导入 `hosts`）。此 DAG 由 `contracts/dag_guard.py`（`ALLOWED_PACKAGE_DEPS`）静态检查导入方向固化，违规即 CI 失败。

### 3.4 部署视图

```text
安装：复制/链接 skill/ → 宿主 CLI skill 目录（Claude Code / Codex）
单机拓扑：
  driver 模式：audit.py run ──fork──> 无头 claude/codex 子进程 × AIMD 并发（进程组超时强杀）
  in-session 模式：宿主主会话 ──委派──> 子 Agent ──stdio──> audit.py next/submit（或 MCP 四工具）
  二者共存约束：同一 run 任一时刻至多一个调度主体（`driver` 由 `long` 锁排他保证；`in-session` 模式无 `long` 锁，由 per-attempt 活跃租约收敛/过期防护）；切换必须 pause → 租约收敛 → resume
数据落点：<run-dir> 位于目标仓库与载荷之外的本地盘（拒 NFS/SMB）；快照副本可硬链接/写时复制共享
```

### 3.5 领域模型

```mermaid
erDiagram
    RUN ||--|| SNAPSHOT : "冻结引用"
    RUN ||--o{ UNIT : "计划"
    RUN ||--o{ TASK : "入队"
    RUN ||--o{ ARTIFACT : "发布"
    TASK ||--o{ ATTEMPT : "尝试"
    ATTEMPT ||--o| CLAIM : "领取凭证-in-session"
    ATTEMPT ||--o| WORKER_RESULT : "至多一份有效回执"
    ATTEMPT ||--|| USAGE : "用量记录（无遥测记 null）"
    UNIT ||--o{ UNIT : "continuation-拆分"
    UNIT ||--o{ CONTEXT_INTERVAL : "下发区间"
    WORKER_RESULT ||--o{ CANDIDATE : "提出"
    WORKER_RESULT ||--o{ HALF_CHAIN : "Frontier/SinkProbe 半链"
    HALF_CHAIN ||--o| CANDIDATE : "chain_connected-并入"
    RUN ||--o{ GUARD : "S1-守卫基线"
    GUARD ||--o{ TASK : "falsification-抽样证伪"
    CANDIDATE }o--o{ CANDIDATE : "指纹合并-保留来源"
    CANDIDATE ||--o| FINDING : "裁决产物"
    FINDING ||--o{ ATTEMPT : "adjudicate-复核"
    FINDING ||--o{ PROVE_RECORD : "S4-复现"
```

不变量（与设计基线一一对应）：`attempt_id` 全局唯一且 `generation` 单调；同一 `task_key` 幂等；一条 ATTEMPT 至多一份有效 `WORKER_RESULT`（迟到旧代次拒收）；`CANDIDATE` 合并保留全量来源 ID；`FINDING` 绑定唯一证据等级（封闭组合枚举）；`PROVE_RECORD` 是 `E3` 的唯一生产者；半链（`HALF_CHAIN`，含 `Frontier`/`SinkProbe` 两型）经 `chain_connected` 并入 `CANDIDATE`；`GUARD`（S1 守卫基线）未经抽样证伪证实不得单独用于 S2 放行。跨分区合并（`reporting/consolidate.py`）只读聚合多 Run 已发布层 A/B1 工件（`run.json`/`report/findings.json`/`skill-review/portable.json`/`report/lessons.md`），不修改任何 `events.db`；其唯一账本读取是每分区一次的**已提交代次**（`runs.report_generation_id`，只读连接）〔2026-12-12 外审 P0 修订：A2 协议下代次目录在提交前就已落盘，目录名不是提交凭证，原“最大目录号=已提交”猜测会把暂存未提交代次读进合并报告〕——该分区全部载荷读取钉定到这一代：代次目录存在则只读它（缺载荷如实报缺，不得逐文件回退混代），仅提交代次早于代次目录布局的 pre-A2 分区走遗留固定路径；其中 `portable.json` 的 `coverage` 聚合对象（`context_coverage_ratio`/`cards_cited_distinct`，2026-12-11 外审修复补齐进 B2 导出）是合并覆盖率表与零引用分区检测的数据源——键缺失时比率记 `unknown`、零引用检测不触发，不得从其它层推断。

---

## 4. 模块概要设计

> 每小节四件事：职责 / 关键类与接口 / 机制要点 / 失败语义。签名是概要级约定，不是逐行详设（类内算法由代码与测试承载，见 §8）。

### 4.1 `app/` — 入口与服务门面（INT）

```python
class AuditService:            # CLI 与 MCP 共用的唯一门面；返回值为 JSON 信封的 value（dict/list）
    def guide(self, question: str, language: str | None = None) -> dict: ...
    def doctor(self, probe_cli: bool = False, *, host: str | None = None) -> list[dict]: ...  # 按适配器分组的能力矩阵
    def prepare(self, target_dir: str, run_dir: str, config: dict, *,
                snapshot_from: str | None = None, link_prior_run: str | None = None) -> dict: ...
    def run(self, run_dir: str | Path, *, run_id: str | None = None, host: str = "session",
            concurrency: int | str = 1, task_timeout: int | None = None, max_tasks: int | None = None,
            max_verify_tasks: int | None = None, enable_s4: bool = False,
            s4_sandbox_cfg: dict | None = None, driver_adapter: DriverAdapter | None = None,
            execute_fn: Callable | None = None,
            probe_fn: Callable | None = None) -> dict: ...
    def next(self, run_id: str, run_dir: str | Path, batch_size: int = 1,
             lease_seconds: int = 300) -> list[dict]: ...                  # 兼容直调：领批前回收过期租约
    def next_batch(self, run_id: str, n: int = 1, *, run_dir: str | Path | None = None,
                   lease_seconds: int = 300) -> list[dict]: ...            # CLI next 与 MCP next 共用领批入口（搭配 status 构造同构信封）
    def submit(self, run_id: str, attempt_id: str, result_path_or_obj: Any, *,
               run_dir: str | Path | None = None, dry_run: bool = False,
               claim_token: str | None = None, usage: dict | None = None) -> dict: ...
    def report_attempt_failure(self, run_id: str, attempt_id: str, *,
                               run_dir: str | Path | None = None, reason: str | None = None,
                               retryable: bool = True, dry_run: bool = False) -> dict: ...
                                # submit --status failed：attempt_failed + 重排/隔离
    def status(self, run_id: str, run_dir: str | Path | None = None) -> dict: ...
    def pause(self, run_id: str, run_dir: str | Path | None = None,
              reason: str = "user_requested", *, reclaim: bool = False) -> dict: ...
    def resume(self, run_id: str, run_dir: str | Path | None = None, *,
               salvage: bool = False, top_up: Any = None,
               cede_verify: int | None = None, patch_holes: bool = False) -> dict: ...
    def finalize(self, run_id: str, run_dir: str | Path | None = None,
                 findings: list[dict] | None = None, reason: str | None = None, *,
                 adjudicate: Any = None) -> dict: ...
    def report(self, run_dir: str | Path, *, run_id: str | None = None,
               export: str | None = None, merge_runs: Any = None,
               out_dir: str | Path | None = None) -> dict: ...
    def serve_mcp(self, run_dir: str | Path, *, stdin: Any = None, stdout: Any = None) -> int: ...
                                # 四工具 JSON-RPC 循环，转调上述方法
    def read_published_artifact(self, run_id: str, artifact_id: str, *,
                                run_dir: str | Path | None = None) -> dict: ...   # MCP read_artifact
    # ---- 内部编排面（非 CLI 子命令入口，与上列 15 个子命令入口方法同属唯一门面）----
    def activate(self, run_id: str, run_dir: str | Path) -> int: ...   # ready/paused → active（session 激活）
    def run_dispatch_loop(self, run_id: str, run_dir: str | Path, execute_fn: Callable,
                          adapter: Any = None, controller: ConcurrencyController | None = None,
                          max_batches: int | None = None, max_verify_batches: int | None = None,
                          usage_dimension: str = "tokens", usage_unit: str = "tokens",
                          usage_source: str | None = None, sleep_fn: Callable = time.sleep,
                          _holds_long_lock: bool = False) -> dict: ...
                                # run() 的 AIMD 调度循环本体（领占→执行→提交→收件箱/熔断/背压）
    def build_usage(self, usage: dict | None = None, attempt_id: str | None = None,
                    dimension: str = "tokens", unit: str = "tokens",
                    source: str | None = None) -> dict: ...           # attempt 遥测信封构造（submit 内部落账）
    @staticmethod
    def conn_query_count(run_dir: str | Path, sql: str, params: tuple = ()) -> int: ...
                                # 只读投影计数（status/自审输入）
```

机制要点：`prepare()` 首先以 `hosts.capabilities` 的 `verify_safety_policy` 核验 `config.safety_acceptance`——保守默认能力卡中写/执行/网络任一维非 `enforced` 即要求 `user_approved`（`allow_unverified_*` 为契约兼容分维同意字段），否则抛 `SafetyApprovalRequiredError`（退出码 5）；`run()` 在 `host` 为 `claude`/`codex` 时经 `hosts.driver_protocol.build_driver_adapter` 构造带只读必选参数的生产适配器（`driver_adapter`/`execute_fn` 仅为测试与嵌入注入缝，不是 CLI 参数），持有 `long` 锁并内嵌调度循环（领锁 → 派发 → 事件驱动收件箱 → 背压/回落解除 → 收敛；`--enable-s4` 在进入 S4 前检查当前状态，若因暂停/熔断/损坏处于 `paused`/`corrupt` 等非活跃态则显式跳过 S4）；派发序综合信号密度、路径角色与攻击面（`remote > local > internal`）合成，且 **Verify 任务优先级始终高于 Hunt**（上游 §3.3 一/3）。固定调度优先级为 Recon 40、第二意见 35、Verify 30、Hunt T1/T2/T3/T4 分别 24/20/16/10（`service.py`）；`source_control` 元信息由快照采集器只读记录，写入 `run.json`，非 Git 目标标注 `non_git` 且不阻断。`pause(..., reclaim=True)` 在用户请求或熔断后支持立即失效/释放处于 `in_session` 在领状态的孤儿租约（`in_flight` 回退排队等待重派）；`RunConfig.verify_max_files`（位于 `config.json` 顶层）等运行配置经 `service.py` 透传至 Verify 变体搜索与跨文件阅读上限；`AuditService.next_batch` 在领批前调用 `TaskQueue.reclaim_expired_attempts` 自动回收过期 `in_session` 租约以免阻塞全仓续跑，CLI `next` 同步返回 `remaining_pending`/`budget_exhausted_buckets`/`stop_reason` 区分完成与欠额；`prepare` 默认 `bucket_1_hunt` 配额估算计入 `recon` 续查任务数与安全余量；`TaskQueue.submit` 严格核验 `worker_result.kind == task_kind`（不匹配记 `task_kind_mismatch` 拒收），且 `recon` 与 `hunt` 共享候选提取/去重/Verify 入队管线（`_ingest_candidate_records`）；`inventory/rules.py` 按单段 `*`/`?` 与跨段 `**` 语义匹配路径；`packets.py` 在 `_WORKER_ENVELOPE_CONTRACT` 顶层显式规定 `cards_cited`、在 Verify/Second-Opinion 包下发自述 Finding 骨架与预计算指纹元信息；`prepare` 默认 `bucket_1_hunt` 配额按扇出估算包数（`_estimate_range_chars` 贪心估算得 `est_hunt_packets`，冻结行宽 × 包预算）+ `recon` 续查任务数 + 安全余量计算，估算超配额时回执 `warnings[]` 点名 `packet_max_chars` 与 `resume --top-up` 补救；`_derive_task_timeout` 在未显式指定 `--task-timeout` 时按 `max(600, min(3600, 120 + packet_max_chars//300))` 推导并在 run 回执 `task_timeout_effective` 披露；超时可重试失败的单次升压重试在适配器内放宽至 `min(3600, 3 × attempt_timeout)`（RUN-LESSONS M1，两轮真实大包目标实测推导值不足的慢任务兜底）；`_latest_repair_context`/`_render_repair_section` 把被拒载荷摘录（≤4,000 chars，`<untrusted_derived>` 包裹 + 闭合标签转义）注入重排任务的续跑包；各命令的状态前置条件在 Service 方法内核验，`G0`～`G4` 由 `contracts.gates` 评估。`report_attempt_failure`（`submit --status failed`）在 `short` 锁事务内对 `in_flight` attempt 记 `attempt_failed` 并按 `retryable` 重排回队列或隔离留痕。失败语义：状态冲突抛 `contracts.errors.StateError`（退出码 3），由入口统一转译为人类可读信息。调度收敛时 run 信封披露 session 级 `failure_reasons` 直方图——对本次派发会话事件水位之后的 `attempt_failed` 按 rate_limited/schema_rejected/auth/timeout/host_failure 确定性分类，零失败键缺省（RUN-LESSONS 4run L4）；停机为 `budget_exhausted`/`verification_reserve_exhausted`/`hunt_throttled_verify_starved`/`paused_or_blocked` 时披露 `blocked_on`（pending 任务分型、三桶余量、`hunt_throttled` 旗标；`queue_drained` 不披露）；`_dispatch_stop_reason` 在背压旗标开启且队列仅余 Hunt 时返回 `hunt_throttled_verify_starved` 取代无因 `paused_or_blocked`（RUN-LESSONS 4run L1）。`prepare()` 原子性（RUN-LESSONS 4run L6）：在创建运行目录后、任何重活之前写入 `.prepare_in_progress` 标记（PID+时间戳），仅在 `run.json` 经 `publish_artifact` 达到 `ready` 后删除；重入时目录非空且标记存在 → `_discard_interrupted_prepare` 丢弃未发布尸体自动重试（run.json 缺失/不可解析/非 `ready`），`ready` 尸体（发布→删标记窗口崩溃）保守拒绝并点名人工处置，无标记非空目录维持原 `LedgerCorruptError` 拒绝。**prepare 预算投影（RUN-LESSONS 4run L1/L2，X-04 先验落库）**：`prepare` 回执新增 `est_verify_demand = ⌈est_hunt_packets × 4.4⌉`（候选密度静态先验=九个真实战役观测上包络，运行期 `calibrate_backpressure` 精化）与 `est_escalate_demand = max(4, ⌈est_hunt_packets × 0.5⌉)`（第二意见需求先验）；桶 2/桶 3 种子投影不足时 `warnings[]` 给出精确 `resume --top-up` 建议。`resume --patch-holes` 回执在入队数超过桶 1 余量时携带 `budget_gap`（`short_by` + `suggested_top_up` + verify 同步说明，L7）。`status` 信封新增 `provisional_findings`（账本裁决行 verdict 计数 + `basis` 明示 P0-P3 评级 finalize 才计算，连接关闭前读取）。并发探测阶梯收敛后在获胜档位做持续负载浸泡（默认 2 轮、`soak_rounds` 可调）：任一轮出现限频信号即降档 `⌈ceiling/2⌉` 并返回 `stop_reason="sustained_rate_limited"`，回执 `soak` 披露轮次/信号/是否降档（L9：短脉冲探测通过≠持续负载可行）。

### 4.1a `app/` 支撑模块契约（release / s6_metrics / dossier_ops / s4_ops）

四个 `app/` 支撑模块自 `service.py` 门面拆出（§3.3 DAG：`app` 包内聚，无跨包反依赖），签名由代码机械提取，受 `test_design_doc_consistency` 全量显式签名守卫钉住（与 `AuditService` 同规则：任何参数名/顺序/keyword-only 漂移即红）。

```python
class ReleaseGateVerdict:    # 单门禁结论（pass/fail/not_applicable + reason 的 dict 视图）
    def to_dict() -> Dict[str, Any]: ...

class ReleaseGateEvaluator:    # GATE-01～07 发布门禁评估器（RELEASE-CHECKLIST「证据/结果」列的机械入口）
    def check_gate_01() -> GateResult: ...   # 门禁 1 检查（能力矩阵/隔离证据聚合）
    def check_gate_03() -> GateResult: ...   # 门禁 3 检查
    def check_gate_07() -> GateResult: ...   # 门禁 7 检查
    def check_generic(gate_id: str, check_name: str) -> GateResult: ...   # 通用门禁检查（证据文件存在性 + 内容非空）
    def evaluate_all(evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...   # 评估全部门禁，输出 ReleaseGateVerdict 汇总
    def evaluate_gate(gate_id: str) -> GateResult: ...   # 按 gate_id 评估单门禁

GateResult = ReleaseGateVerdict  # 别名（与 contracts.gates.GateResult 同名异型，按模块限定引用）
```

```python
# s6_metrics — 度量与 lessons 机械渲染（SWR21-024 / SDR21-012）
def apply_s6_slo_gap_metrics(conn: Any, run_path: Path, run_id: str, tracker: CostTracker) -> None: ...   # SLO 缺口指标并入 CostTracker（protocol_overhead 分层口径的测得值来源）
def apply_usage_records(conn: Any, run_id: str, tracker: CostTracker) -> None: ...   # attempt 用量遥测并入 CostTracker（exact 总和缺失时 subtotal 降级披露）
def attempt_loss_stats(conn: Any, run_id: str, executed_states: Iterable[str]) -> Dict[str, int]: ...   # attempt 损失分型统计（executed_states 口径内计数）
def build_lessons_markdown(skill_dir: Path, conn: Any, run_id: str, manifest_dict: Dict[str, Any], plan_dict: Dict[str, Any], run_stats: Dict[str, Any], findings: List[Dict[str, Any]], *, snapshot_id: str = '', utc_now_iso_str: str = '', provisional_state: str = '') -> str: ...   # lessons.md 机械渲染（自审结论 + events.db 运行期诊断明细自动填充）
def build_run_stats(skill_dir: Path, conn: Any, run_id: str, events: List[Dict[str, Any]], plan_dict: Dict[str, Any], manifest_dict: Dict[str, Any], coverage_summary: Dict[str, Any], cost_metrics: Dict[str, Any], all_findings: List[Dict[str, Any]], *, empty_receipt_bytes: Optional[List[int]] = None, collect_final_candidates_fn: Callable[[Any, str], List[Dict[str, Any]]], report_stage_tasks: int, fixed_prompt_token_estimate: int, error_event_types: Iterable[str], recon_guard_event: str, coverage_accounting_event_types: Iterable[str], run_path: Optional[Path] = None) -> Dict[str, Any]: ...   # run 统计聚合（COST.md/SKILL-REVIEW.md 数据源；empty_receipt_bytes 为重发布回执注入缝）
def collect_cited_cards(conn: Any, run_id: str, run_path: Any = None) -> Tuple[set, int]: ...   # cards_cited 权威源（磁盘 result 回执 → 卡片引用集 + 缺口计数，X-01）
```

```python
# dossier_ops — findings 卷宗载荷与记录发布（SWR21-024）
def build_dossier_payloads(art_mgr: ArtifactManager, run_id: str, findings: List[Dict[str, Any]], events: List[Dict[str, Any]], *, candidate_pool_kind: str, finding_record_kind: str, finding_history_kind: str, transition_event_types: Iterable[str]) -> List[Tuple[str, str, bytes]]: ...   # 构造 findings 卷宗载荷三元组（artifact_id/kind/bytes，未落盘）
def collect_final_candidates(conn: Any, run_id: str) -> List[Dict[str, Any]]: ...   # 账本终态候选投影（finalize/export/merge 共用）
def event_mentions_finding(event: Dict[str, Any], finding_id: str) -> bool: ...   # 事件载荷是否提及某 finding（history 溯源过滤谓词）
def load_run_findings(run_path: Path) -> Dict[str, Dict[str, Any]]: ...   # 从卷宗磁盘读取 findings/verified-*.json 与 findings/adjudicated-*.json（adjudicated 优先）
def publish_dossier_records(art_mgr: ArtifactManager, run_id: str, findings: List[Dict[str, Any]], events: List[Dict[str, Any]], *, candidate_pool_kind: str, finding_record_kind: str, finding_history_kind: str, transition_event_types: Iterable[str]) -> None: ...   # layer-A 恢复原语：finalize 中断后 record/history 直发布补齐（主路径经 staging 管线发布，权威副本在 generation 目录；服务 post-commit mirror 中断的兼容路径，测试钉住）
def safe_dossier_dir_name(finding_id: str, used: Dict[str, str]) -> str: ...   # 卷宗目录名消毒与去重（finding_id → 安全目录名）
```

```python
# s4_ops — 可选 S4 实证抽验编排（SWR21-016）
def execute_s4_prove_if_enabled(conn: Any, run_path: Path, run_id: str, *, sandbox_cfg: Optional[Dict[str, Any]] = None, findings_by_id: Dict[str, Dict[str, Any]], record_gap_fn: Callable[..., Any], finding_adjudicated_event: str) -> List[Dict[str, Any]]: ...   # 可选 S4 实证抽验编排（sandbox_cfg 缺省走只读降级；产出 prove/<id>.json 与 gap 记账）
```

机制要点：`ReleaseGateEvaluator.evaluate_all` 是 `tools/generate_release_evidence.py` 与 `docs/RELEASE-CHECKLIST.md` 的统一评估入口，`not_applicable` 与 `fail` 均逐门披露 reason，任一必需能力 unknown 即阻止发布（不静默通过）；`s6_metrics.build_run_stats` 汇聚遥测/覆盖/损失分型并以参数显式声明口径来源（error 事件型、coverage 记账事件型、guard 事件名均为调用方传入常量，模块内无魔法字符串）；`dossier_ops.build_dossier_payloads` 与 `publish_dossier_records` 分离"构造"与"落盘"（构造产物在 finalize 内经 `stage_for_finalize(extra_payloads=…)` 进 B1/B2 同事务发布，`findings/<id>/` 权威副本随 generation 目录落盘；`publish_dossier_records` 定位为恢复原语——post-commit legacy mirror 为 best-effort，中断时用它补齐固定路径兼容副本，不重放全管线）；`s4_ops.execute_s4_prove_if_enabled` 仅在 `enable_s4` 且 OS 沙箱四前提验证通过时执行，`SandboxUnavailableError` 保持 `E2` 完整并披露缺口（不伪造实证）。

### 4.2 `contracts/` — 契约、校验与门禁（CON）

```python
def load_schema(name: str, schemas_dir: Path | None = None) -> Schema: ... # 8 份之一；x-* 显式放行只读
def strip_x_keys(schema: Schema) -> Schema: ...      # 下发宿主前的确定性剥离
def validate(instance, schema) -> list[Violation]: ...  # 最小子集校验器
def semantic_check(kind: str, instance, ctx) -> list[Violation]: ...  # 锚点/枚举/交叉字段
class GateEngine:
    def evaluate(self, run_id: str, gate: "G0..G4", ctx) -> GateVerdict: ...
```

机制要点：① 校验器只实现契约实际使用的子集，未支持的非 `x-*` 关键字加载即报错；② `validate` / `semantic_check` 返回 `list[Violation]`，调用入口汇聚非空违规列表经 `write_validation_log`（先校验 `$defs/validation_log` 后落盘）记录 `tasks/<id>/validation.json` 后统一抛出 `ValidationRejected`；③ `strip_x_keys` 是纯函数，配黄金交叉测试（剥离前后对同组实例结论一致）；④ `GateEngine` 对关键安全前提（`three_roots_verified`、`portable_present`、`skill_review_present`）均按 **fail-closed** 默认 `False` 判定，`G0-4` 优先取 `plan_scoped_files`，`G1-2` 额外校核计划单元 `context_supplied` 并集缺口（`unmet_context_units`），每道门禁返回 `pass|fail|not_applicable` + 证据引用，`not_applicable` 必须带理由〔实现细化：判定档为本文细化，基线门禁均为强制评估——`not_applicable` 仅允许条件性子核查项（如 S4 关闭时 G2 的 S4 子项）使用，**整道门禁（G0～G4）不得整体 `not_applicable`**〕。失败语义：`SchemaLoadError`（CI 级）、`ValidationRejected`（可修复，退出码 4）。

### 4.3 `snapshot/` — 采集、清单与路径（SNP）

```python
class Collector:
    def freeze(self, target: Path, snapshot_dest_dir: Path, *,
               is_excluded_fn=None, language_detector_fn=None, knowledge_dir=None) -> SnapshotManifest: ...  # source_control 随 Manifest 落档〔2026-12-15 外评五：scope 形参删除——S0 快照与 scope 解耦，冻结对象=整个 target 内容寻址〕
    def mount_shared(self, prior_run: Path, target_run_dir: Path, mode: str = "auto", *,
                     euid_override=None, reflink_fn=None) -> SnapshotManifest: ...
class SnapshotManifest:                      # 别名 Manifest
    def verify(self, snapshot_root: Path) -> None: ...   # 逐文件 SHA-256 对账；任何篡改 → corrupt
def compute_root_hash(files: list[dict]) -> str: ...     # 规范路径排序的无歧义长度前缀编码
```

`SnapshotManifest.source_control` 保存只读 Git 元信息或 `{"status": "non_git"}`；CLI `prepare` 的生产路径直接调用 `SnapshotCollector.collect`，`Collector.freeze` 是可复用 facade（不按 scope 过滤）。

机制要点：流式复制（默认不跟随符号链接）；**卫生排除（VCS/构建产物/二进制）优先级永高于显式 `include`，二进制仅清点、严禁建分析单元或扫信号**（上游 §3.3 一/1）；路径含 C0 控制字符或 DEL 的文件按 `hygiene_control_char_path` 排除并记 `control_char_path` 缺口，保证根哈希逐行编码无歧义〔实现细化〕；采集前后双复查，漂移/空间不足即中止；`mount_shared` 实现 COW/reflink 首选、`euid != 0` 且**先**校验源文件写位已清除才建硬链接（显式 `hardlink` 模式校验失败抛 `SnapshotDriftError`，`auto` 模式退回复制）、特权环境整目录复制或拒复用；行区间采用 **1-based 闭区间（空文件无行区间、CRLF 计一行结束、末尾换行不额外创造空行）**〔实现细化〕。失败语义：`PathEscapeError`、`FsUnsupportedError`（NFS/SMB）、`SnapshotDriftError`。

### 4.4 `inventory/` — 识别、信号、切块与规划（SNP）

```python
class AstPythonSyntaxProvider / ToolAssistedSyntaxProvider / HeuristicRegexSyntaxProvider:
                                                # 三档同构结构契约：fidelity + units(manifest) + neighborhoods()
    fidelity: Literal["ast_exact", "tool_assisted", "heuristic_regex"]
    def units(self, manifest: Manifest) -> list[Unit]: ...      # 甜点区 25k–40k / 硬上限
    def neighborhoods(self) -> CallGraph: ...                   # 连接簇的邻域索引
class LanguageResolver:
    def resolve(self, manifest, *, snapshot_root=None) -> dict: ...  # TS→JS; C++→C; Kotlin/Scala→JVM else platform_unknown
def plan_run(manifest, probe_caps: dict | None, knowledge,
             strategy: Literal["exhaustive", "tiered"] = "exhaustive", scope: dict | None = None,
             buckets: dict | None = None, *, snapshot_root=None, context_window_tokens=None,
             tool_executor=None) -> dict: ...           # context_window_tokens 决定单元硬上限
# components / boundaries / reconcile：组件归属识别、跨语言边界归并（boundary_units），以及 snapshot_total / plan_scoped_total 双分母对账
```

机制要点：由 `app` 将 `hosts.probes` 探测到的 `probe_caps` 与探针执行回调 `tool_executor` 一并注入 `inventory`（`inventory` 零 `hosts` 导入、**零子进程构造**——探测子进程由 `hosts.probes` 按 `probes.json` 安全档独占构造与执行，回调仅回传产物）并写 `run.json`；`probes.json` 的 `resource_caps` 强制执行 `timeout_seconds`、`max_output_bytes` 与 `max_memory_mb`（`hosts/probe_runtime.py`：非托管运行时工具经独立单线程 `python -I -c` 启动器在 `os.execve` 前设置 `RLIMIT_AS`，规避多线程 `preexec_fn` 风险；所有探测工具统一叠加 Linux `/proc` 进程组 `VmRSS` 物理内存看门狗，避免 64 位 `javac`/Go 启动期多 GiB 虚拟地址预留被 `RLIMIT_AS` 误杀）；`javac` 通过纯标准库 JVMS `.class` `LineNumberTable` 解析器产出精确类/方法/字段行号，`go_list` 通过 `go list -e -json` 解析包与导入元数据（无函数级行边界，保真度保持 `mitigated` 以保留切片启发式边界）；`plan_run` 先经 `_filter_files_by_scope` 按 `scope`（`include`/`exclude`/`languages`）过滤复用快照清单后再划定 `plan_scoped_total` 与切片，使 `--snapshot-from` 分区切片范围自洽；`probes.json` 安全档独占构造 argv/env，校验不过降级 `heuristic_regex`；`components.py` 归纳目录/服务组件归属并输出组件索引，`boundaries.py` 将跨语言 FFI/HTTP/RPC 绑定尽量归并至边界分析单元（`boundary_units`）；S0 阶段的 `T3 ≥ 20k` 批量分诊切分与 `sub-20k` 合包及大文件重叠 ~40 行切块均在 `slicer` 内完成并写入 `unit.schema` 映射——单元硬上限 `compute_unit_hard_cap` = `min(窗口×20%, 50k)`（窗口未知按 35k；算得 <20k 即 `InvalidInputError` fail-closed），Hunt 深审合包与 T3 合批的尾组若 <20k 由 `_rebalance_tail_group` 并入前组或在 `[20k, cap]` 内二分，仍无法满足时把残余写入 `unit.risk_factors`（连接簇不经此路径：`Connector.stitch` 把尾部残余并入 Sink Verify 附件，见 §4.7）（Recon、Verify、Prove 与 `continuation` 不受此下限约束）；信号只排序不下结论；`prepare --link-prior-run` 的跨运行同源衔接机制见 §4.7（`Rating.link_prior_run_chains`）。失败语义：索引构建失败 → 该语言降级并如实披露，不中断全仓。

### 4.5 `ledger/` — 账本、锁、预算与工件（LED）

```python
class Ledger:                                  # SQLite WAL 单连接持有者（上下文管理器）
class EventStore:
    def append_event(self, run_id, event_type, payload, actor="service",
                     payload_version="2.1", *, in_tx=False) -> int: ...   # 仅 16 个注册类型
    def transition_state(self, run_id, to_state, reason, *, actor="service",
                         extra=None, in_tx=False) -> int: ...            # 仅 events.json 的 24 条合法边
    def replay_events(self, run_id) -> dict: ...                         # 状态/预算/任务/尝试视图由事件归约派生（--salvage）
class TaskQueue:
    def enqueue(self, run_id, task_key, kind, spec, priority=10.0, *,
                bucket_id=None, validate_spec=True, in_tx=False) -> str: ...
                                # 同 task_key 同 payload 幂等；异 payload 抛 ContentConflictError 拒入
    def claim(self, task_id, mode="driver", *, attempt_id=None, ttl_seconds=3600,
              run_dir=None, packet_ref=None, in_tx=False) -> dict: ...   # generation+1；仅 in_session 写 claim.json
    def submit(self, attempt_id, result_input, *, mode=None, claim_token=None,
               claim_json_path=None, validation_path=None, run_dir=None, dry_run=False,
               manifest=None, snapshot_root=None, downstream_specs=None, usage_data=None,
               derived_events=None, in_tx_callback=None, allowed_card_ids=None) -> dict: ...
    def reclaim_driver_orphans(self, run_id) -> list: ...      # driver 孤儿回收：driver run 重启/resume/pause --reclaim 调用，逐个 release_claim（同事务 attempt_released + 任务回 pending + 预算回补）
    def _record_rejection(...)   # 每次拒收回滚后写 validation.json；同一 attempt 第 3 次拒收即可重试失败并重排（MAX_REPAIR_ROUNDS=2）
class BudgetLedger:
    def reserve/settle/top_up(...); 桶 1/2/3 互不挪用；桶 2 动态消费规则内嵌
    def authorize_s4/reserve_s4/settle_s4(...); run --enable-s4 授权；桶 3 内强制 s4_consumed ≤ s4_limit
    def cede_bucket2_to_bucket3(...); 桶 2 残余显式让渡桶 3（仅 resume --cede-verify 调用），禁回流桶 1
    def calibrate_backpressure(self, run_id: str, completed_hunt_units: int,
                               candidates_produced: int, pending_hunt_units: int,
                               pending_verify_tasks: int, *, in_tx: bool = False) -> dict: ...
    def is_hunt_throttled(self, run_id: str) -> bool: ...
    def refresh_backpressure(self, run_id: str, *, in_tx: bool = False) -> bool: ...
    def allocate_adjudicate_pool(self, run_id, count, *, in_tx=False) -> int: ...  # --adjudicate 专项池
class ArtifactManager:
    def publish_artifact(self, run_id, kind, relative_path, content_bytes, *, generation=None,
                         report_generation_id=0, layer=None, in_tx=False, emit_event=True) -> dict: ...
                                # 临时文件+fsync+rename+幂等行
class RunLock: flock(LOCK_EX|LOCK_NB) + holder PID/启动时间/类型(long|short) + kill(pid,0) 陈锁回收   # locks.py
class ControlInbox: deposit(kind: "pause"|"top-up"|"cede"|"patch-holes", payload) / consume_once()          # locks.py
```

机制要点：**唯一 DB 连接持有者是 `ledger` 包（`dag_guard` 强制跨包零 `sqlite3`），每次写入均为 `BEGIN IMMEDIATE` 包络事务**；`submit` 事务内一并完成 done + 覆盖区间 + 工件引用 + 下游入队；`short` 锁遇同级冲突按 `busy_timeout` 有界退避；收件箱由 driver 在派发 tick 内事务消费；`EventStore.salvage_run` 重放事件重建 `guards`/`half_chains`/`connections`/`analysis_gaps`/`gate_results`/`findings`/`tasks`/`attempts` 与 `budget_dimensions`（含 `limit_val`/`settled`/`reserved`/`s4_limit`/`throttle_hunt`）；`coverage_intervals` 为 submit 事务内直写投影，salvage 后由服务层从磁盘 `tasks/<id>/result.json` 的 `coverage[]` 按 `(attempt_id, dimension, path, start, end)` insert-only 幂等再水化（畸形回执显式计数，回执附 `coverage_intervals_rehydrated`）；**三桶预算红线（上游 §3.4 三）**：桶 3 = 高危第二意见 + 可选 S4 机动池，未配置 `budgets.bucket_3_escalate` 时默认 `max(4, ⌈0.2×units⌉, ⌈0.1×est_hunt_packets⌉)`（种子恰落下限 4 且未显式配置时 `prepare` 回执告警，显式配置视为操作者决策〔RUN-LESSONS M3〕）；第二意见由幂等键与 `max_second_opinion_per_candidate`（默认 1，设 0 即不派发、记 `second_opinion_pending` 缺口并令 `G2` 判 `incomplete`）共同限定每个 finding 至多 1 个；S4 仅在 `run --enable-s4` 或 `prepare --enable-s4`/`RunConfig.enable_s4` 经 `authorize_s4` 授权（记 `budget_adjusted`，`operation=authorize_s4`）后派发，每个 Prove 任务先 `reserve_s4` 再 `settle_s4`，在桶 3 总额内强制 `s4_consumed ≤ s4_limit`（`s4_limit` 随桶 3 加额/让渡同步增长）；`top_up` 桶 1 时按校准候选密度联动保留桶 2（`verify_added = max(1, ceil(amount × ratio))`，`ratio` 取 `calibrated_candidate_rate`〔>0 时优先〕否则 `verify_ratio`；成对记 `budget_adjusted`（`operation=top_up_verify_sync`），`resume` 回执逐桶携带 `verify_sync_rule` 公式披露）且**不解除 `paused`**；严禁桶 2 闲置残余回流桶 1（Hunt），终局残余仅可留存或经 `resume --cede-verify N` → `cede_bucket2_to_bucket3` 显式让渡桶 3（要求无桶 1/桶 2 待办、在领或失败任务，否则 `StateError`；原子发一对 `budget_adjusted`〔桶 2 −N、桶 3 +N〕使重放与实时余额一致；遇长锁走收件箱 `cede`，driver 拒绝时记 `budget_adjusted`（`operation=cede_rejected`，额度不变）；调度循环从不自动调用）；`--adjudicate` 经 `allocate_adjudicate_pool` 使用操作者专项增量额度、不回扣三桶；首批完成即经 `calibrate_backpressure` 校准候选率并对低优 Hunt 背压降速〔实现细化：触发阈值为 `CALIBRATION_AFTER_HUNTS = 10` 个已完成 Hunt 任务的首个 cohort，非字面首个批次〕，待排队 Verify 积压回落至安全水位以内由 `refresh_backpressure` 原子解除 `throttle_hunt`；`usage.py` 负责 attempt 级遥测计数写入与只读汇聚（缺失记 `null` 不虚填）；`usage_task_coverage_ratio` 分母构成诚实披露——`expired` 租约从未执行、不可能消耗用量，剔除出分母并在 reason 披露排除数；失败 attempt 已到宿主、消耗真实不可测，保留在分母内〔RUN-LESSONS M4〕。`finalize` 的在领租约计数（含 G2 `in_flight` 与 D3b `queue_drained`）使用与 finalize 前置检查一致的租约谓词 `expires_at IS NULL OR 'driver-no-lease' OR >= now`——`NULL`（永不过期）与 driver 哨兵值必须计入在领，不得依赖 ASCII 排序巧合；`report --out-dir` 仅在 `--merge-runs` 下消费，单独传入一律 `InvalidInputError` 拒绝（2026-12-15 外评五：原静默忽略且跳过保护区检查）。`finalize` 的 `budget_exhausted` 终态理由按活条件计算：存在排队工作（按 kind 分组）∧ 其唯一供资桶余额为零（hunt→桶 1；verify→桶 2∨桶 3）才计入 `incomplete_reasons`；历史 `analysis_gaps` 中 `budget_exhausted` 事件仅留台账〔RUN-LESSONS D3a，收件箱加额续跑为设计内补救〕。**RUN-LESSONS D3b（2026-12-15）complete-with-residual**：可行动账本=单一谓词 unmet（与 patch-holes 同源），事件级计数器（skipped 声明/uncovered_tail 溢出/强信号 unexamined/隔离 `coverage_gap`）降为披露残差——`finalize` 向 `GateEngine` 传 `queue_drained`（pending/failed/queued=0 ∧ 在领租约=0）供 `G1-1` 活条件判定；`complete` 且残差非零时回执携带 `complete_residual`（uncovered_tail_overflow/strong_signal_unexamined/unresolved_skipped_ranges/declared_scope_categories/unprocessed_units 计数 + note）并写入 `coverage_summary` 供报告首屏渲染 `complete（含残差披露）` 结论；`coverage_gaps_present` 不再进入 `incomplete_reasons`（`termination_uncertain_budget_retained` 保留阻断——未知执行状态永不判 complete）。失败上报：`report_attempt_failure`（及 `TaskQueue.fail_attempt`）对 `in_flight` attempt 在同一事务记 `attempt_failed`（可重试重排 / 不可重试隔离）并写入 `availability='unavailable'` 遥测记录以区分“未完成”与“遥测缺失”，已提交 attempt 拒绝。失败落盘自身失败时记 `attempt_failure_unpersisted` 分析缺口（诚实留痕，不吞错）；包渲染异常记 `packet_render_failed` 分析缺口并挂起原任务（同任务重复渲染失败按缺口计数去重）；`budget_adjusted` 载荷操作子类型另有 `top_up_verify_sync`（桶 1 加额时桶 2 等比保留的成对记录之一）与 `calibrate_backpressure_summary`（校准汇总）——均为既有事件类型的载荷词表，不新增事件枚举。失败语义：`LockHeldError(holder_pid)`、`StaleAttemptError`、`BudgetExhaustedError(bucket)`、`LedgerCorruptError`（→ `salvaging` 或终局 `corrupt`）。

工件默认 `layer=None`，由路径推导：`run.json` 与 `snapshot/`、`inventory/`、`plan/`、`recon/`、`tasks/`、`candidates/`、`findings/`、`prove/` 属于 A；`report/` 与普通 `skill-review/` 属于 B1；`skill-review/portable.json` 属于 B2。

### 4.6 `hosts/` — 探测与双引擎适配（HST）

```python
class Doctor:  def probe(self, probe_cli=False, probe_level="conservative", ...) -> list[dict]: ...  # 四维 × enforced/mitigated/unknown
class ProbeRegistry: def build_probe(self, tool: str, files, *, tmpdir: str, extra_args=(), extra_env=None, binary_override=None) -> ProbeCommand: ...  # 独占 argv/env + resource_caps
class DriverAdapter:            # driver_protocol.py，typing.Protocol：调度循环只依赖此契约
    timeout_seconds: int; consecutive_failures: int
    def execute_worker(self, prompt, timeout=None, attempt_id=None) -> tuple: ...  # (parsed JSON, usage envelope | None)
    def extract_usage(self, result) -> dict | None: ...
def build_driver_adapter(host, binary, *, timeout_seconds=None, add_dir=None, output_schema=None, use_json_events=True) -> DriverAdapter: ...  # 唯一的 host → 生产适配器映射
class ClaudeDriverAdapter:                                        # 只读必选参数 + x-* 剥离后下发 + 无头 Worker 子进程
    def execute_worker(self, prompt, timeout=None, attempt_id=None, *,
                       json_schema=None, resume_id=None) -> tuple: ...
class CodexDriverAdapter:
    def execute_worker(self, prompt, timeout=None, attempt_id=None, *,
                       output_schema=None, resume_id=None) -> tuple: ...
class InSessionAdapter: def offer(self, run_id, batch_size) -> list: ...  # 可选嵌入适配器，不是 CLI 生产调度入口
class MCPServer: JSON-RPC 2.0 四工具；read_artifact 按 artifact_id 查表
class McpRunAdapter: ...  # 可选 run-bound facade；CLI `mcp` 直接使用 MCPServer
class ConcurrencyController: AIMD 窗口；retry.py 函数族（classify_exit_failure/backoff_delay_for_failure）: 双流故障分类 + 分钟级退避 + 熔断置 paused
concurrency_probe.py: probe_concurrency_limit(adapter, *, requested_cap, probe_timeout, latency_ratio, safety_factor, executor_factory, run_level_fn, soak_rounds=2) — 阶梯并发上限探测（1→2→4→…≤cap，直调 `_execute_once` 不递增熔断计数器；认证/限流/超时=受限信号，本地失败〔拉起/IO/格式〕不证明可用并发、该级判不 ok 并停止在最后成功档；中位延迟 > 基线×latency_ratio 判饱和；获胜档位默认做 2 轮持续负载浸泡，限频降档 `⌈ceiling/2⌉` 并披露 `stop_reason="sustained_rate_limited"`）；返回 {ceiling, effective=clamp(floor(ceiling×safety_factor)), stop_reason, levels, soak, probed_at}；`AuditService._load/_save_concurrency_probe` 以 `probes/concurrency.json` 做 mtime-TTL 缓存（常规结果 3600s，`baseline_failed` 判停结果短 TTL 600s 以便本地故障恢复后重探〔RUN-LESSONS M2〕；`--concurrency auto` 触发，AIMD initial=effective / maximum=ceiling，回执 `concurrency_probe` 披露）
```

机制要点：**只读与目录隔离参数是适配器构造默认值、每次调用必下发**——Claude `--print --output-format json` 之外固定 `--tools Read,Grep,Glob`、`--permission-mode dontAsk`、`--setting-sources user`；Codex 固定 `--sandbox read-only`、`--json`（启用 JSONL 事件流以提取 `usage`）与 `-C <隔离任务 cwd>`；其余（`--json-schema`/`--output-schema`、`--add-dir`、`--resume`/`exec resume`、`--model`/`-m`、`--effort`、`--max-budget-usd`、`-c`）由 `build_driver_adapter(..., add_dir=..., output_schema=..., use_json_events=...)` 按需下发（Schema 由 `AuditService.run` 经 `strip_x_keys` 剥离后传入）。适配器只做传输层剥离（围栏/散文包裹），语义修复严禁；解析/Schema 拒收时将原始载荷经 `write_validation_log` 校核后落盘 `tasks/<id>/validation.json`，可修后重交或重排（适配器支持 `resume_id` 原会话续接；`TaskQueue._record_rejection` 按 attempt 计拒收次数，`--dry-run` 不计，至多 2 轮修复，第 3 次拒收即以 `VALIDATION_REJECTED` 可重试失败结束该 attempt、释放额度并重排；`driver` 模式每次拒收即按 `max_retries` 有界失败重排）；用量按 `hosts.retry.build_usage_envelope` 的 `exact`/`estimated`/`unavailable` 阶梯诚实标注，无用量块记 `null` 不伪造；宿主提供的**已核证遥测字段**经 `_enrich_verified_host_fields` 追加进 `$defs/usage` 信封（〔实现细化〕2026-12-10 真宿主实测 Claude CLI 2.1.337 字段名后接线，`SDR21-012` 闭环：`cost_usd`←`total_cost_usd`、`context_window_tokens`/`max_output_tokens`/`model`←`modelUsage.<model>`、`cache_read_input_tokens`/`cache_creation_input_tokens`←usage 块、`subagent_spawned`/`subagent_completed`/`subagent_failed`←`subagent_stats`；全部可选键、宿主缺即不出现，Codex 无费用字段绝不发明；适配器把**完整宿主信封**（非仅 `usage` 块）传入 `build_usage_envelope`——定位器消费 `usage` 块、已核证字段增强读信封顶层 `total_cost_usd`/`modelUsage`/`subagent_stats`（2026-12-11 外审修复：此前仅包 `usage` 块使 driver 模式九字段静默丢失，单测因直喂整封而未拦截）；`AuditService.build_usage` 把九个已核证字段透传进 `tasks/<id>/usage.json` 记录（账本 `usage_records` 列仍按设计保持瘦身，列扩展为后续迁移批）；账本 `usage_records` 列不扩，新字段随 attempt `usage.json` 工件落档，列扩展为后续迁移批）；认证类确定性错误不重试，无签名异常默认可重试；**超时独立计数（按逻辑任务）**：`consecutive_timeouts` 与普通失败分设（阈值 `max(4, 2×max_consecutive_failures)`），计数器只按**逻辑任务**终局增减（SDR21-013/2026-12-12 外审 B2：重试后仍失败计 1 次、成功归零，绝不按 attempt 逐次累加——原实现在 `_execute_once` 内逐 attempt 增计，一次超时重试即计 2）；计数变更全部收口在 `execute_worker` 终局分支。并发探测对隔离实例 `fork_for_probe()` 直调 `_execute_once`（生产计数器零污染，SWR21-026）；本地失败（拉起/IO/格式）不证明可用并发——该级不 ok、基线本地失败 ceiling=0 披露 `baseline_failed`；`RunConfig.concurrency_probe_max`（1–64，默认 8）为阶梯上限。熔断错误消息点名 `--task-timeout`/`packet_max_chars`。**`claim_token` 定位**：`claims` 表只存 SHA-256，`submit` 未显式传 token 时读 `claim.json` 比对——它绑定“凭证文件 ↔ 账本”，不是身份鉴权；陈旧提交由 attempt 状态、`generation` 与 in-session 租约拒收（§5.1）。失败语义：`ProbeRefusedError`（安全档不过 → 降级）、`HostAuthError`（不可重试）、`CircuitOpenError`（Run → paused）。
`InSessionAdapter` 与 `McpRunAdapter` 是可选嵌入 facade；CLI 与 MCP 生产路径分别直接调用 `AuditService.next_batch` 与 `MCPServer`，且 CLI `next` 与 `MCPServer.handle_call("next")` 通过 `contracts/types.py` `build_next_envelope` 共用同构返回信封（`claims`/`remaining_pending`/`in_flight`/`budget_exhausted_buckets`/`stop_reason`/`guidance`）。

### 4.7 `analysis/` — S1–S4 流水线（ANA）

```python
class PacketBuilder:   def build_packet(...) -> Packet              # 分段预算；双定界包裹（verify/connect 按 task_kind 复用）
                           def build_hunt_packet(...) / build_recon_packet(...)
class Hunter:          def parse_worker_payload(self, raw_result, task_id) -> tuple  # 生产入口：候选/半链/probe/overflow
class GuardBaseline:   def sample_falsify(self, guards=None, *, snapshot_id="default", entrypoints=None, max_samples_per_guard=3) -> list[TaskSpec]  # S1 抽样证伪
class Triage:          def process_s2_signals(self, signals, *, dispositions=None, cards_cited=None, skipped_ranges=None, unexamined_categories=None, prior_skipped_retries=None, cleared=None) -> dict
class Connector:       def stitch(self, frontiers, probes, graph=None, *, min_batch_tokens=20000, chars_per_token=4, max_connections=50, budget=None) -> dict  # budget=None 时按 connector_pairing_estimate(frontiers, probes) 自适应（X-03：上限随待配对集规模放大至硬顶，耗尽缺口带 frontiers/probes/evaluations 计数）
class Dedup:           def fingerprint(candidate: dict) -> str  # 静态方法；sha256 四元组 = 发现身份
                           def propose_deduplication(...)          # 自动归并键 = 指纹 + source.path；异来源路径仅记 dedup_suggested
class Verifier:        def adjudicate(self, bundle) -> Verdict     # 四裁决 + 封闭等级组合
                           def adjudicate_second_opinion(...)      # 高危第二意见（corroborated/conflict_demoted/reverse_challenge_reviewed 落 finding.second_opinion）
class Rating:          def apply(self, finding, *, impact=None, exploitability=None, impact_why=None, exploitability_why=None, adjustment=None) -> FinalRating     # I×X 矩阵 + ±1 档审计
                           def link_prior_run_chains(...)          # XL 同 snapshot_id 摄取前序 chain-export.json
class ProveRunner:     def execute(self, finding, sandbox_cfg, *, run_dir=None, attempt_id="", prove_task_id="", target_dir=None, command=None, executor=None) -> ProveRecord  # prover.py：S4 四条件 OS 沙箱核查 → prove/<id>.json
                           def measure_os_sandbox(wrapper, ...) -> dict  # 经同一 wrapper 拉起自探针，OS 层实测四条件，不符即 SandboxUnavailableError
```

机制要点：`PacketBuilder` 按 `x-untrusted-derived` 注解自动包定界块并直接由权威 JSON Schema（`worker_result`、`finding`）及 `semantic_validator.ALLOWED_BLOCKERS`/`CLOSED_VERDICT_LEVEL_MATRIX` 同源派生 `output_contract` 封闭枚举与必填键（`recon` 独立提供 `Guard` 基线契约、`triage`/`connect` 映射到 `task_spec` 规范 `kind: "hunt"`、`derive_output_contract("verify")["allowed_evidence_levels"]` 锁定 `["E1", "E2"]` 禁止提前宣称 `E3`；严禁手写两套枚举）；`_build_worker_prompt` 在 `contract_hint` 中明确禁止顶层 `snapshot_id`/`unit_id` 并指引将其写入 `coverage[]`；包体预算按三级优先（显式 `packet_max_chars` > 窗口公式 > 16,000 chars 默认），单片段超限时按 manifest 行宽贪婪拆分扁平并行有界 `continuation`（切分估算预算取 `packet_continuation_budget_chars`、深度受 `packet_continuation_max_depth` 封顶，禁发空包/虚报覆盖）；`Verifier` 走独立 attempt（`verify_attempt_id != hunt_attempt_id` 由 ledger 强制）；越界阅读与最大跳数及高危变体搜索软上限（`verify_max_files` 与 `verify_max_hops` 均从 `config.json` 顶层 `RunConfig` 透传到 verify `task_spec` 及验证摄取端，`variant_search.schema_version = "2.1"`）触顶截断并经唯一收口降级为 `needs_validation(E1)` 且记 `soft_cap_truncated` 分析缺口；**高危（High/Critical）`confirmed` 强制第二意见**：每个 finding 派生 1 个任务（幂等键 `verify:second-opinion:<finding_id>`，优先级 35，路由桶 3；`budgets.max_second_opinion_per_candidate=0` 时不派发并记 `second_opinion_pending` 缺口），策略取 `run_dir/config.json` 的 `second_opinion_mode` 写入任务 spec `second_opinion_strategy` 与 `output_contract`（默认 `heterogeneous` 在 `in-session` 下只是路由指示，系统无法检测宿主是否真换模型；`driver` 模式单适配器即同模型，提示渲染器自动注入同模型反向挑战引导并在裁决时记 `second_opinion_same_driver_model` 缺口〔含 `finding_id`/`attempt_id`〕披露；单模型环境配 `reverse_challenge` 反向挑战视角）；结论写 `finding.second_opinion`（一致 `corroborated`，冲突降级 `needs_validation` 并记 `conflict_demoted`——含 **E3 棘轮语义**：`E3` 发现遇 `conflict_demoted` 时 `adjudicate_second_opinion` 记录真实 `from_level`（`E3→E1`）统一回落 `needs_validation(E1)` 且保留 `prove/<id>.json` 不删除，重升须重走 `E1→E2→E3`；`reverse_challenge` 策略下 Worker 返回 `reverse_challenge_reason` 论证而非改判，Verifier 记 `resolution=reverse_challenge_reviewed` + `perspective=single_model_reverse_challenge` + `counter_hypothesis`，裁决与证据等级不变，G2 视为第二意见已完成），G2 对已确认高危核验其存在（上游 §3.3 三/3、G2）；`Rating.link_prior_run_chains` 严格按当前 `snapshot_id` 一致性摄取前序 `chain-export.json`（不匹配抛 `SnapshotDriftError`），按指纹并入并落 `provenance.prior_run_ref`，衔接边支撑的发现初始 `E1`、经本 Run verifier 确认方升 `E2`（归位于 `rating` 系复用同一 Verify 收口与指纹结构，`prepare` 仅做核验取数，上游 §4.2）；`Dedup.propose_deduplication` 以“指纹 + `source.path`”为自动归并键：同键归并（记 `candidate_deduplicated`，代表候选在 `provenance.candidates` 保留全部来源 ID），同指纹异来源路径双方保留并各自 Verify，仅记 `dedup_suggested` 缺口（设计裁决：避免一条攻击路径未经验证被吞并而漏报）；**`ProveRunner` 仅在 `run --enable-s4` 且四项 OS 沙箱（无外网/目标只读/仅写指定 tmpdir/CPU·内存·时长硬上限）全满足时执行**：配置级核查后，若由 Runner 自行拉起目标命令，先经 `measure_os_sandbox` 以同一 `sandbox_cfg.wrapper` 前缀、净化环境、`cwd=tmpdir` 与 rlimit 拉起自探针子进程，实测网卡集合 ⊆ `{lo}`、目标根不可写（`os.access`，不落盘）、tmpdir 可写、生效 `RLIMIT_CPU`/`RLIMIT_AS` 介于 0 与申请值之间，实测矛盾抛 `SandboxUnavailableError(missing_checks, measured)`、探针不可运行或 `wrapper` 畸形记 `missing_checks=["os_probe"]`，目标命令以 `wrapper + command` 运行；嵌入方注入 `executor` 时由嵌入方自证。`prove/<id>.json` 工件体与 `finding` `$defs/prove_record`/`worker_result` `$defs/prove_record` 均注册支持 `os_probe`（`mode=measured|executor_attested`）；CLI 不下发 S4 沙箱配置，CLI 下 S4 恒记 `s4_sandbox_unavailable`。失败语义：包溢出 → `packet_overflow` 缺口（溢出项携带 `estimated_count`〔预估未检条目/行数〕；写时 `disposition`：`queued_followup`=拆分成功已入续查任务记账不阻断 / `uncovered_tail`=触顶未覆盖真洞（披露残差〔D3b〕）；**worker 自报 disposition 不作判别依据**，仅程序侧记录可信，分类器 `classify_overflow_payload` 对 legacy 载荷按 reason 形态保守回判）；`hunter_overflow` 与未配对 `sink_probe` 在 `Hunt` 入库后按深度 1、单类上限 16（`MAX_OVERFLOW_FOLLOWUPS_PER_RUN`/`MAX_SINK_PROBE_FOLLOWUPS_PER_RUN`）且桶 1 有余量时自动入队有界续查任务（`overflow-followup:*`、`sink-probe:*`，`pipeline_ops.py` 构造，`cont:` 前缀不膨胀 G1 原始单元分母；`hunter_overflow` 原始事件维持不采信 worker 自报 `disposition` 的 F8 约束）；触顶或桶 1 耗尽记 `uncovered_tail` 并维持 D3b 披露残差不阻断 `complete`；例外残余 → G1 gap 分类学（〔D3b 2026-12-15〕唯一可行动阻断=unmet 账本；强信号域 `unexamined_categories` 声明与 `uncovered_tail`/`skipped_ranges` 均为披露残差——`complete_residual` 回执 + 首屏显著呈现、不再阻断；普通跨边界声明转 `declared_scope_categories` 非阻断披露〔SDR21-056/SWR21-027/STR21-129〕）；`SandboxUnavailableError` → 拒执行 S4 并维持 `E2`。

### 4.8 `knowledge/` — 目录与准入（KNW）

```python
class KnowledgeCatalog:
    def active_card_ids(self) -> list[str]: ...
    def get_applicable_indices(self, lang: str, is_jvm: bool | None = None,
                               include_deprecated: bool = False,
                               enabled_extensions: Iterable[str] | None = None,
                               has_c_interface: bool | None = None) -> tuple[list[str], list[str]]: ...
    def get_signals_for_language(self, lang: str, include_deprecated: bool = False,
                                 include_extensions: bool = False) -> list[dict]: ...
class CardAdmissionChecker:
    def validate_signal_ci(self, signal: dict, card: dict | None = None,
                           forbidden_terms: Sequence[str] | None = None) -> tuple[bool, list[str]]: ...
    def validate_apis_registry(self, apis_registry: Sequence[dict],
                               cards: Sequence[dict] | None = None) -> tuple[bool, list[str]]: ...
    def validate_card_ci(self, card: dict, apis_registry: Sequence[dict] | None = None,
                         sibling_cards: Sequence[dict] | None = None,
                         forbidden_terms: Sequence[str] | None = None, require_review: bool = False,
                         check_signals: bool = True, similarity_threshold: float = 0.72) -> tuple[bool, list[str]]: ...
    def check_leak_zero(self, texts: str | Iterable[str],
                        forbidden_identifiers: Sequence[str] | None = None) -> tuple[bool, list[str]]: ...
```

`catalog.py`：16 语言索引与 `active/deprecated` 生命周期、基座条件化矩阵（TS→JS 恒真；C++→C 仅当 C++ 源或头文件命中 C 接口/内存信号 `C_INTERFACE_RE`；Kotlin/Scala→Java 按 JVM 构建证据，否则 `platform_unknown`；Objective-C→C 恒真——每个 .m/.mm 翻译单元本身就是 C 翻译单元，无需信号条件化）。`admission.py`：信号三查 + 卡片六检 + `knowledge/registry/apis.json` 正向登记；未登记接口 CI 失败。可选框架扩展包：`prepare` 校验 `RunConfig.framework_packs` 每个包含 `manifest.json` 且不在审计目标内（否则 `InvalidInputError`，不建 run 目录），真实路径写 `config.json`、`plan.json` 的 `knowledge_extension_packs` 披露 `pack_id`/`version`/`framework`/`root`；S0 `SignalScanner(extension_dirs=…)` 合并启用包信号，`status=deprecated` 信号跳过；任务包经 `_knowledge_catalog` 追加 `[EXT:<framework>]` 卡片行。失败语义：任一检查失败即拒合入（CI 级，不进运行时）。

### 4.9 `reporting/` — 覆盖、渲染、脱敏与自审（RPT）

```python
def coverage(manifest: list[dict] | dict, intervals: Any, *,
             plan_scoped_paths: Iterable[str] | None = None,
             excluded_intervals: Any = None,
             gaps: list[dict] | None = None) -> dict: ...       # 单一纯函数，区间并集去重，双分母
class Generator:
    def stage_for_finalize(self, generation, *, generation_id=None, findings=None, coverage_summary=None,
                           cost_metrics=None, events=None, anomalies=None, self_review_inputs=None,
                           salvaged_from_corrupt=None, inline_body_max_bytes=..., lessons_md=None,
                           capabilities=None, extra_payloads=None) -> dict: ...
    def commit_staged(self, staging, *, final_state=None, state_reason=None) -> dict: ...
    # G3/G4 通过后发布：单账本事务登记完整清单+推进 report_generation_id+提交终态（A2 唯一提交点），
    # 随后尽力镜像到遗留固定路径
    def cleanup_staged(self, staging) -> None: ... # G3/G4 失败时丢弃暂存（含代次目录）
class SecretMasker:
    def sanitize_layer_b1(self, payload) -> Any                  # B1 递归遮蔽密钥字面值，保留路径与结构
    def sanitize_layer_b2(self, payload, *, forbidden_identifiers=None,
                          lock_export=True) -> dict: ...         # B2 高基数私有名词元边界过滤 + 安全词白名单
class SelfReview:
    def metrics(self, *, run_id="run-unknown", generation_id="gen-00000001", run_state="incomplete", coverage_summary=None, cost_metrics=None, findings=None, events=None, fidelity_stats=None, untrusted_derived_texts=None, protocol_overhead_inputs=None, empty_receipt_bytes=None) -> tuple[SkReviewDoc, PortableDoc]        # B1 SKILL-REVIEW.md + B2 portable.json（始终落盘，外传锁闭）
class CostTracker:
    def record_task(self, kind: str, is_retry: bool = False) -> None: ...
    def set_executed_tasks(self, counts: dict[str, int]) -> None: ...
    def set_loss_stats(self, stats: dict[str, int]) -> None: ...
    def set_tokens(self, tokens: int, source: str = "exact") -> None: ...
    def set_cache_hits(self, count: int, source: str = "exact") -> None: ...
    def compute_metrics(self, *args, **kwargs) -> dict: ...     # COST.md 容量/成本与 invalid_task_ratio 等 6-10 指标
def consolidate_runs(run_dirs, *, output_dir=None, include_rejected=False) -> dict: ...  # consolidate.py 跨分区汇总 FINAL-SECURITY-ISSUES.md + FINAL-LESSONS.md
def build_clusters(findings, *, min_members=2) -> dict; def render_cluster_section(payload, *, is_zh=True) -> list[str]: ...  # clusters.py 同根因聚类派生视图〔RUN-LESSONS D1，SDR21-058〕：键=指纹归一化 sink path+symbol（回退 sink dict）；confirmed 专属、单例不入组且显式计数、成员链不合并；确定性排序相同输入逐字节恒等；渲染 SECURITY-ISSUES.md 附加节（诚实披露"同汇点≠同缺陷类"）
```

机制要点：报告 100% 由账本投影机械渲染；`finalize` 在原子发布阶段同步自动导出层 A `candidates/chain-export.json` 供后续 `--link-prior-run` 跨运行消费，同时生成单文件结构化 `report/SECURITY-ISSUES.md`（总表 + `confirmed`/`needs_validation`/`unverified` 分区详述，修复建议兼容 `remediation.change` 与 `remediation.summary` 回退）；REPORT.md 首屏终态区〔RUN-LESSONS D3b/D2-A，2026-12-15〕：complete-with-residual 结论标签（`i18n.complete_residual_label`，残差计数与回执 `complete_residual` 同源）+ 未连接半链按 `record_kind` 分型（frontier/sink_probe/other 显式桶）并由 `s6_metrics.build_lessons_markdown` 自动填充 `report/lessons.md` 元信息表、`SelfReview` 自审结论及 `events.db` 运行期诊断明细；`CostTracker` 输出 `COST.md` 及 `SKILL-REVIEW.md` 中基于真实 `quarantined_tasks`/`failed_tasks` 核算的 `invalid_task_ratio`；`protocol_overhead_ratio` 仅计非目标源码的协议与索引开销（从 `packet.json` 字节中扣除 `<untrusted_code>` 代码正文，与 `FIXED_PROMPT_TOKEN_ESTIMATE` 一致）〔双口径澄清，2026-12-11 外审〕该指标存在两个**有意分层**的出处：`s6_metrics` 从真实 `packet.json` 字节测得（分子=协议字节//4，分母=实际 attempt token，`COST.md`/`lessons.md` 用此测得值）；`SelfReview` SLO 在账本遥测缺失时退化为固定段估算（`fixed_prompt_tokens × executed_tasks / total_tokens`，status 恒标 `estimated` 并注明宿主遥测不分账）——两者分母不同、披露口径各自诚实，不得互相冒充；`report` 命令读取最近**完整已发布代次**的磁盘卷宗，对 `active` 等非终态 run 读取属合法只读操作（`finalize → report → resume` 修洞循环依赖它），无 report_generation_id 时按 "Report not found" 拒绝；`consolidate_runs` / `report --merge-runs` 跨多分区合并生成 `FINAL-SECURITY-ISSUES.md` 与 `FINAL-LESSONS.md`；`COVERAGE.md` 渲染覆盖维度语义图例（`dimension_legend`，标注区间并集口径 "union of lines, not sums"）与 `coverage_holes` 洞清单（前置于台账明细，超出 50 条折叠为计数指针）；`salvaged_from_corrupt` 强制标注且禁判 `complete`；`REPORT.md` 首屏覆盖率行以行数计并标注 `**Coverage Breakdown** (lines)`（`G0` 明细与 `run_prepared` 中的 `plan_scoped_total` 以文件数计，`G1` 以单元对账，事件载荷不改名）；发现卡片按固定顺序渲染：编号/紧迫度 → 裁决/证据等级/严重度 → 影响与可利用因子 → `Source → Sink` 链（单链超内联上限另行外移）→ 守卫 → 攻击者前提 → 修复/回归测试 → 末行溯源（`provenance` 中 Hunt/Verify/Prove 任务与尝试 ID，缺省“未记录”）；主报告总体积预算 `DEFAULT_MAIN_REPORT_MAX_BYTES = 512 KiB` 且为硬上限，预算覆盖指针、尾段与最终 UTF-8 字节数；首屏统计与优先条目永不外移，下一张卡片会超预算时，该卡及其后全部卡片整卡写入 `report/details/<fid>.md`，主报告只留一条说明与逐条 `- [fid](details/fid.md) [Px] title` 指针；仍超限时发现总表迭代分页至 `report/details/findings-table.md` 并留指针（至多保留首行，最小文档仍超限则显式披露超出字节数，不静默违约）——分页每轮由冻结的首屏/表头/尾段区域重新组合整份文档，禁止原地复用陈旧下标〔2026-12-12 外审 P0 修订：原地改写同一列表使第二轮起切片位移、吞掉卡片正文，旧字节断言被损坏字节假性满足〕，验收要求每条发现都保留完整正文或有效附件指针而非仅总字节数达标；REPORT.md 首屏呈现真实终态缺口清单（`coverage_holes`，与历史台账 `coverage_gaps` 记账分列、空清单显式呈现）〔2026-12-12 外审：`unmet_context` 区间差集条目并入洞清单——事件清单对该缺口类型不视〕；遥测侧对部分 attempt 有用量的“exact”总和降级披露为 `subtotal` 并写明分母基础（已知小计不冒充完整总量）；`i18n` 只作用于自然语言字段，键与枚举恒英文；遥测缺失记 `null` 并写原因，校验 `<untrusted_derived>` 注入模式告警。

---

## 5. 关键机制时序

### 5.1 `submit` 单事务（幂等与代次）

```mermaid
sequenceDiagram
    actor W as Worker / 子 Agent
    participant SUB as submit（或 driver 入库器）
    participant DB as events.db（short 锁内）
    W->>SUB: submit --attempt A1（in-session 读 0600 claim.json / driver 读内存上下文）
    Note over SUB: 传输剥离（禁止语义补全）+ 重算规范化 JSON 摘要
    SUB->>DB: 获取 short 锁 + BEGIN IMMEDIATE
    Note over DB: 事务内按序核验：attempt 存在且非 superseded/expired/failed → generation 与任务一致 → 已提交摘要（幂等/冲突）→ in-session 租约未过期 → token 摘要与 claims 一致
    alt 旧代次、已过期、租约到期或 token 摘要不符
        DB-->>SUB: ROLLBACK
        SUB-->>W: STALE_ATTEMPT（确定性拒收）
    else 已提交 attempt 且摘要一致
        DB-->>SUB: ROLLBACK
        SUB-->>W: 幂等返回原回执（不新增事件）
    else 已提交 attempt 且摘要冲突
        DB-->>SUB: ROLLBACK（保留原 done/结果，不改原投影）
        Note over SUB: 冲突载荷写 tasks/<id>/validation.json 并记 attempt_failed 冲突告警（不新增事件枚举）
        SUB-->>W: CONTENT_CONFLICT（确定性拒收）
    else Schema/语义校验失败
        DB-->>SUB: ROLLBACK
        Note over SUB: 原始被拒载荷落盘 tasks/<id>/validation.json
        Note over SUB: validation.json 记 rejection_count / repair_rounds_used / max_repair_rounds / requeued（--dry-run 不计）
        SUB-->>W: VALIDATION_REJECTED（同一 attempt 至多 2 轮修复；第 3 次拒收即可重试失败、释放额度并重排）
    else --status failed 失败上报（仅 in-flight attempt）
        SUB->>DB: 记 attempt_failed（--reason ≤500 字符）+ 可重试重排 / 不可重试隔离 → COMMIT
        SUB-->>W: 失败回执（不产生 done 投影；已提交 attempt 拒绝）
    else 通过且 --dry-run
        DB-->>SUB: ROLLBACK
        SUB-->>W: 仅返回校验通过回执
    else 通过且正式提交
        SUB->>DB: done + coverage_intervals + 工件引用 + 下游入队 → COMMIT
        SUB-->>W: 回执（生成唯一 attempt_id 提交记录）
    end
```

### 5.2 三级锁与控制收件箱

遇 `long` 锁：`run/resume/resume --salvage/finalize` 非阻塞拒启（报 holder PID）；`pause`、`resume --top-up`、`resume --cede-verify`、`resume --patch-holes` 投 `control/`（`kind` 为 `pause`/`top-up`/`cede`/`patch-holes`，与 `locks.CONTROL_KINDS` 单源一致）后立即返回，由 driver 派发 tick 事务消费。无长锁时 `resume`（含 `--salvage`）、`finalize` 与收件箱类命令取 `short` 锁直写。遇 `short` 锁：与 `busy_timeout` 对齐的有界退避。只读命令永不取锁。铁律：账本写入只发生在当前锁持有者事务内。

### 5.3 `finalize` 与 `--adjudicate`

`finalize`：取 `short` 锁 → 核验快照根哈希与投影完整性 → 评 `G1`、`G2` 定目标终态（`complete` 或 `incomplete(原因枚举)`）→ **按目标终态暂存机械渲染全部交付物（层 A `candidates/`·`findings/` 记录与层 B1 `report/*`·`SKILL-REVIEW.md`、层 B2 始终落盘的 `portable.json` 同批暂存）** → 评 `G3`（同代对账）与 `G4`（脱敏/匿名导出边界）→ 通过则**在单个账本事务内**完成：完整 `artifacts` 清单幂等登记 + `runs.report_generation_id` 推进（`+1`）+ 终态迁移（`A2` 单一提交点）；暂存字节先 `fsync` 进不可变代次目录 `report/generations/<gen>/`，事务提交后尽力镜像到固定遗留路径（镜像失败不影响权威副本）；若 `G3`/`G4` 不通过或写/事务失败则中止（抛 `StorageError`）、回滚并清理暂存，保持既有一代完整无损——读者按账本代次解析 `report/generations/<gen>/`，只可能看到完整旧代或完整新代。

`--adjudicate`（**先校验后迁移**）：仅允许从 `complete`/`incomplete` 发起（否则 `StateError`）→ 先做完整性核验（快照/工件漂移时经 `adjudicating → finalizing → corrupt` 落终局并抛错）→ 读取并解析复核载荷，逐条核验目标 `finding_id` 存在、当前等级为 `E1`、裁决属四值之一，并在内存中构造更新后的 Finding 跑语义校验——**任一条不通过即 `InvalidInputError` 整批拒绝，Run 状态、`revision` 与报告代次均不变，修正后可直接重试** → 全部通过后才 `complete/incomplete → adjudicating`，经 `allocate_adjudicate_pool` 记专项额度，为每条目标创建独立复核 `verify_attempt`（`confirmed` 升 `E2`，`rejected` 附反证锚点）→ `adjudicating → finalizing` 按上述同一管道重评并新代次发布；不触碰冻结快照与 Hunt 历史。**崩溃恢复**：若进程在 `adjudicating` 中途退出，再执行一次普通 `finalize`（不带 `--adjudicate`）即经 `adjudicating → finalizing` 收敛到终态并发布新一代。

```mermaid
sequenceDiagram
    actor U as 操作者
    participant SVC as AuditService.finalize
    participant DB as events.db（short 锁内）
    U->>SVC: finalize --adjudicate adjudications.json
    SVC->>DB: 读 Run 状态
    alt 非 complete/incomplete
        SVC-->>U: StateError（退出码 3）
    end
    SVC->>SVC: 完整性核验（快照根哈希 + 工件）
    alt 漂移或账本损坏
        SVC->>DB: adjudicating → finalizing → corrupt
        SVC-->>U: SnapshotDriftError / LedgerCorruptError（退出码 1）
    end
    SVC->>SVC: 解析载荷 + 逐条校验（存在、E1、裁决合法、语义校验）
    alt 任一条不合法
        SVC-->>U: InvalidInputError（退出码 2；状态/revision/代次不变，可重试）
    else 全部合法
        SVC->>DB: → adjudicating；allocate_adjudicate_pool；写复核 attempt 与 Finding
        SVC->>DB: → finalizing；G1–G4；原子发布 report_generation_id+1
        SVC->>DB: → complete / incomplete
        SVC-->>U: 新代次回执
    end
    opt 进程在 adjudicating 中途崩溃
        U->>SVC: finalize（不带 --adjudicate）
        SVC->>DB: adjudicating → finalizing → 终态 + 新代次
    end
```

---

## 6. 错误模型（跨模块统一）

所有错误类定义于 `contracts/errors.py`（`AuditError` 子类，`exit_code` 即 CLI 退出码；主机侧细分类在 `hosts/errors.py`）。

| 错误（错误码） | 退出码 | 层 | 语义 | 可恢复性 |
|---|---|---|---|---|
| `StaleAttemptError`（`STALE_ATTEMPT`） | 3 | ledger | 迟到旧代次、已失效 attempt、in-session 租约到期或 `claim_token` 摘要不符 | 否（必须走新 attempt） |
| `ContentConflictError`（`CONTENT_CONFLICT`） | 3 | ledger | `submit` 同 attempt 提交与已落账回执不同摘要，或 `enqueue` 同 `task_key` 传入不同 payload | 否（保留原结果/原任务定义与回执，以既定 `attempt_failed` 载荷或 `validation.json` 记冲突告警，**绝不新增第 17 个事件枚举**） |
| `StateError` | 3 | app/ledger | 命令与当前 Run 状态不符（如对非终态 `--adjudicate`、非法迁移边） | 否（按状态机先迁到合法前态） |
| `LockHeldError` | 3 | ledger | 写命令遇活跃长锁 | 否（等待或投递收件箱） |
| `BudgetExhaustedError` | 3 | ledger | 指定桶耗尽 | 触发桶 2 消费/背压/`--top-up` |
| `VersionMismatchError` | 2 | app/ledger | `run.json` 记录的 `schema/skill/knowledge_version` 不受当前工具包兼容支持 | 否（拒绝对活跃或未完成 Run 静默迁移） |
| `InvalidInputError` / `RunMismatchError` | 2 | app/hosts | 用法或配置非法（含 `--adjudicate` 载荷非法/目标非 `E1`、单元硬上限 <20k），或宿主/Run 不匹配（`RunMismatchError` 定义于 `hosts/errors.py`） | 是（修正输入后重试；不改变 Run 状态） |
| `LimitExceededError` | 2 | contracts | 超出显式配置或边界资源限额 | 是（调整预算或分批规模后重试） |
| `SchemaLoadError` | 2 | contracts | Schema 含未支持的非 `x-*` 关键字或无法加载 | 否（CI 级拦截） |
| `RegistryUnregisteredError` | 2 | contracts | 未登记事件/Schema/探针 | 否（开发期拦截） |
| `ValidationRejected`（`VALIDATION_REJECTED`） | 4 | contracts | schema/语义不合格（原文已入 `validation.json`） | 是（同一 attempt 至多 2 轮修复后重交；第 3 次拒收即可重试失败并重排） |
| `GateFailedError` | 4 | contracts | `G0` 等前置门禁未通过（注：`finalize` 的 `Generator.stage_for_finalize` 暂存阶段发现 `G3`/`G4` 越界或原子发布写失败时抛 `StorageError`〔`LedgerCorruptError` 别名，退出码 1〕以保既有一代） | 视门禁：补齐后重跑或落 `incomplete` |
| `SafetyApprovalRequiredError` | 5 | hosts | 能力卡写/执行/网络任一维非 `enforced` 而 `safety_acceptance.user_approved` 未确认 | 是（操作者确认后重跑 `prepare`） |
| `PathEscapeError` / `FsUnsupportedError` | 5 | snapshot | 三根/非本地 POSIX FS 违规 | 否（修正部署后再来） |
| `SnapshotDriftError` | 1 | snapshot | 采集期漂移或共享挂载篡改 | 新 Run；篡改判 `corrupt` |
| `ProbeRefusedError` | 5 | hosts | probes 安全档校验不过 | 降级 `heuristic_regex` 并披露 |
| `SandboxUnavailableError` | 5 | analysis | S4 四项 OS 沙箱前提缺项 | 拒执行 S4，保持 `E2` 继续收尾 |
| `HostFailureError` / `HostAuthError` / `CircuitOpenError` / `TerminationUncertainError` | 5 | hosts | 宿主调用失败基类 / 认证失效 / 熔断 / 子进程退出态不确定（`TerminationUncertainError` 定义于 `hosts/errors.py`） | Auth 终止；熔断置 Run→paused；不确定态按可重试处理 |
| `LedgerCorruptError`（别名 `StorageError`） | 1 | ledger/reporting | 账本/投影损坏，或 `finalize` 暂存后 `G3`/`G4` 校验与发布写失败 | `resume --salvage` 重放或终局 `corrupt` |
| `CorruptRunError`（=`LedgerCorruptError` 别名） | 1 | contracts | 打开损坏/不匹配版本 Run 的对外可读别名（`errors.py` 显式赋值别名） | 同 `LedgerCorruptError` |
| `InvalidStateError`（=`StateError` 别名） | 3 | contracts | 状态迁移冲突的对外可读别名（`errors.py` 显式赋值别名） | 同 `StateError`（退出码 3） |

---

## 7. 数据存储与可观测设计（概要）

1. **SQLite WAL 配置与核心逻辑表键约束**〔实现细化：以下 `PRAGMA` 与 `claims` 独立索引表为实现层细化〕：
   - 连接参数：`journal_mode=WAL`、`synchronous=FULL`、`foreign_keys=ON`、`busy_timeout` 与短锁退避对齐。
   - 核心表及主键/唯一键（`ledger/db.py`）：`events(seq PK AUTOINCREMENT, event_id UNIQUE, run_id, revision, event_type, occurred_at, actor, payload_version, payload_sha256, payload_json, UNIQUE(run_id, revision))`（只追加 16 类型）；`tasks(task_id PK, run_id, task_key, kind, bucket_id, state, priority, generation, spec_digest, spec_json, UNIQUE(run_id, task_key))`；`attempts(attempt_id PK, task_id, generation, mode, status, token_digest, expires_at, result_digest, …, UNIQUE(task_id, generation))`；`claims(attempt_id PK, run_id, task_id, token_sha256, generation, expires_at)`（仅存摘要与时限，绝不存明文 token，独立于 `0600` 权限 `claim.json`）；`artifacts(artifact_id PK, run_id, kind, layer, relative_path, size_bytes, report_generation_id, generation, …, UNIQUE(run_id, relative_path, report_generation_id))`；其余投影表 `runs`、`budget_dimensions`、`reservations`、`usage_records`、`coverage_intervals`、`units`、`findings`、`guards`、`half_chains`、`connections`、`analysis_gaps`、`gate_results`（控制收件箱是 `control/` 目录文件，不入库）。字段级契约一律以 8 份权威 Schema 为准；物理目录按层 A/B1/B2 隔离（`SYSTEM_DESIGN_V2_1.md` §3.4）。
2. **可观测日志与安全监测埋点**：
   - 运行诊断轨迹：`tasks/<id>/validation.json`（保留被拒原始 JSON 与校验故障明细）、`tasks/<id>/usage.json`（仅记录实测/信封遥测，缺则 `null`）、`report/AUDIT-TRAIL.md`（Run 到 Finding 全链路溯源）；
   - 运行时安全体检：`skill-review/SKILL-REVIEW.md` 统计按保真度分层的检出/确认率、卡片零产出率、重试/隔离损失及 `<untrusted_derived>` 自由文本注入模式告警。〔实现细化 2026-12-10，跨 run 教训 X-01/X-02 修复〕卡片引用率（`cards_cited`）聚合的**权威数据源是磁盘 `tasks/<id>/result.json`**（账本 `attempts.receipt_json` 是不含引用列表的瘦身提交记录，仅作缺盘回退）——此前误读账本曾使真实 run 的引用率恒报 `0/150`；错误检测器**只计真失败事件**（`attempt_failed`），`analysis_gap_recorded` 记账缺口走覆盖/缺口检测器与 `AUTO-03`，不计入错误数。〔实现细化 2026-12-11 外审死代码裁决批〕按 Q8-5 同一纪律复核外审点名的"仅测试引用"符号：`AuditService.activate`（故障注入/隔离测试装定 run 态的测试装缝）、`ReportGenerator.generate_all`（报告测试主入口缝）、`InSessionAdapter`/`McpRunAdapter`（测试背书的一次性门面）、`triage_strong_signals`/`Hunter.harvest`/`Dedup.fingerprint`/`Collector.freeze`/`get_base_languages`/`inclusion_summary`（各自有活跃 L1 测试引用，部分为 STR 证据文件）——**全部判活保留**，非死代码；真正删除的只有无引用实现细节：`PacketBuilder._is_derived_field`（双分支相同恒真）、`_normalize_portable_metrics` 的 `slo_values` legacy 回退（无生产者的键）、generator 未用 `_logger`、`SelfReview.metrics` 未用 `language` 形参、`dedup.py` 未用 `Tuple` 导入、`packets.py` 重复拼接行；`_usage_from_block` 与 `_kill_process_group` 双宿主字节级重复分别收敛到 `hosts/retry.py` 与新模块 `hosts/proc_utils.py`（终结健壮性修复不再可能只落一个宿主）；`SelfReview` 异常类别词表单源化到 `contracts/types.py`（`reporting.self_review.CATEGORIES` 直接引用；`knowledge/` 为无业务依赖叶包，其 `admission.py` 保留受 `TestSelfReviewVocabularySync` 锁死的字面量副本）。

---

## 8. 详细设计边界、版本兼容与 v1 → v2.1 迁移映射

按团队约定与参考体例，**不做类级详细设计**：算法细节、字段级契约、测试夹具由代码与各责任域测试承载，本文只锁定到"接口签名 + 机制要点 + 失败语义"粒度。

**版本兼容、回滚与安全降级策略**：
- 对齐上游设计 §3.4 二/4：`run.json` 固化记录 `schema_version`、`skill_version` 与 `knowledge_version`；读取不受支持的旧格式或未来版本 Run 时直接抛出 `VersionMismatchError`（退出码 2）拒绝，**严禁对活跃或未完成 Run 做静默自动迁移**。
- 发布回滚保证：`finalize` 的先写临时文件 → `fsync` → 原子 `rename` → `artifacts` 幂等替换保证了任何中途故障均不会污染上一完整发布的 `report_generation_id` 代次；DB 投影损坏仅在 append-only 事件页完好时经 `resume --salvage` 从零重放恢复并强制标为 `salvaged_from_corrupt`。

v1 代码（`auditkit` 九包 + 22 份 schema）的迁移处置基线——**历史记录：代码基线 `2.1.0` 已完成下表迁移**，模块现状以 §3.3 为准（下表“N 模块”为 v1 时的计数；现 `contracts/` 7、`ledger/` 7、`hosts/` 13 模块（2026-12-11 增 `proc_utils.py`））：

| 现存 | v2.1 去向 | 关键改造 |
|---|---|---|
| `contracts/`（5 模块）+ 22 schema | 保留壳，重建内容 | 22→8 合并为顶层 Schema + `$defs`；新增 `strip_x_keys` 与 registry 校验（SDR21-001/002/003） |
| `snapshot/`（3 模块） | 改造 | 共享挂载（COW/硬链接/euid）、根哈希复核、双分母 |
| `inventory/`（7 模块） | 改造 | 三档 `SyntaxIndexProvider` 接口化、条件平台矩阵、`T3/sub-20k` 合包落 `unit.schema` |
| `ledger/`（6 模块） | 大改 | 16 事件收敛、三级锁 + `control/`、attempt/generation/`claim.json`、桶 2 消费与 `--top-up`、`salvaging` |
| `hosts/`（10 模块） | 改造 | probes.json 档案化、适配器剥离 x-*、AIMD/双流熔断对齐、MCP `read_artifact` 收紧 |
| `analysis/`（8 模块） | 改造 + 新增 `prover.py` | 甜点区包渲染、`<untrusted_derived>`、批量连接簇、等级封闭转移、`--adjudicate` 与 S4 `ProveRunner` |
| `knowledge/`（2 模块） | 保留扩展 | 生命周期、`apis.json` 正向登记与六检/三查 |
| `reporting/`（6 模块） | 改造 | 双分母覆盖、层 B1/B2 精准脱敏、注入模式告警 |
| `app/`（3 模块） | 改造 | 12 命令装配、探测注入 `inventory`、收件箱消费、发布准入汇总（SDR21-043） |

迁移顺序遵循需求里程碑 DAG：M0 契约/注册表（`CON`+`HST.probes`）→ M1 底座（`SNP`+`LED`+门禁）→ M2 接入（`HST`+`INT`）→ M3 流水线（`ANA`+`KNW`+`RPT`）→ M4 验证（`QAV`）；**先删被 v2.1 取消的旧机制，再合入新不变量**。

---

## 9. 验证与追溯

验证层次沿用五层架构（单测/故障注入/对抗诱捕/160 格+留出/双宿主矩阵），归属 `QAV`；每个模块的"失败语义"列即对应层 1/2 测试的必败反例来源。追溯以机读矩阵为唯一来源，本文不另立矩阵：SDR↔SWR 见 [requirements_traceability_v2_1.json](requirements_traceability_v2_1.json)（`tests/contracts/test_requirements_traceability.py`），SWR↔STR 见 [swr_str_traceability_v2_1.json](swr_str_traceability_v2_1.json)；本文与代码的一致性（模块清单、类/方法名、门面签名）由 `tests/contracts/test_design_doc_consistency.py` 守护。
