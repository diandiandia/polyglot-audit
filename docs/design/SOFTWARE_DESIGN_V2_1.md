# polyglot-audit 软件设计规格（v2.1）

> **文档元信息**
> - **系统版本**：`v2.1`（上游设计基线：[SYSTEM_DESIGN_V2_1.md](SYSTEM_DESIGN_V2_1.md)；派工与验收：[SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md](SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md)）。
> - **文档地位**：按"功能设计 → 系统架构（开发/逻辑/部署/模块视图 + 领域模型）→ 模块概要设计（实现机制、接口、关键类、时序图）"体例（参考阿里云《如何写软件设计文档》的五类文档框架合并成册），把系统设计落为可编码的软件设计；**取代并归档早期 [SOFTWARE_DESIGN.md](SOFTWARE_DESIGN.md)、[DETAILED_SOFTWARE_DESIGN.md](DETAILED_SOFTWARE_DESIGN.md) 与 [INTERFACE_CONTRACTS.md](INTERFACE_CONTRACTS.md)**。**效力与裁决**：与设计基线冲突时一律以 `SYSTEM_DESIGN_V2_1.md` 为准；对设计条款的落地细化以〔实现细化〕标注；不得引入设计基线之外的新机制。
> - **实现状态声明**：本文是设计，不声称任何能力已实现；v1 现存代码的迁移映射见 §8。未经实测的宿主能力一律 `unknown`。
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
| `guide` | 问题文本 | 知识库检索 + 方法作答 | 答案（human/json） | 模糊请求 → 澄清问题（非错误） |
| `doctor` | — | 只读探测 Python/解析前端/宿主 CLI/隔离与用量，输出能力矩阵（不建/不写 `<run-dir>`） | `enforced`/`mitigated`/`unknown` 矩阵 | 探针异常 → 该维 `unknown`，不误标 `enforced` |
| `prepare` | `RunConfig`、`--snapshot-from`、`--link-prior-run` | 三根校验 → 快照冻结/复用 → S0 索引 → 双分母计划 + 三桶预算 → 评 G0 | `run.json`、`inventory/`、`plan/`、run 态 `ready` | 路径逃逸/非本地 FS/快照漂移/磁盘不足 → `prepare_failed` |
| `run` | run、`--enable-s4` | 取 `long` 锁 → AIMD 调度循环 → 消费 `control/` 收件箱 | 派发与提交持续落账 | 遇活跃 `long` 锁 → 立即拒启（报 holder PID） |
| `next` | run、batch N | 短锁事务：预留 attempt、递增 generation、写 `claim.json` | `task_id`/`attempt_id`/包路径（无 token） | **按桶独立判定**：某类任务的桶耗尽 → 仅该类空批次（Hunt 桶 1 触顶不影响桶 2 Verify 任务照常领取，与桶 2 动态消费规则一致）；队列全空 → 空批次 |
| `submit` | `--attempt`、结果文件、`--dry-run`、`--status failed`（附 `--reason`〔实现细化：≤500 字符；`--no-retry` 显式声明不可重试〕，仅对 `in_flight` attempt 生效） | 成功路径：传输剥离 → 短锁事务内核验 attempt/摘要并校验语义 → 原子落账（`--dry-run` 仅验不落账）；失败上报路径：同一事务记 `attempt_failed`——可重试失败任务置 `failed` 重排回队列可再领取，不可重试失败隔离并记诚实覆盖缺口 | 回执（幂等键 = `attempt_id`） | `STALE_ATTEMPT` / `CONTENT_CONFLICT` / `VALIDATION_REJECTED`（写 `validation.json`，可修后重交）；已提交 attempt 拒绝失败上报 |
| `status` | run | 只读投影查询 | 阶段/覆盖分层/三桶余额/能力未知项 | run 不存在 → 明确错误 |
| `pause` | run | 零持有控制：长锁→投 `control/` 即返；无锁→短锁直写 | `paused` 确认 + 在途统计 | run 不存在或处于非法终态 → `StateError`（`paused` 态幂等） |
| `resume` | run、`--salvage`、`--top-up bucket=N` | 完整性核验后恢复；`--salvage` 走事件重放；`--top-up` 仅加额不改状态 | 可派发确认 / `salvaged_from_corrupt` 标注 | 遇活跃长锁 → 拒启（`--top-up` 除外，投 `control/`）；账本损坏不可重放 → `corrupt` |
| `finalize` | run、`--adjudicate` | 短锁：评 G1–G2 定目标终态 → 暂存渲染 B1/B2 → 评 G3–G4 → `fsync` + `rename` 原子多代发布 | `complete` 或 `incomplete(原因)`（正常交付退码 0）+ 新代次报告 | 活跃长锁 → 拒启；G3/G4 违例/快照篡改/不可写 → 失败或 `corrupt`（不损既有完好代次） |
| `report` | run、`--export …` | 只读读取最近完整代次 | 报告与结构化摘要 / 导出文件 | 无完整代次 → 明确错误 |
| `mcp` | stdio | JSON-RPC 2.0 四工具服务（`next`/`submit`/`status`/`read_artifact`） | 工具调用结果 | `read_artifact` 越权路径 → 拒绝 |

〔实现细化〕`--dry-run`（`submit`）与 `--format json|human`（全体）为命令面统一约定；失败退出码分段：1 = 内部故障 / 账本或快照损坏（`LedgerCorruptError`/`SnapshotDriftError`），2 = 用法、配置或版本不匹配错误（`VersionMismatchError`），3 = 状态或幂等冲突（锁/终态/`STALE_ATTEMPT`/`CONTENT_CONFLICT`/`BudgetExhaustedError`），4 = 校验或门禁拒绝（`ValidationRejected`，可修复重交），5 = 环境、三根隔离或探测失败（`PathEscapeError`/`FsUnsupportedError`/`HostAuthError`）。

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
        CLI->>DB: adjudicating → 独立复核 attempt → 新代次重渲染
    end
```

---

## 3. 系统架构设计

### 3.1 开发视图与技术路线

- **技术路线**：Python 3 标准库单包应用，零第三方依赖；单一入口 `skill/scripts/audit.py` → `auditkit` 包；SQLite（WAL）为唯一持久化；`flock` 做进程互斥；`subprocess` 拉起无头宿主 CLI；`json`/`hashlib`/`ast` 承载契约、指纹与精确索引。
- **组装规则**：CLI 与 MCP 是**传输外壳**，二者共用唯一应用服务门面 `auditkit.app.service.AuditService`（下称 Service），**禁止绕过 Service 直接写 SQLite**；所有状态变更都在 Service 方法内经 ledger 完成事务提交。
- **编码约定**〔实现细化〕：模块内禁用网络与任意 `exec`；仅 `analysis/` 与 `hosts/` 允许构造子进程，且分别严格限于 OS 沙箱动态复现（`S4`）与受控探测（`probes.json` 安全档）/无头宿主 CLI 调用（`ClaudeDriverAdapter`/`CodexDriverAdapter`）；路径一律经 `snapshot.paths` 规范化出口。

### 3.2 逻辑视图

沿用设计基线四层：交互与知识指令层（`skill/` 只读载荷）→ 接入与执行适配层（CLI/MCP/双引擎）→ 确定性核心服务层（S0–S6 流水线）→ 持久化与卷宗层（`events.db` + 三档卷宗）。控制流单向：**外壳 → Service → ledger（事务）/流水线 → 卷宗**；模型只以 Worker 身份在数据流末端出现。

### 3.3 模块视图（auditkit 包结构 = 单一负责人写入域）

```text
skill/scripts/audit.py            # 入口：argparse → Service 方法分发
skill/scripts/auditkit/
  app/        guide.py service.py release.py      # INT：门面、guide、发布准入汇总
  contracts/  schema_validator.py semantic_validator.py gates.py errors.py types.py
                                                  # CON：校验、x-* 剥离、门禁引擎、错误模型
  snapshot/   collector.py manifest.py paths.py   # SNP：采集、清单/根哈希、路径规范
  inventory/  languages.py rules.py signals.py slicer.py components.py boundaries.py reconcile.py
                                                  # SNP：识别/信号/切块/组件/边界/对账
  ledger/     db.py event_store.py task_queue.py budget.py artifacts.py usage.py
                                                  # LED：账本、锁、收件箱、三桶、多代工件
  hosts/      doctor.py probes.py capabilities.py claude_adapter.py codex_adapter.py
              session_adapter.py mcp_adapter.py concurrency.py retry.py errors.py
                                                  # HST：探测、适配器、AIMD、退避
  analysis/   packets.py hunter.py guards.py triage.py connector.py dedup.py verifier.py rating.py prover.py
                                                  # ANA：提示包、半链、连接、验证、定级（新增 prover.py 承接 S4）
  knowledge/  catalog.py admission.py             # KNW：目录生命周期、六检/三查准入
  reporting/  coverage.py generator.py secret_masker.py self_review.py cost.py i18n.py
                                                  # RPT：覆盖纯函数、渲染、脱敏、自审
skill/schemas/        # 8 份顶层权威 Schema（v1 的 22 份须收敛合并）
skill/registry/       # schemas.json / events.json / probes.json（新建，B-5）
skill/prompts/ knowledge/   # 模板与知识卡片（载荷只读）
tests/<domain>/             # 各责任域测试独占写入
```

**包间依赖方向（严格无环 DAG，编译期纪律）**：
- `app` → `{contracts, ledger, snapshot, inventory, hosts, analysis, knowledge, reporting}`（全局编排，由 `app` 把 `hosts.probes` 探测能力与 `ledger` DTO 注入下层）
- `reporting` → `{contracts, ledger(只读投影), knowledge(目录基线)}`
- `analysis` → `{contracts, snapshot(只读), inventory(只读 call graph/路由), knowledge(索引)}`
- `inventory` → `{contracts, snapshot(只读), knowledge(信号规则)}`
- `hosts` → `{contracts}`（使用 `load_schema` / `strip_x_keys` 与 `probes` 契约）
- `ledger` → `{contracts}`；`snapshot` → `{contracts}`；`contracts` / `knowledge` 为无业务依赖底层包。
- **禁止反向依赖与跨包直连 SQLite**（仅 `ledger` 持有连接；`inventory` 不得反向导入 `hosts`）。〔实现细化〕以静态“导入方向”检查固化此 DAG，违规即 CI 失败。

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

不变量（与设计基线一一对应）：`attempt_id` 全局唯一且 `generation` 单调；同一 `task_key` 幂等；一条 ATTEMPT 至多一份有效 `WORKER_RESULT`（迟到旧代次拒收）；`CANDIDATE` 合并保留全量来源 ID；`FINDING` 绑定唯一证据等级（封闭组合枚举）；`PROVE_RECORD` 是 `E3` 的唯一生产者；半链（`HALF_CHAIN`，含 `Frontier`/`SinkProbe` 两型）经 `chain_connected` 并入 `CANDIDATE`；`GUARD`（S1 守卫基线）未经抽样证伪证实不得单独用于 S2 放行。

---

## 4. 模块概要设计

> 每小节四件事：职责 / 关键类与接口 / 机制要点 / 失败语义。签名是概要级约定，不是逐行详设（类内算法由代码与测试承载，见 §8）。

### 4.1 `app/` — 入口与服务门面（INT）

```python
class AuditService:            # CLI 与 MCP 共用的唯一门面
    def guide(self, question: str) -> GuideAnswer: ...
    def doctor(self) -> CapabilityMatrix: ...
    def prepare(self, config: RunConfig) -> PrepareReceipt: ...
    def run(self, run_id: str, enable_s4: bool = False) -> DriverReport: ...
    def next_batch(self, run_id: str, n: int) -> list[TaskOffer]: ...
    def submit(self, run_id: str, attempt_id: str, result_path: Path,
               dry_run: bool = False) -> SubmitReceipt: ...
    def report_attempt_failure(self, run_id: str, attempt_id: str, reason: str,
                               retryable: bool = True, dry_run: bool = False) -> dict: ...
                                # submit --status failed：attempt_failed + 重排/隔离
    def status(self, run_id: str) -> StatusView: ...
    def pause(self, run_id: str) -> PauseAck: ...
    def resume(self, run_id: str, salvage: bool = False,
               top_up: TopUp | None = None) -> ResumeAck: ...
    def finalize(self, run_id: str, adjudicate: AdjudicationInput | None = None) -> FinalizeResult: ...
    def report(self, run_id: str, export: ExportKind | None = None) -> ReportHandle: ...
    def serve_mcp(self) -> None: ...       # 四工具 JSON-RPC 循环，转调上述方法
```

机制要点：`run()` 持有 `long` 锁并内嵌调度循环（领锁 → 派发 → 事件驱动收件箱 → 背压 → 收敛）；派发序综合信号密度、路径角色与攻击面（`remote > local > internal`）合成，且 **Verify 任务优先级始终高于 Hunt**（上游 §3.3 一/3）；所有命令先经 `contracts.gates` 做状态前置检查。`report_attempt_failure`（`submit --status failed`）在 `short` 锁事务内对 `in_flight` attempt 记 `attempt_failed` 并按 `retryable` 重排回队列或隔离留痕。失败语义：状态冲突抛 `contracts.errors.StateError`（退出码 3），由入口统一转译为人类可读信息。

### 4.2 `contracts/` — 契约、校验与门禁（CON）

```python
def load_schema(name: str) -> Schema: ...            # 8 份之一；x-* 显式放行只读
def strip_x_keys(schema: Schema) -> Schema: ...      # 下发宿主前的确定性剥离
def validate(instance, schema) -> list[Violation]: ...  # 最小子集校验器
def semantic_check(kind: str, instance, ctx) -> list[Violation]: ...  # 锚点/枚举/交叉字段
class GateEngine:
    def evaluate(self, run_id: str, gate: "G0..G4", ctx) -> GateVerdict: ...
```

机制要点：① 校验器只实现契约实际使用的子集，未支持的非 `x-*` 关键字加载即报错；② `validate` / `semantic_check` 返回 `list[Violation]`，调用入口汇聚非空违规列表记录 `tasks/<id>/validation.json` 后统一抛出 `ValidationRejected`；③ `strip_x_keys` 是纯函数，配黄金交叉测试（剥离前后对同组实例结论一致）；④ `GateEngine` 每道门禁返回 `pass|fail|not_applicable` + 证据引用，`not_applicable` 必须带理由〔实现细化：判定档为本文细化，基线门禁均为强制评估——`not_applicable` 仅允许条件性子核查项（如 S4 关闭时 G2 的 S4 子项）使用，**整道门禁（G0～G4）不得整体 `not_applicable`**〕。失败语义：`SchemaLoadError`（CI 级）、`ValidationRejected`（可修复，退出码 4）。

### 4.3 `snapshot/` — 采集、清单与路径（SNP）

```python
class Collector:
    def freeze(self, target: Path, scope: Scope) -> SnapshotManifest: ...
    def mount_shared(self, prior_run: Path, mode: MountMode) -> Path: ...
class Manifest:
    def root_hash(self) -> str: ...          # 规范路径排序的无歧义长度前缀编码
    def verify(self) -> None: ...            # 逐文件 SHA-256 对账；任何篡改 → corrupt
```

机制要点：流式复制（默认不跟随符号链接）；**卫生排除（VCS/构建产物/二进制）优先级永高于显式 `include`，二进制仅清点、严禁建分析单元或扫信号**（上游 §3.3 一/1）；采集前后双复查，漂移/空间不足即中止；`mount_shared` 实现 COW/reflink 首选、`euid != 0` 且写位校验通过才允许硬链接、特权环境整目录复制或拒复用；行区间采用 **1-based 闭区间（空文件无行区间、CRLF 计一行结束、末尾换行不额外创造空行）**〔实现细化〕。失败语义：`PathEscapeError`、`FsUnsupportedError`（NFS/SMB）、`SnapshotDriftError`。

### 4.4 `inventory/` — 识别、信号、切块与规划（SNP）

```python
class AstPythonSyntaxProvider / ToolAssistedSyntaxProvider / HeuristicRegexSyntaxProvider:
                                                # 三档同构结构契约：fidelity + units(manifest) + neighborhoods()
    fidelity: Literal["ast_exact", "tool_assisted", "heuristic_regex"]
    def units(self, manifest: Manifest) -> list[Unit]: ...      # 甜点区 25k–40k / 硬上限
    def neighborhoods(self) -> CallGraph: ...                   # 连接簇的邻域索引
class LanguageResolver:
    def resolve(self, manifest: Manifest) -> PlatformMatrix: ...  # TS→JS; C++→C; Kotlin/Scala→JVM else platform_unknown
def plan_run(manifest: Manifest, probe_caps: CapabilityMatrix, knowledge,
             strategy: Literal["exhaustive", "tiered"], scope: Scope, buckets: BudgetLedger) -> Plan: ...
# reconciler / boundaries：负责 snapshot_total 与 plan_scoped_total 双分母对账及跨语言边界归并
```

机制要点：由 `app` 将 `hosts.probes` 探测到的 `probe_caps` 与探针执行回调 `tool_executor` 一并注入 `inventory`（`inventory` 零 `hosts` 导入、**零子进程构造**——探测子进程由 `hosts.probes` 按 `probes.json` 安全档独占构造与执行，回调仅回传产物）并写 `run.json`；`probes.json` 安全档独占构造 argv/env，校验不过降级 `heuristic_regex`；S0 阶段的 `T3 ≥ 20k` 批量分诊切分与 `sub-20k` 合包及大文件重叠 ~40 行切块均在 `slicer` 内完成并写入 `unit.schema` 映射；信号只排序不下结论；`prepare --link-prior-run` 的跨运行同源衔接机制见 §4.7（`Rating.link_prior_run_chains`）。失败语义：索引构建失败 → 该语言降级并如实披露，不中断全仓。

### 4.5 `ledger/` — 账本、锁、预算与工件（LED）

```python
class Ledger:                                  # SQLite WAL 单连接持有者（上下文管理器）
class EventStore:
    def append(self, event: DomainEvent) -> None: ...        # 仅 15 个注册类型
    def project(self, view: str) -> Rows: ...                # 状态视图由归约派生
class TaskQueue:
    def enqueue(self, spec: TaskSpec) -> TaskId: ...         # 同 task_key 同 payload 幂等；异 payload 抛 CONTENT_CONFLICT 拒入
    def claim(self, task_id: str,
              mode: Literal["driver", "in_session"]) -> Attempt: ...  # generation+1；仅 in_session 写 claim.json
    def submit(self, attempt_id: str, result: WorkerResult) -> Receipt: ...
class BudgetLedger:
    def reserve/settle/top_up(...); 桶 1/2/3 互不挪用；桶 2 动态消费规则内嵌
    def cede_bucket2_to_bucket3(...); 桶 2 残余仅可留存或显式让渡桶 3，禁回流桶 1
class ArtifactManager:
    def publish(self, path, payload) -> ArtifactRef: ...     # 临时文件+fsync+rename+幂等行
class RunLock: flock(LOCK_EX|LOCK_NB) + holder PID/启动时间/类型(long|short) + kill(pid,0) 陈锁回收
class ControlInbox: deposit(kind: "pause"|"top-up", payload) / consume_once()
```

机制要点：**唯一 DB 连接持有者是 `ledger` 包（`dag_guard` 强制跨包零 `sqlite3`），每次写入均为 `BEGIN IMMEDIATE` 包络事务**；`submit` 事务内一并完成 done + 覆盖区间 + 工件引用 + 下游入队；`short` 锁遇同级冲突按 `busy_timeout` 有界退避；收件箱由 driver 在派发 tick 内事务消费；**三桶预算红线（上游 §3.4 三）**：桶 3 = 高危第二意见 + 可选 S4 机动池（S4 配额默认 `0`，仅 `run --enable-s4` 授权后消费，受单候选最大复核次数限制）；`top_up` 桶 1 时按当前校准候选密度等比保留桶 2 且**不解除 `paused`**；严禁桶 2 闲置残余回流桶 1（Hunt），终局残余仅可留存或显式让渡桶 3；`--adjudicate` 使用操作者专项增量额度、不回扣三桶；首批完成即校准候选率并对低优 Hunt 背压降速。失败上报：`report_attempt_failure` 对 `in_flight` attempt 在同一事务记 `attempt_failed`（可重试重排 / 不可重试隔离），已提交 attempt 拒绝。失败语义：`LockHeldError(holder_pid)`、`StaleAttemptError`、`BudgetExhaustedError(bucket)`、`LedgerCorruptError`（→ `salvaging` 或终局 `corrupt`）。

### 4.6 `hosts/` — 探测与双引擎适配（HST）

```python
class Doctor:  def probe(self) -> CapabilityMatrix: ...          # 四维 × enforced/mitigated/unknown
class ProbeRegistry: def build_probe(self, tool: str, files) -> ProbeCommand: ...  # 独占 argv/env + resource_caps
class ClaudeDriverAdapter / CodexDriverAdapter:                  # 基线参数 + x-* 剥离后下发 + 无头 Worker 子进程
    def execute_worker(self, prompt, timeout, attempt_id, *,
                       json_schema=None, resume_id=None) -> tuple: ...  # (result, usage)
class InSessionAdapter: def offer(self, run_id, batch_size) -> list: ...  # SessionServiceProtocol 定义服务面；写 claim.json、stdout 无 token
class MCPServer / McpRunAdapter: JSON-RPC 2.0 四工具；read_artifact 按 artifact_id 查表
class ConcurrencyController: AIMD 窗口；retry.py 函数族（classify_exit_failure/backoff_delay_for_failure）: 双流故障分类 + 分钟级退避 + 熔断置 paused
```

机制要点：适配器只做传输层剥离（围栏/散文包裹），语义修复严禁；解析/Schema 拒收时将原始载荷落盘 `tasks/<id>/validation.json` 走有界原会话修复或重排；用量缺失记 `null` 不伪造；认证类确定性错误不重试，无签名异常默认可重试。失败语义：`ProbeRefusedError`（安全档不过 → 降级）、`HostAuthError`（不可重试）、`CircuitOpenError`（Run → paused）。

### 4.7 `analysis/` — S1–S4 流水线（ANA）

```python
class PacketBuilder:   def build_packet(...) -> Packet              # 分段预算；双定界包裹（verify/connect 按 task_kind 复用）
                           def build_hunt_packet(...) / build_recon_packet(...)
class Hunter:          def harvest(self, receipt) -> SparseReceipt  # 候选/半链/例外/cards_cited
class GuardBaseline:   def sample_falsify(self, guards) -> list[TaskSpec]  # S1 抽样证伪
class Triage:          def process_s2_signals(self, signals) -> SparseReceipt  # S2 强信号处置（区分 S0 T3 合批规划）
class Connector:       def stitch(self, frontier, probes, graph) -> Clusters | Attachments
class Dedup:           def fingerprint(self, c: Candidate) -> str  # sha256 四元组，保留来源
class Verifier:        def adjudicate(self, bundle) -> Verdict     # 四裁决 + 封闭等级组合
                           def adjudicate_second_opinion(...)      # 高危第二意见（corroborated/分歧落 finding.second_opinion）
class Rating:          def apply(self, finding) -> FinalRating     # I×X 矩阵 + ±1 档审计
                           def link_prior_run_chains(...)          # XL 同 snapshot_id 摄取前序 chain-export.json
class ProveRunner:     def execute(self, finding, sandbox_cfg) -> ProveRecord  # prover.py：S4 四条件 OS 沙箱核查 → prove/<id>.json
```

机制要点：`PacketBuilder` 按 `x-untrusted-derived` 注解自动包定界块并内嵌同源 `output_contract`；`Verifier` 走独立 attempt（`verify_attempt_id != hunt_attempt_id` 由 ledger 强制）；越界阅读与高危变体搜索软上限触顶截断并留痕为 `needs_validation`/分析缺口；**高危（High/Critical）`confirmed` 强制第二意见：按 `second_opinion_strategy`（`heterogeneous` 异构模型优先 / 单模型 `reverse_challenge` 反向挑战视角）经桶 3 额度创建独立复核，结论（corroborated/分歧）写 `finding.second_opinion`，G2 按档位核验其存在（上游 §3.3 三/3、G2）；`Rating.link_prior_run_chains` 严格按当前 `snapshot_id` 一致性摄取前序 `chain-export.json`（不匹配抛 `SnapshotDriftError`），按指纹并入并落 `provenance.prior_run_ref`，衔接边支撑的发现初始 `E1`、经本 Run verifier 确认方升 `E2`（归位于 `rating` 系复用同一 Verify 收口与指纹结构，`prepare` 仅做核验取数，上游 §4.2）；**`ProveRunner` 仅在 `run --enable-s4` 且四项 OS 沙箱（无外网/目标只读/仅写指定 tmpdir/CPU·内存·时长硬上限）全满足时执行。失败语义：包溢出 → `packet_overflow` 缺口；例外残余 → G1 阻断 `incomplete(analysis_gap)`；`SandboxUnavailableError` → 拒执行 S4 并维持 `E2`。

### 4.8 `knowledge/` — 目录与准入（KNW）

`catalog.py`：15 语言索引与 `active/deprecated` 生命周期、基座条件化矩阵（TS→JS 恒真；C++→C 按信号；Kotlin/Scala→Java 按 JVM 构建证据，否则 `platform_unknown`）。`admission.py`：信号三查 + 卡片六检 + `knowledge/registry/apis.json` 正向登记；未登记接口 CI 失败。失败语义：任一检查失败即拒合入（CI 级，不进运行时）。

### 4.9 `reporting/` — 覆盖、渲染、脱敏与自审（RPT）

```python
def coverage(manifest, intervals) -> CoverageReport             # 单一纯函数，区间并集去重，双分母
class Generator: def stage_and_publish(self, generation: int) -> None  # 暂存→G3/G4校验→fsync/rename发布→终态
class SecretMasker:
    def sanitize_layer_b1(self, text) -> str                    # B1 仅密钥字面值遮蔽，保留路径与结构
    def sanitize_layer_b2(self, payload) -> PortableDoc         # B2 高基数私有名词元边界过滤 + 安全词白名单
class SelfReview:
    def metrics(self) -> tuple[SkReviewDoc, PortableDoc]        # B1 SKILL-REVIEW.md + B2 portable.json（始终落盘，外传锁闭）
```

机制要点：报告 100% 由账本投影机械渲染；`salvaged_from_corrupt` 强制标注且禁判 `complete`；`i18n` 只作用于自然语言字段，键与枚举恒英文；遥测缺失记 `null` 并写原因，校验 `<untrusted_derived>` 注入模式告警。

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
    Note over DB: 事务内原子核验 attempt_id 状态/generation/token 摘要
    alt 旧代次或已过期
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
        SUB-->>W: VALIDATION_REJECTED（原会话有界修复〔实现细化：默认 ≤2 轮〕）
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

遇 `long` 锁：`run/resume/resume --salvage/finalize` 非阻塞拒启（报 holder PID）；`pause/resume --top-up` 投 `control/` 后立即返回，由 driver 派发 tick 事务消费。遇 `short` 锁：与 `busy_timeout` 对齐的有界退避。只读命令永不取锁。铁律：账本写入只发生在当前锁持有者事务内。

### 5.3 `finalize` 与 `--adjudicate`

`finalize`：取 `short` 锁 → 核验快照根哈希与投影完整性 → 评 `G1`、`G2` 定目标终态（`complete` 或 `incomplete(原因枚举)`）→ **按目标终态暂存机械渲染全部交付物（含层 B1 `report/*`·`SKILL-REVIEW.md` 与层 B2 始终落盘的 `portable.json`）** → 评 `G3`（同代对账）与 `G4`（脱敏/匿名导出边界）→ 通过则 `fsync` + 同盘原子 `rename` 到位 + `artifacts` 同 `relative_path` 幂等替换（`report_generation_id + 1`）+ 提交终态；若 `G3`/`G4` 不通过或写失败则中止并保持既有一代完整无损。`--adjudicate`：`complete/incomplete → adjudicating` → 为目标 `E1` Finding 创建独立复核 `verify_attempt`（经同一校验入口推进为 `E2 confirmed` 或 `rejected`）→ `adjudicating → finalizing` 按上述同一管道重评并新代次发布；不触碰冻结快照与 Hunt 历史。

---

## 6. 错误模型（跨模块统一）

| 错误 | 层 | 语义 | 可恢复性 |
|---|---|---|---|
| `STALE_ATTEMPT` | ledger | 迟到旧代次提交 | 否（必须走新 attempt） |
| `CONTENT_CONFLICT` | ledger | `submit` 同 attempt 提交与已落账回执不同摘要，或 `enqueue` 同 `task_key` 传入不同 payload〔实现细化：错误类命名〕 | 否（保留原结果/原任务定义与回执，以既定 `attempt_failed` 载荷或 `validation.json` 记冲突告警，**绝不新增第 16 个事件枚举**） |
| `VersionMismatchError` | app/ledger | `run.json` 记录的 `schema/skill/knowledge_version` 不受当前工具包兼容支持〔实现细化：错误类命名〕 | 否（拒绝对活跃或未完成 Run 静默迁移，退出码 2） |
| `VALIDATION_REJECTED` | contracts | schema/语义不合格（原文已入 `validation.json`） | 是（错误清单回给原会话有界修复〔实现细化：默认 ≤2 轮〕） |
| `LockHeldError` | ledger | 写命令遇活跃长锁 | 否（等待或投递收件箱） |
| `BudgetExhaustedError` | ledger | 指定桶耗尽 | 触发桶 2 消费/背压/`--top-up` |
| `PathEscapeError` / `FsUnsupportedError` | snapshot | 三根/非本地 POSIX FS 违规 | 否（修正部署后再来） |
| `SnapshotDriftError` | snapshot | 采集期漂移或共享挂载篡改 | 新 Run；篡改判 `corrupt` |
| `ProbeRefusedError` | hosts | probes 安全档校验不过 | 降级 `heuristic_regex` 并披露 |
| `SandboxUnavailableError` | analysis | S4 四项 OS 沙箱前提缺项〔实现细化：从 `Sandbox` 拒执行语义导出〕 | 拒执行 S4，保持 `E2` 继续收尾 |
| `HostAuthError` / `CircuitOpenError` | hosts | 认证失效 / 熔断 | 前者终止；后者 Run→paused |
| `LedgerCorruptError` | ledger | 账本/投影损坏 | `resume --salvage` 重放或终局 `corrupt` |
| `RegistryUnregisteredError` | CI | 未登记事件/Schema/探针 | 否（开发期拦截） |

---

## 7. 数据存储与可观测设计（概要）

1. **SQLite WAL 配置与核心逻辑表键约束**〔实现细化：以下 `PRAGMA` 与 `claims` 独立索引表为实现层细化〕：
   - 连接参数：`journal_mode=WAL`、`synchronous=FULL`、`foreign_keys=ON`、`busy_timeout` 与短锁退避对齐。
   - 核心表及主键/唯一键：`events(seq PK, event_id UNIQUE, event_type, run_id, ts, payload_sha256)`（只追加 15 类型）；`tasks(task_id PK, run_id, task_key UNIQUE)`；`attempts(attempt_id PK, task_id, generation)`；`claims(attempt_id PK, token_sha256, generation, expires_at)`（仅存摘要与时限，绝不存明文 token，独立于 `0600` 权限 `claim.json`）；`artifacts(artifact_id PK, relative_path, report_generation_id, UNIQUE(relative_path, report_generation_id))`；其余投影视图（run/unit/candidate/finding/coverage_intervals/inbox）。字段级契约一律以 8 份权威 Schema 为准；物理目录按层 A/B1/B2 隔离（`SYSTEM_DESIGN_V2_1.md` §3.4）。
2. **可观测日志与安全监测埋点**：
   - 运行诊断轨迹：`tasks/<id>/validation.json`（保留被拒原始 JSON 与校验故障明细）、`tasks/<id>/usage.json`（仅记录实测/信封遥测，缺则 `null`）、`report/AUDIT-TRAIL.md`（Run 到 Finding 全链路溯源）；
   - 运行时安全体检：`skill-review/SKILL-REVIEW.md` 统计按保真度分层的检出/确认率、卡片零产出率、重试/隔离损失及 `<untrusted_derived>` 自由文本注入模式告警。

---

## 8. 详细设计边界、版本兼容与 v1 → v2.1 迁移映射

按团队约定与参考体例，**不做类级详细设计**：算法细节、字段级契约、测试夹具由代码与各责任域测试承载，本文只锁定到"接口签名 + 机制要点 + 失败语义"粒度。

**版本兼容、回滚与安全降级策略**：
- 对齐上游设计 §3.4 二/4：`run.json` 固化记录 `schema_version`、`skill_version` 与 `knowledge_version`；读取不受支持的旧格式或未来版本 Run 时直接抛出 `VersionMismatchError`（退出码 2）拒绝，**严禁对活跃或未完成 Run 做静默自动迁移**。
- 发布回滚保证：`finalize` 的先写临时文件 → `fsync` → 原子 `rename` → `artifacts` 幂等替换保证了任何中途故障均不会污染上一完整发布的 `report_generation_id` 代次；DB 投影损坏仅在 append-only 事件页完好时经 `resume --salvage` 从零重放恢复并强制标为 `salvaged_from_corrupt`。

现存 v1 代码（`auditkit` 九包 + 22 份 schema）的处置基线：

| 现存 | v2.1 去向 | 关键改造 |
|---|---|---|
| `contracts/`（5 模块）+ 22 schema | 保留壳，重建内容 | 22→8 合并为顶层 Schema + `$defs`；新增 `strip_x_keys` 与 registry 校验（SDR21-001/002/003） |
| `snapshot/`（3 模块） | 改造 | 共享挂载（COW/硬链接/euid）、根哈希复核、双分母 |
| `inventory/`（7 模块） | 改造 | 三档 `SyntaxIndexProvider` 接口化、条件平台矩阵、`T3/sub-20k` 合包落 `unit.schema` |
| `ledger/`（6 模块） | 大改 | 15 事件收敛、三级锁 + `control/`、attempt/generation/`claim.json`、桶 2 消费与 `--top-up`、`salvaging` |
| `hosts/`（10 模块） | 改造 | probes.json 档案化、适配器剥离 x-*、AIMD/双流熔断对齐、MCP `read_artifact` 收紧 |
| `analysis/`（8 模块） | 改造 + 新增 `prover.py` | 甜点区包渲染、`<untrusted_derived>`、批量连接簇、等级封闭转移、`--adjudicate` 与 S4 `ProveRunner` |
| `knowledge/`（2 模块） | 保留扩展 | 生命周期、`apis.json` 正向登记与六检/三查 |
| `reporting/`（6 模块） | 改造 | 双分母覆盖、层 B1/B2 精准脱敏、注入模式告警 |
| `app/`（3 模块） | 改造 | 12 命令装配、探测注入 `inventory`、收件箱消费、发布准入汇总（SDR21-043） |

迁移顺序遵循需求里程碑 DAG：M0 契约/注册表（`CON`+`HST.probes`）→ M1 底座（`SNP`+`LED`+门禁）→ M2 接入（`HST`+`INT`）→ M3 流水线（`ANA`+`KNW`+`RPT`）→ M4 验证（`QAV`）；**先删被 v2.1 取消的旧机制，再合入新不变量**。

---

## 9. 验证与追溯

验证层次沿用五层架构（单测/故障注入/对抗诱捕/150 格+留出/双宿主矩阵），归属 `QAV`；每个模块的"失败语义"列即对应层 1/2 测试的必败反例来源。需求（SDR21-xxx）↔ 软件（§4.x）↔ 验证（L1–L5）三方追溯以需求文档 §3 矩阵为准，本文不另立矩阵。
