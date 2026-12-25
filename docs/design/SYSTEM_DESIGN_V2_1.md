# polyglot-audit 系统设计文档（v2.1）

> **文档元信息**
> - **系统代号**：`polyglot-audit`（通用多语言静态源码安全审计 Skill）
> - **文档地位**：单一权威系统设计基线（整合 v2.0 及其全部 35 项演进优化，按“问题与边界 → 顶层架构 → 核心组件与权衡 → 瓶颈、扩展与风险”四步组织；**取代并归档早期 [SYSTEM_DESIGN.md](archive/SYSTEM_DESIGN.md)、[SYSTEM_DESIGN_V2.md](archive/SYSTEM_DESIGN_V2.md)**；[DESIGN_ALIGNMENT_NOTES.md](DESIGN_ALIGNMENT_NOTES.md) 作为只追加历史勘误记录保留于根目录备查）。
> - **阅读导航**：
>   - 想在约 10 分钟内看懂“系统解决什么问题、边界在哪、怎么做取舍”：读 **第 1～2 章**；
>   - 想理解核心模块机制、协议 API、数据读写与状态持久化：读 **第 3 章**；
>   - 想评估系统极限、扩展路径、风险应对与验收标准：读 **第 4 章**。
> - **安全约定**：本文不包含任何真实被审计项目的名称、路径、标识符或结论，文中示例路径与符号均为虚构。

---

## 1. 梳理与澄清系统（Purpose, Scope & Constraints）

> **本节核心结论**：`polyglot-audit` 的本质是“**用确定性程序承接调度、索引、账本与门禁，让大模型只在隔离的只读高信噪上下文中专注安全推理**”。理解这一点，后面所有的取舍与约束都会自然成立。两条贯穿全文的元原则：**① 一处定义、同源派生**——每类交换数据只有一份权威定义，CLI 校验、MCP 接口、任务包内嵌 `output_contract` 与状态归约共用之，严禁在文档正文与提示词模板里手写两套字段约定；**② 优先取消机制，其次才是加守卫**——凡由架构自身诱发的问题（如单写者引擎不需要租约、合批核查不需要微任务），优先删减机制，不在错误前提上堆叠补丁。

### 1.1 背景与用户故事（User Stories）

软件安全审计工具在引入大模型后常遇到两难：**纯靠对话驱动协调**会在中大型仓库上被长循环上下文拖垮、漏报与重做率失控；**引入外部静态框架又太重**，受限环境下装不上，跨语言接口也极易断链。

通过下面六个核心用户故事（覆盖常规场景与极端场景），可以锚定本系统每一个核心组件的业务驱动力：

| 场景分类 | 用户故事（角色 → 动作 → 价值） | 驱动的核心设计决策 |
|---|---|---|
| **即时问答（常规）** | 作为开发人员，我希望在排查某段代码或问一个安全写法时立刻得到解答，而不在本地建立乱七八糟的运行目录和数据库，以便轻量高频使用。 | `guide` 与 `audit` 严格分流；模糊请求先澄清，不静默建卷宗。 |
| **标准无人值守审计（常规）** | 作为安全工程师，我希望能对仓库发起一次可随时 `Ctrl-C` 中断和恢复的自动化审计，每条确认漏洞都必须给出 `source → sink` 逐跳证据、修复紧迫度以及真实覆盖声明，以便直接用于上线前风险评估。 | `driver` 主引擎调度循环、不可变只读快照、`append-only` SQLite 事件账本、独立 Verify、`I×X` 定级与五层覆盖模型。 |
| **受限沙箱环境审计（兼容性）** | 作为处于企业钥匙串锁定或嵌套子进程受限容器中的用户，我希望无需子 CLI 嵌套启动，也能借助宿主自身的多 Agent 委派能力完成相同质量的审计并统一落盘。 | `in-session` 协同引擎、`mcp` 四工具 JSON-RPC 服务与 per-attempt 不可变凭证隔离。 |
| **超大型仓库审计（极端规模）** | 作为负责 500 万行以上多语言混合仓库的架构师，我希望既能以高危面优先策略（或分组件并行）跑完审计、不至于被天价预算拖死，又能把跨模块/跨运行的调用链拼起来核实。 | `tiered` 分层模式、三档 `SyntaxIndexProvider`、`--snapshot-from` 复用共享快照、`--link-prior-run` 跨运行连线。 |
| **高比例待定收敛（极端可用性）** | 作为面对大量依赖外部配置或运行环境才能拍板的 `needs_validation` 条目的审计者，我希望在补齐几条配置事实后仅对这些待定项复核定案，而不必整库重跑。 | 局部增量裁决 `finalize --adjudicate`，不改冻结源码快照即可把 `E1` 推进到 `E2/rejected`。 |
| **恶意投毒目标防护（极端安全）** | 作为审计未知来源第三方代码的评估者，我要求被审仓库内的注释、文档、`AGENTS.md`、构建脚本与编译器插件都无法越权改写工具自身或本机环境，且最终可移植自审报告不泄露被审项目任何隐私。 | 三根物理隔离、目标与派生文本双定界、探测工具安全参数档、`driver` 隔离目录启动与三档敏感数据分层。 |

### 1.2 关键用户路径（Key User Journeys）

```mermaid
sequenceDiagram
    actor User as 审计者 / 宿主会话
    participant CLI as 工具包 CLI / 服务层
    participant Ledger as 事件账本与冻结快照
    participant Worker as 只读 Worker / 子 Agent

    User->>CLI: 1. doctor（只读探测能力边界）
    CLI-->>User: 返回能力矩阵（enforced / mitigated / unknown）
    User->>CLI: 2. prepare（校验三根隔离、冻结快照、静态索引、三桶计划、G0）
    CLI->>Ledger: 写入不可变 snapshot 与 run.json
    User->>CLI: 3a. run（driver 主引擎调度循环）或 next（in-session 领任务）
    loop S1 Recon → S2 Hunt → S3 Verify（含可选 S4 Prove）
        CLI->>Worker: 下发完整提示包（含受限代码块与派生定界块）
        Worker-->>CLI: 返回结构化 JSON 结论与覆盖/例外回执
        CLI->>Ledger: 单事务验证并落库（状态 + 覆盖 + 工件 + 下游扇出）
    end
    User->>CLI: 4. finalize（评 G1-G4、按层 B1/B2 脱敏渲染产物、落终态）
    CLI-->>User: 输出 report/（项目交付）+ skill-review/（自审体检）
    opt 若存在大量 E1 待验证项且已补齐外部事实
        User->>CLI: 5. finalize --adjudicate（附外部阻断事实清单）
        CLI->>Worker: 仅对目标 Finding 创建独立复核 Verify Attempt
        CLI->>Ledger: 追加裁决事件并生成新一代报告
    end
```

### 1.3 业务边界与明确的非目标（Scope & Non-Goals）

| 维度 | 在范围内（In Scope） | 明确排除（Out of Scope / Non-Goals） |
|---|---|---|
| **分析范式** | 基于渐进式静态语法/引用索引与大模型语义推理的源码脆弱性证据链审计；16 种语言底座与通用逻辑边界审计 | 不是独立静态规则扫描器（正则与语法索引仅用于排序、切块与聚簇，不直接下脆弱性结论） |
| **运行与探测** | 默认纯静态只读分析；动态复现（`S4/E3`）默认关闭，仅经 `run --enable-s4` 在全条件验证的 OS 沙箱内显式开启 | 不默认编译/执行目标代码；不做在线服务主动渗透探测；不内置第三方重型 Web 框架私有漏洞库（由可选扩展包挂载） |
| **安全与合规担保** | 记录完整过程追溯链与程序门禁自洽核验 | 门禁通过仅证明流程完整与账实一致，**不构成代码零漏洞证明或安全合规认证** |
| **系统复杂度** | 单机可恢复事件账本、面向有限引擎的务实并发模型；单项目不变量（一次审计一个项目） | 不把运行时状态机做成通用分布式任务编排器，不为极小概率需求背负分布式一致协议开销；不做跨 Run 宿主配额协调 |

### 1.4 硬约束、服务等级指标（SLI / SLO）与架构特性取舍

#### 一、 不可逾越的硬性约束（Hard Constraints）
1. **依赖约束**：工具包核心完全由 **Python 3 标准库实现（零第三方 Python 包依赖）**，保证受限离线容器开箱即用。
2. **宿主不假定约束**：不能假设宿主 CLI 一定强制结构化输出、一定支持硬 token 上限、一定暴露完整工具调用日志；一切未经 `doctor` 实测确认的能力一律标为 `unknown` 并由自身协议兜底。
3. **机制复杂度红线**：CLI 核心子命令 ≤ 12 个；持久化领域事件枚举 ≤ 16 个；顶层权威 Schema ≤ 8 份；协调侧 `SKILL.md` 入口文本 ≤ 200 行 / 12 KB；单个模型任务最低有效工作粒度 ≥ 20k token（消除高固定开销微任务；适用于 Hunt 深审包、`T3` 批量分诊包与批量连接簇，适用范围、豁免项与残余留痕见 §3.3 一/3）。

#### 二、 核心服务等级指标与工程目标（SLI / SLO）
下表指标在自审阶段自动核算；**任何依赖外部遥测而不可得的数据必须记录 `null` 并写明原因，严禁以 `0` 填充**：

| 维度 | 度量指标（SLI） | 设计目标（SLO） | 说明与约束边界 |
|---|---|---|---|
| **有效推理比** | Hunt 审读阶段消耗占 Worker 总投入比例 | **≥ 60%** | 防止验证/协调反客为主 |
| **协议自耗率** | 固定提示、契约修复、整份重做等非目标代码 token 占比 | **≤ 15%** | 重做率控制在 **≤ 3%**；无效任务 **≤ 5%** |
| **输出稀疏度** | 无发现单元的 Worker 单次输出体积；模型撰写收尾材料 | **≤ 1 KB / 次；收尾为 0** | 全部报告与对账由程序机械派生；`REPORT.md` 发现总表置第一屏，逐路径明细入附属文件 |
| **验证扇出度** | 每条候选触发的后续验证任务均值 | **≤ 1.3** | 依赖邻域合批与机械预检控制扇出 |
| **遥测完整度** | 带真实 token 用量记录的任务比例 | `driver` **100%**；`in-session` 缺则 `null` | 禁止由 Worker 自报用量 |
| **上下文甜点区** | Hunt 单任务目标源码容量与硬上限 | **25k～40k**（默认 35k），硬上限 **`min(窗口×20%, 50k)`**；`窗口×20% < 20k` 的小窗口宿主 fail-closed 拒审（20k 粒度下限优先于窗口比例，不向上抬升） | 避免长上下文注意力衰减与 `sub-20k` 微任务税 |
| **恢复一致性** | 进程崩溃、限流熔断或迟到提交后的数据错乱与任务误隔离 | **零静默数据覆盖，熔断零误隔离** | 单事务原子落账 + 熔断只暂停不丢任务 |
| **容量与成本（仅记录）** | `total_tokens`、`tokens_per_kloc`、`tasks_per_kloc`、`tasks_per_finding`、`cache_hits`、重试/隔离损失 | **不设 SLO**（宿主计费口径与模型单价各异，只做跨 Run 对比基线） | 由 `reporting/cost.py` 写入 `report/COST.md`；遥测不可得记 `null` 并注原因 |

#### 三、 核心架构特性取舍（Architecture Trade-offs，CAP 视角）

一个审计系统无法同时拉满安全性、极致通用兼容、最低开发复杂度和最低单次开销；本设计明确做出以下三项核心取舍：

| 取舍轴心 | 本版选择 | 主动放弃了什么（代价） | 为什么这样取舍更优 |
|---|---|---|---|
| **Security & Reliability vs. Performance** | 启用三根隔离、快照内容寻址校验、`probes.json` 沙箱参数档以及原子 `BEGIN IMMEDIATE` + `fsync` 落盘 | 牺牲了 S0 首轮冻结磁盘/哈希开销，以及高 I/O 场景下无法盲信文件 `mtime` 的高速捷径 | 安全工具自身若被目标仓恶意配置反制或因崩溃污染账本，整次审计结论归零；宁可付出线性可预估的 I/O 成本 |
| **Simplicity vs. Engine Symmetry** | 采用**非对称双引擎**：`driver` 无墙钟租约、单写者集中入库；仅 `in-session` 保留 `attempt` 级短租约 | 放弃了“运行中途不暂停直接无缝热切换引擎”的对称灵活性 | 前代为了少数协同场景给全部单写者任务挂租约与手写协调状态，70% 代码都在维护状态机自身；主路径减负收益巨大 |
| **Fidelity vs. Pure Zero-Dependency** | 保持标准库底座同时引入**三档保真 `SyntaxIndexProvider`**（内置 `ast` → 受控探测外部工具 → 启发式正则） | 放弃了“同一仓库在不同宿主机环境上永远产出完全一致的切片行号”的绝对环境无感性（通过元数据披露解决） | 纯正则无法看清跨文件调用拓扑，会逼出大量低效微连接任务；渐进提升静态保真度是提升真仓召回与省 token 的核心杠杆 |

#### 四、 关键决策记录（ADR 摘要）

| 决策 | 被否决的备选 | 选择依据 | 回看触发条件 |
|---|---|---|---|
| 单 SQLite WAL 事件账本 + 投影视图 | JSON 文件状态 / 外部数据库 / 模型会话自协调 | 标准库内置；`BEGIN IMMEDIATE` 单事务覆盖“done + 覆盖 + 下游入队”；崩溃可凭事件重放 | 需要跨主机并发调度（当前为非目标，§1.3） |
| Python 标准库零依赖 | 内置 tree-sitter / 第三方 SAST 引擎 | 受限离线容器开箱即用；外部工具改为 `probes.json` 受控可选增强 | 某语言长期停留 `heuristic_regex` 且召回不达标 |
| 非对称双引擎 | 对称租约引擎 | 主路径单写者无需租约，见上表 | 宿主普遍提供稳定无头 CLI 后可收敛为单引擎 |
| 报告 100% 程序机械渲染 | 模型撰写报告 | 可黄金比对、与账本同代对账（`G3`）、零模型撰写成本 | — |
| `tasks` 维度三桶硬预算 | token 维度硬预算 | 多数宿主不提供可强制的单次 token 上限（§1.4 一/2），token 仅作软告警 | 宿主提供可强制的 token 上限 |
| 8 份顶层 Schema + 3 份注册表 | 每对象一份 Schema（v1 的 22 份） | 一处定义、同源派生，消灭不运行校验的死契约 | 新对象无法纳入既有 `$defs` |

### 1.5 核心假设与外部依赖

1. **宿主能力边界**：假设宿主至少支持“只读文件访问”与某种形式的结构化文本输出；文件写入、命令执行、网络三维中**任一维非 `enforced`（`unknown` 或 `mitigated`）**时，`prepare` 要求 `RunConfig.safety_acceptance.user_approved = true` 的操作者知情确认，否则以 `SafetyApprovalRequiredError` 拒绝建 Run（当前 `prepare` 按保守默认能力卡判定：写入/执行 `mitigated`、网络 `unknown`，因此实际总是需要确认）。`safety_acceptance` 中的 `allow_unverified_execution`/`allow_unverified_network`/`allow_unverified_write` 为契约兼容的分维同意元数据，运行时放行闸门统一以 `user_approved = true` 裁决。
2. **局部文件系统语义**：`events.db` 的事务一致性依赖本地文件系统正常的 POSIX `flock` 与原子 `rename` 语义；网络文件系统（NFS/SMB）明确列为不受支持的运行目录位置。
3. **冻结期稳定性前提**：系统假设 `S0` 短暂的文件采集复查窗口内底层操作系统或用户未在毫秒内改写并回滚原文件元数据；采集复查发现漂移即中止准备。
4. **模型侧假设**：Worker 模型能按下发的 `output_contract` 产出可解析 JSON（不合格即拒收重排，不做语义修补）；Hunter 与 Verifier 可能是同一模型，故同源误判靠独立 attempt、强锚点与第二意见缓解而非消除；**系统无法检测宿主实际调度的是否为异构模型**——`heterogeneous` 只是路由指示，单模型环境应配置 `reverse_challenge`；token 用量以宿主上报为准，Worker 自报不计。

**兼容性矩阵**（未列版本一律视为未验证，宿主 CLI 升级须重过 `doctor`）：

| 依赖 | 要求 / 本基线验证情况 | 不满足时的行为 |
|---|---|---|
| Python | 声明 `≥ 3.10`（仅标准库）；本基线测试在 3.14 上执行 | — |
| OS / 文件系统 | POSIX 本地盘（`fcntl.flock`、同 FS 原子 `rename`）；Windows 与 NFS/SMB 等网络挂载不支持 | 三根校验与快照采集以 `FsUnsupportedError` 拒绝（Windows 缺 `fcntl` 无法启动） |
| SQLite | Python 内置 `sqlite3`，需 WAL 与 `BEGIN IMMEDIATE` | `doctor` 将 `sqlite_wal` 标记为 `unknown`；账本打开失败即报错退出 |
| Claude Code | 2.1.332 真实宿主端到端通过；2.1.337 usage 契约字段实测〔SDR21-012〕 | 其他版本须重测，能力保持 `unknown` |
| Codex CLI | 参数语法按 `codex-cli 0.167.0` 校验；真实宿主端到端受宿主时延影响，未稳定通过 | 能力保持 `unknown` |
| 探测工具 | `universal-ctags ≥ 5.9.0`、`javac ≥ 11`、`go ≥ 1.18`（`registry/probes.json` `min_version`） | 降级 `heuristic_regex` 并披露 |

---

## 2. 顶层设计（High-Level Design）

> **本节核心结论**：整个系统自顶向下划分为四层——**指令与知识层、接入与引擎适配层、确定性核心服务层、持久化与卷宗层**；控制流永远保留在工具包程序内部，大模型只以受控 Worker 身份在单向数据流末端工作。

### 2.1 四层顶层架构图

```mermaid
flowchart TB
    subgraph L1 ["1. 交互与知识指令层 (只读载荷)"]
        SKILL["SKILL.md 入口 (<=200行/12KB) & guide/audit 分流"]
        KB["通用 method.md + 16 语言按需知识卡片 + api/registry"]
    end

    subgraph L2 ["2. 接入与执行适配层"]
        CLI["12 个标准 CLI 子命令 (--format json|human；mcp 仅 json)"]
        MCP["MCP stdio 4 工具协议 (next/submit/status/read_artifact)"]
        ENG{"非对称执行引擎"}
        DRV["driver 主引擎 (无租约单进程循环 + AIMD/熔断暂停)"]
        INS["in-session 协同引擎 (per-attempt claim.json + 短租约)"]
    end

    subgraph L3 ["3. 确定性核心服务层 (Python 标准库)"]
        S0["S0 冻结快照 + 渐进语法索引 (ast/probes/regex) + 双分母计划"]
        BUD["三桶预算隔离器 + 动态候选密度背压"]
        PIPE["S1-S4 流水线包渲染器 + 邻域合批连接 + Verify/Rating 核验"]
        RPT["S5-S6 机械报告派生 + G0-G4 门禁 + 词元精准脱敏自审"]
    end

    subgraph L4 ["4. 持久化、契约与信任存储层"]
        DB["SQLite WAL 单账本 (16 标准事件 + 投影表 + 短/长 flock + control/)"]
        SCH["8 份顶层权威 JSON Schema (含 x-* 剥离规范) + 3 份 registry"]
        FS["三档敏感卷宗 (<run-dir>: 层 A / 层 B1 / 层 B2) + COW/安全只读快照"]
    end

    REPO["目标代码仓库 (只读，不可信)"] --> S0
    SKILL --> CLI
    KB --> PIPE
    CLI --> ENG
    MCP --> ENG
    ENG --> DRV
    ENG --> INS
    DRV --> PIPE
    INS --> PIPE
    S0 --> BUD
    BUD --> PIPE
    PIPE --> RPT
    S0 <--> FS
    PIPE <--> DB
    PIPE <--> SCH
    RPT --> FS
```

### 2.2 四层核心职责划分

| 架构层次 | 核心职责 | 严守的架构边界 |
|---|---|---|
| **1. 交互与知识指令层** | 区分 `guide` 与 `audit`、提供最小协调指令与 16 语言方法知识 | 载荷运行期绝对只读；协调层绝不把长循环调度逻辑塞进模型上下文 |
| **2. 接入与适配层** | 暴露 12 个 CLI 命令与 4 个 MCP 工具；封装 `driver`（Claude/Codex 无头调用、传输级 JSON 剥离与退避）及 `in-session` 凭证隔离 | 不做业务语义“智能猜字段兜底”；不越界透传未验证的宿主安全承诺 |
| **3. 确定性核心服务层** | 执行快照采集与三档语法索引、单元划分与合批、三桶预算分配与背压、提示包拼接、邻域连线、锚点与等级校验、机械渲染报告与 `G0～G4` 门禁 | 调度、计数、定级与报告渲染 100% 确定性；模型不撰写最终报告文本 |
| **4. 持久化与存储层** | 维护 `events.db` 事件账本与单事务原子性；校验 8 份权威 Schema 与 3 份 `registry`；管控三根物理路径与层 A/B1/B2 敏感卷宗 | DB 写入只发生在当前锁持有者事务内；外传匿名导出默认锁定 |

### 2.3 核心术语速查表

| 术语 | 精确含义 |
|---|---|
| **Run / Snapshot** | 一次完整审计运行实例（`run_id`）与其依赖的只读内容寻址代码冻结视图（`snapshot_id` + 全局根哈希；与计划范围解耦，可跨 Run 安全复用） |
| **Unit / Batch Unit** | 按源码估算 token 与语法边界划分出的基本审读单元（`T1~T4` 风险分级、`remote`/`local`/`internal` 攻击面标注；`sub-20k` 小文件与 `T3` 分诊按同域合批至 ≥20k） |
| **Task / Attempt** | 逻辑任务（`Recon` / `Hunt` / `Verify` / `Prove`，同一 `task_key` 幂等）及其具体一次执行尝试（`attempt_id` + 递增 `generation`） |
| **Candidate / Half-Chain** | Hunt 产出的完整漏洞假设（带 source/sink/两步以上有序传播/守卫/后果/行级锚点），或跨单元断链时的污点出口（`Frontier`）与悬空接收点（`SinkProbe`） |
| **Finding & Grade** | 经独立 Verify 裁决（`confirmed`/`needs_validation`/`rejected`/`unverified`）的最终记录，绑定严格单调的三档证据等级（`E1` 静态未完整 / `E2` 静态完整独立证实 / `E3` OS 沙箱动态复现） |
| **Dossier (层 A/B1/B2)** | `<run-dir>/` 内的完整卷宗，按本地原始证据（A）、凭据脱敏后的项目交付报告（B1）、匿名可移植自审导出（B2）严格分级 |

**统一角色表**（全文“操作者/协调者/Worker”等称谓均指下表角色）：

| 角色 | 由谁担任 | 可做 | 不可做 |
|---|---|---|---|
| **操作者（Operator）** | 发起审计的人 | 配置 `RunConfig`、确认 `safety_acceptance`、`pause`/`resume --top-up`、`finalize --adjudicate` 授权复核、调整严重度 ±1 档（须记录理由） | 直接改写账本或报告 |
| **协调者（Coordinator）** | 宿主会话按 `SKILL.md` 执行 | 调用 CLI / MCP 命令；`in-session` 模式下 `next` 领取并委派子 Agent | 自行判定覆盖、定级或撰写报告 |
| **调度器（Driver）** | `run` 主进程（`AuditService.run_dispatch_loop`） | 唯一写者集中入库、拉起无头 Worker、AIMD 并发、熔断置 `paused`、消费 `control/` | 绕过 `submit` 校验直写 Findings |
| **Worker：Recon / Hunter / Verifier / Prover** | 无头 CLI 子进程或宿主子 Agent（Recon/Hunt/Verify 提示包由 `analysis/packets.py` 同源构建） | 只读审读提示包内容并按 `output_contract` 回执；Verifier 必须是不同于 Hunter 的独立 attempt | 写目标仓或工具目录、自报 token 用量、自判 `E3`（仅 Prover 经 S4 沙箱产出） |
| **确定性服务（AuditService）** | `auditkit` 程序 | 快照、切分、预算、校验、门禁、机械渲染报告 | 调用模型或修补 Worker 回执语义 |

---

## 3. 核心组件设计（Core Components Design）

> **本节核心结论**：每个核心组件都围绕“**接口怎么暴露、数据怎么原子读写、信任边界怎么卡死、以及关键取舍的原因**”四件事展开设计。

---

### 3.1 安全边界、信任隔离与三档敏感模型

#### 一、 三根物理分离与双定界防注入
1. **三根路径与信任单向封闭**：Skill 载荷目录（运行期只读，**严禁任何从运行结果自动回写 Skill 资产的通道**）、目标代码目录（仅 S0 默认不跟随符号链接的流式快照读取，之后彻底脱离接触）与 运行输出目录 `<run-dir>/`（必须位于前两者路径树外，唯一可写位置）在 `prepare` 阶段完成规范化解析与防符号链接逃逸校验。
2. **不可信输入双定界隔离**：目标仓的源码、注释、文档与 Agent 配置文件，以及 **Hunter 产出的自由文本字段（`note`、`guard_analysis`、`impact_claim` 等）** 均处于同一不可信信任级（防“目标代码 → Hunter 输出 → Verifier 上下文”二段注入）。无头 Worker 以独立任务目录为 `cwd` 启动；代码片段包入 `<untrusted_code>`，上游派生自由文本按 Schema 注解自动包入 `<untrusted_derived>`。校验拒收后回注给续跑任务的**修复上下文**（被拒原始载荷摘录与违例清单）同属上游派生信任级，同样经 `<untrusted_derived>` 包裹（闭合标签转义防定界逃逸）后注入，不使用自造定界标记。同时，面向人类工程师的层 B1 报告保持忠实机械渲染（不采用脆弱的正则去删改可能包含 PoC 指令的漏洞描述，避免破坏证据保真度）。

#### 二、 能力诚实分级矩阵
`doctor` 在启动审计前探测并产出宿主真实能力状态，**`unknown` 视为未受控，禁止静默降级**。写入/执行/网络三维中任一维非 `enforced` 时，`prepare` 要求 `RunConfig.safety_acceptance.user_approved = true`，否则以 `SafetyApprovalRequiredError` 拒绝建 Run；报告首页逐维列出非 `enforced` 项警示（`prepare` 按保守默认能力卡判定，不读取 `doctor --probe` 结果——隔离反例探针是单向的，只能判 `not_enforced` 或 `unknown`，无法据以豁免确认，见 §1.5/1、§4.4）：

| 安全维度 | `enforced`（已实证强制） | `mitigated`（应用层缓解） | `unknown`（未验证，默认） |
|---|---|---|---|
| **文件写入与路径限制** | OS 沙箱或已验参数将写操作锁死在指定范围 | 仅凭切换 `cwd` 与提示词约束；须用户确认 | 须用户确认，报告首页警示 |
| **命令执行与联网** | 沙箱禁止 Shell 执行与网络拨号（经反例探针实证） | 仅在工具白名单隐藏执行/联网工具；须用户确认 | 严禁宣称受控，须用户确认，报告首页警示 |
| **目标配置防加载** | 已验证无头调用忽略目标仓内置设置/Hook | 仅通过独立工作目录切换规避 | 若隔离开关导致认证失败则拒绝静默退回 |
| **MCP 定位声明** | **MCP 永远不是安全沙箱**，仅作接口传输约束 | — | 子 Agent 若未剥离宿主读写/执行工具，不得标为只读 |

#### 三、 三档数据敏感隔离（化解 `G4` 报告真实性与防泄漏冲突）

| 层级 | 包含路径 | 脱敏与保留策略 | `G4` 门禁验收规则 |
|---|---|---|---|
| **层 A：本地原始过程卷宗** | `run.json`、`events.db`、`lock`、`control/`、`snapshot/`、`inventory/`、`plan/`、`recon/`、`tasks/`、`candidates/`、`findings/`、`prove/` | 原样保留代码锚点与调试事实；**除 per-attempt `claim.json`（唯一明文凭证落点，权限 `0600`，见 §3.2 二）外，严禁写入 `claim_token` 或宿主认证凭据；账本与凭证投影仅存 SHA-256 摘要** | 校验工件完整与哈希一致，不做脱敏误杀 |
| **层 B1：项目交付与本地复盘** | `report/*`（`REPORT.md`、`SECURITY-ISSUES.md`、`findings.json`、`NEEDS-VALIDATION.md`、`COVERAGE.md`/`coverage.csv`、`AUDIT-TRAIL.md`、`COST.md`、`lessons.md`）+ `skill-review/SKILL-REVIEW.md`（以及跨分区 `report --merge-runs` 产出的 `FINAL-SECURITY-ISSUES.md` / `FINAL-LESSONS.md`） | **允许合法保留目标仓库路径、类名与符号**（否则报告失去修复指引价值）；强制遮蔽明文密钥/Token 字面值；`lessons.md`、`FINAL-LESSONS.md` 与 `SKILL-REVIEW.md` 禁止进入跨仓导出 | 仅检验**无未脱敏密钥字面值残留**（不因存在目标文件路径报错） |
| **层 B2：跨仓可移植导出** | `skill-review/portable.json`（及 `report --export portable`） | 每次结束运行**始终生成并落盘**，内容严格限定为固定枚举、统计数字与“高基数私有名词元过滤 + 通用安全词白名单（保留 `auth`/`sql`/`token` 等）”脱敏后的短标签；含跨分区合并消费的 `coverage` 聚合统计对象（仅 `context_coverage_ratio` 与 `cards_cited_distinct` 两个数字键，缺则 `null` 不伪造，2026-12-11 外审修复补齐）；文件内置 `"export_locked": true` 默认禁止跨仓自动导入（须经受控人工复核解锁），`report --export portable` 仅只读输出该已脱敏 JSON | 严格校验**完整落盘 ∧ 无秘密 ∧ 无目标私有名 ∧ 无自由文本 ∧ `export_locked=true`** |

---

### 3.2 执行引擎、并发锁、凭证隔离与通信 API

#### 一、 非对称双引擎设计

| 架构特性 | `driver` 主引擎（标准推荐） | `in-session` 协同引擎（环境后备） |
|---|---|---|
| **控制与并发方式** | 主进程持有调度循环、子进程组句柄与超时控制（超时直接杀进程组） | 宿主会话批量拉取任务委派子 Agent；依赖宿主并发委派 |
| **持久化与租约** | **无墙钟租约**，唯一写者集中入库，凭 `attempt_id` 与 SHA-256 摘要幂等提交；**driver 孤儿回收**：进程死亡遗留的 `claimed` attempt 无时限可依，由 driver `run` 重启、`resume` 与 `pause --reclaim` 统一经 `release_claim`（同事务 `attempt_released` + 任务回 `pending` + 预算回补）回收重派 | **仅此模式启用短独占事务租约**（`attempt_id` + 单调 `generation` + 时限），防并发提交冲突与迟到覆盖 |
| **切换策略** | 停机即可由 `in-session` 凭幂等账本续跑 | 存在活跃租约时不支持热切换；须先 `pause` 待租约收敛或过期再切回 `driver` |

#### 二、 按 `attempt_id` 不可变隔离的 `claim_token` 机制
为消除“过期子 Agent 读取已被新代次覆写的 `claim.json` 进而冒名交卷”的并发漏洞，设计遵循以下通信协议：
1. `next` 在 `BEGIN IMMEDIATE` 事务内分配唯一 `attempt_id` 与递增 `generation`，并将凭证只写一次落盘至 **`tasks/<task_id>/attempts/<attempt_id>/claim.json`**（权限 `0600`，层 A，记录 `attempt_id`、`generation`、`claim_token` 与时限；**绝不覆写旧文件**）。`driver` 主引擎不产生 `claim.json`，`attempt` 上下文由主进程内存独占持有。
2. `next` 返回的 stdout/MCP 结果只包含 `task_id`、`attempt_id` 与提示包路径（**绝不含 token**）；提示包内指令绑定为 `submit --attempt <attempt_id>`，由 `submit` 进程自行核对对应凭证文件与账本状态。
3. 一旦超时重派，旧 `<attempt_id>` 在账本中标为 `expired`，新代次生成全新文件。即便迟到的旧子 Agent 自己去读取旧文件，提交时也会确定性触发 `STALE_ATTEMPT` 拒收——**拒收依据是账本中 attempt 的状态（`superseded`/`expired`/`failed`）、`generation` 与租约时限，而非 token 本身**。
4. **`claim_token` 的定位**：账本 `claims` 表只存 token 的 SHA-256；`submit` 未显式传入 token 时从对应 `claim.json` 读取并比对摘要。因此它是“凭证文件 ↔ 账本”一致性绑定，用于拒收错配或篡改的凭证文件，**不是身份鉴权因子**——任何能读该文件的同 UID 进程都能以它提交。
5. **诚实边界声明**：在多个并发子 Agent 共享同一操作系统 UID 读文件权限且共享无身份鉴权的 stdio MCP 管道时，纯应用层无法阻止同 UID 越权互读，该场景的隔离必须依赖宿主或 OS 级子 Agent 沙箱（`doctor` 以 `mcp_os_sandbox` 能力项显式披露该缺口）。
- **单项目设计不变量（2026-12-24 用户裁决，取代 L10）**：skill 一次审计一个项目，并发 driver run 属设计外场景；宿主配额按单 run 独占假设设计，跨 run 配额协调**设计排除**（无产品需求，非证据阻塞），不再列为待开发项（见 OPERATIONS.md）。

#### 三、 三级并发锁与控制收件箱（`lock` + `control/`）
为解决“运行中执行 `pause`/`--top-up` 撞锁”与“双 `run --resume` 交错写账本”的冲突，并发控制分为三级：
- **锁载体**：`<run-dir>/lock` 使用 OS `flock(LOCK_EX|LOCK_NB)` 并写入 `holder PID + 启动时间 + 持锁类型（long / short）`，加锁前经 `kill(pid, 0)` 自动清理崩溃残留的陈锁。
- **级 1 · `long` 排他长锁（仅 `run` 调度循环）**：凡遭遇活跃 `long` 锁的 `run`、`resume`、`resume --salvage` 一律非阻塞立即拒启（防止双调度循环损坏状态）；`finalize` 遇长锁同样拒启。
- **级 2 · `short` 事务短锁（`finalize`/`resume`〔含 `--salvage`，无长锁时〕/`in-session` 的 `next`/`submit`）**：持锁窗口严格对齐 `BEGIN IMMEDIATE` 事务期；遇同级别 `short` 锁时执行与 SQLite `busy_timeout` 对齐的有界短退避重试，避免并发提交出现偶发碰撞拒启。
- **级 3 · 零持有控制收件箱（`pause`、`resume --top-up bucket=N`、`resume --cede-verify N` 与 `resume --patch-holes`）**：若存在活跃 `long` 锁，命令**直接向 `<run-dir>/control/` 原子投递控制请求文件并立即返回**，由当前唯一的 `driver` 调度主体在下一个派发 tick 事务内消费执行（`ControlInbox.consume_once` 语义为 **at-most-once**：先原子重命名到 `processed/` 再调处理回调，回调内崩溃不自动重放，依赖操作者命令幂等重发）；若无长锁，则获取 `short` 锁直写账本。只读命令（`status`/`report`/`guide`/`doctor`）永不取锁。**全系统铁律：账本写入永远只发生在当前锁持有者的事务内。**

#### 四、 宿主适配、传输提取与安全熔断
1. **标准流封闭与基线参数**：`driver` 拉起的无头进程禁止继承调度器自身交互 `stdin`，大体积提示包经专用写入管道写入后立即关闭 EOF（极小探针绑定 `DEVNULL`）。“只读与目录隔离”行是**适配器默认且每次调用必下发的参数**（`ClaudeDriverAdapter` 默认 `--tools Read,Grep,Glob`、`--permission-mode dontAsk`、`--setting-sources user`；`CodexDriverAdapter` 默认 `--sandbox read-only` 并始终带 `-C`）；其余行为按需参数。参数下发不等于强制生效，能力等级仍须经 `doctor` 实测方可标 `enforced`：

| 能力 | Claude Code 参数 | Codex 参数 |
|---|---|---|
| 无头执行与用量输出 | `--print` + `--output-format json` / `stream-json`（采集结果 `usage` 统计） | `codex exec --json`，`-o` 取结果（采集 `turn.completed` `usage`） |
| 结构化输出 | `--json-schema`（下发前剥离 `x-*` 注解键） | `--output-schema`（同左） |
| 只读与目录隔离（必选） | `--tools "Read,Grep,Glob"`、`--permission-mode dontAsk`、`--setting-sources user`、独立任务 `cwd`，按需 `--add-dir` | `--sandbox read-only`、`-C` 指向任务目录（目标以绝对路径读取） |
| 修复与限额（按需） | `--resume <session>`、`--max-budget-usd`、`--model`/`--effort` | `codex exec resume`、driver 超时 + token 统计兜底、`-m`/`-c` |

> **CLI 变更与实测反例约束**：宿主 CLI 版本升级须重过 `doctor` 探针。已知两条本机实测反例作为 `doctor` 反回归夹具长期保留：① 忽略用户级配置的隔离开关会丢失认证；② 用户级默认权限模式在无头环境可能被拒，必须显式指定 `--permission-mode`。

2. **严格分层提取**：适配器允许剥离传输层代码围栏与前后散文包裹；**严禁做业务语义修复**（缺字段、错误键名一律拒收为可重试格式错误，记录原始被拒载荷到 `tasks/<id>/validation.json`。`submit` / `in-session` 模式下每个 attempt 至多允许 2 轮原会话修复，第 3 次拒收即判该 attempt 可重试失败、释放额度并重排任务；`driver` 模式下每次校验拒收直接按 `max_retries` 计次释放额度并重排新 attempt，可选通过 `--resume <session>` 做适配器续接）。
3. **双流故障分类与温和熔断**：联合解析 `stderr` ∪ `stdout`（认证失败等不可重试，无明确诊断签名的异常退出默认可重试以防误隔离）；限流采取分钟级退避日程并钳制指数上界。**超时独立计数熔断**（〔实现细化〕2026-12-10，`SDR21-013`/`SWR21-015`）：单任务超时与普通失败分设计数器（超时阈值 = `max(4, 2×连续失败阈值)`），超时任务先以单次升压重试时限 `min(3600, 3 × attempt_timeout)` 至多重试 1 次再计次（RUN-LESSONS M1），避免慢宿主被普通失败熔断误伤；熔断错误消息点名 `--task-timeout` / `packet_max_chars` 调节方向。触发连续失败熔断时，**调度器将 Run 安全置为 `paused` 并将触达任务重排回队列，绝不级联批量隔离**。
4. **并发上限探测（〔实现细化〕2026-12-09，SDR21-055/SWR21-026；2026-12-12 修订）**：`run --concurrency auto` 在派发循环启动前用**廉价探测 prompt** 对**隔离适配器实例**（`fork_for_probe()` 克隆，生产熔断计数器零污染）做阶梯并发探测——认证/限流/超时为受限信号；**本地失败（进程拉起/IO/输出格式）不证明可用并发**：该级判不 ok，基线本地失败直接 `ceiling=0` 并披露 `baseline_failed`（调用方钳 1）；**每一档都检查 ok**〔2026-12-12 外审修订：原阶梯只读受限信号，高档全本地失败仍升到请求上限〕——高档本地失败时天花板停在最后成功档并以 `local_failure:<kinds>` 披露判停；各级中位延迟超过基线 ×比率判饱和。探测天花板 ×安全系数为 AIMD 初值，天花板为 `ConcurrencyController.maximum`（AIMD 只在已证实的上限内自适应）；结果落 `probes/concurrency.json`（mtime TTL 内的 resume 免重探；**`baseline_failed` 判停结果以短 TTL（600s）缓存**〔2026-12-13 RUN-LESSONS M2：一次瞬时本地故障不得把后续 driver 启动全程钉在保守下限，短 TTL 后的下一次启动自动重探〕）并在 run 回执 `concurrency_probe` 披露。探测轮数为 O(log cap)，成功跑完整个阶梯的总调用次数为线性（上限 8 时 4 轮 15 次调用量级），替代以完整 worker 任务撞限流的高代价发现路径；`RunConfig.concurrency_probe_max`（1–64，默认 8）为阶梯上限。

#### 五、 标准 API 面与机制契约注册表

- **12 个核心 CLI 子命令（除 `mcp` 外统一支持 `--format json|human`——`mcp` 的 stdout 承载 JSON-RPC 帧，仅接受 `json`；凭证仅走 stdin 或 per-attempt 隔离文件，禁经 argv 传递）**：

| 命令 | 核心职责 | 并发锁与状态副作用 |
|---|---|---|
| `guide` | 基于知识库的安全问答（空/过短/无动作词的模糊请求先澄清） | 只读，不创建运行目录 |
| `doctor` | 探测 Python、静态工具（`registry/probes.json`）、宿主 CLI 与隔离/用量能力 | 只读，不隐式降级 |
| `prepare` | 校验三根、冻结或复用快照（`--snapshot-from <prior-run-dir>`）、建静态索引与三桶计划、评 `G0`（支持 `--link-prior-run`；`--framework-pack <dir>` 可重复挂载第三方框架扩展包，包不得位于审计目标内；可选 `--enable-s4` 或 `RunConfig.enable_s4` 预授权 S4，并同步以 `budget_adjusted`（`operation=authorize_s4`）记录授权；prepare 阶段按冻结行宽与包预算做**扇出估算**（回执与不可变 `run.json` 均落 `est_hunt_packets`），估算超过桶 1 配额时在回执 `warnings[]`（同样落 `run.json`）非阻断点名 `packet_max_chars` 旋钮与 `resume --top-up` 补救〔实现细化 sf-002〕） | 创建不可变 `run.json` |
| `run` | `driver` 主循环（`long` 锁、AIMD 并发、背压、消费 `control/`、可选 `--enable-s4`；仅在非 `paused`/`corrupt` 状态执行 S4），或 `--host session` 激活 `in-session` 协同循环指引（取 `short` 锁将 `ready`/`paused` 置 `active` 并提示持续 `next → submit` 直至 `queue_drained`；宿主类型另可经 `RunConfig.host_adapter` 字段声明 `claude`/`codex`/`in_session`/`session`，实际派发以 `run --host` 为准） | `driver` 持 `long` 锁循环（启动即回收上一 driver 遗留的孤儿 `claimed` attempt）；`session` 持 `short` 锁置 `active` |
| `next` | `in-session` 批量领取任务（领取前自动回收已过期孤儿租约，**按桶独立判定**：Hunt 桶 1 触顶不影响桶 2 Verify 照常领取；写不可变 `attempts/<attempt_id>/claim.json`，stdout 不回显 token，并回传 `stop_reason`/`remaining_pending` 区分完成与欠额） | `short` 锁事务回收/领占并置 `in_flight` |
| `submit` | 按 `--attempt <attempt_id>` 提交结果（严格校验 `worker_result.kind == task.kind` 防止错位消耗，或经 `--status failed` 上报失败：同一 `short` 锁事务内记 `attempt_failed`，可重试失败重排回队列、不可重试失败隔离并记诚实覆盖缺口，仅对 `in_flight` attempt 生效；`recon` 与 `hunt` 共享候选提取/Verify 入队；含 `--dry-run` 预检）；同摘要重放幂等返回原回执，异摘要冲突拒收 | `short` 锁单事务写结果/覆盖/下游入队 |
| `status` | 查询阶段进度、分层覆盖计数、三桶余额与能力未知项 | 纯只读，不取锁 |
| `pause` | 安全暂停派发并报告在途状态（支持 `--reclaim` 立即失效/释放 `in-session` 在领租约与 driver 死亡遗留的孤儿 `claimed` attempt） | 长锁→投 `control/`；无锁→`short` 锁写 `paused` |
| `resume` | 核验摘要与工件完整后恢复（支持 `--salvage` 事件重放，含中断滞留 `salvaging` 态的幂等续跑；恢复 `active` 时回收 driver 孤儿 attempt）；`--top-up bucket=N` **可重复传参多桶成对应用**（单短锁内逐对结算，回执逐桶披露 `verify_sync_rule` 耦合公式；〔实现细化〕sf-001），`--cede-verify N` 把桶 2 终局残余显式让渡给桶 3，二者**均不修改 `paused` 等 Run 状态**；`--patch-holes`（〔实现细化〕2026-12-10，SDR21-057/SWR21-028/STR21-130）：对账计划原始单元的 `context_supplied` 并集缺口（与 finalize `unmet` 同源计算），为每个缺段按冻结行宽贪婪打包入队**定向续查任务**（`patch:` 前缀 task_key 幂等、走桶 1），并为 `incomplete` 终态补上唯一合法消费路径——`incomplete → active` 仅允许经 `run`（含 patch-holes 后续跑），禁止裸 `resume` 激活 | 恢复路径取 `short` 锁、遇长锁非阻塞拒启；`--top-up`/`--cede-verify`/`--patch-holes` 遇长锁走控制请求（`control/`） |
| `finalize` | 收敛评 `G1～G4`、按层 B1/B2 渲染产物、落终态；`--adjudicate` 补充 `E1` 外部事实复核 | `short` 锁单事务提交点发布（`A2`：完整清单+代次推进+终态同事务，先暂存代次目录后镜像遗留路径） |
| `report` | 读取最近完整代次报告与摘要（`--export sarif\|csv\|portable\|chains`，支持 `--merge-runs` 跨多分区目录合并产出 `FINAL-SECURITY-ISSUES.md` 与 `FINAL-LESSONS.md`） | 对卷宗只读，不取锁；**仅显式 `--out-dir` 时**写出 `FINAL-*` 两个文件，且 `--out-dir` 落在任一参与 run 的 `snapshot/` 或审计 `target` 内（含相等）一律 `InvalidInputError` 拒绝（2026-12-05 P3 修订：不再表述为无条件"纯只读"） |
| `mcp` | 为 `in-session` 暴露固定四工具（`next`/`submit`/`status`/`read_artifact`）标准 JSON-RPC 服务 | 传输薄封装；`read_artifact` 严格按 `artifact_id` 查 `artifacts` 表读取已发布工件，**严禁按任意相对路径读取未发布文件或 `events.db`** |

- **8 份顶层权威 Schema（`$defs` 收纳子对象，严禁不跑校验的死契约）与 `x-*` 剥离规则**：
  1. `run_config`（运行输入配置）
  2. `run_state`（`run.json` 在 `prepare` 落盘后保持不可变初始化快照，含解析保真度矩阵、双分母、策略与能力视图；实时生命周期状态、三桶余额与单调 `revision` 由 `events.db` 事件投影持久化）
  3. `snapshot_manifest`（冻结清单、可复用 `snapshot_id` 与根哈希）
  4. `unit`（常规单元、sub-20k 合包单元、T3 批量分诊单元与边界单元）
  5. `task_spec`（`Recon`/`Hunt`/`Verify`/`Prove` 分支及 `$defs`: `claim`/`output_contract`；派生自由文本字段以 `x-untrusted-derived: true` 注解标记）
  6. `worker_result`（统一回执及 `$defs`: `Candidate`/`Frontier`/`SinkProbe`/`Guard`/`Usage`/`Coverage`/`cards_cited`/`unexamined_categories`·`skipped_ranges`/`ValidationLog`；Hunter 自由文本如 `note`/`guard_analysis`/`impact_claim` 带 `x-untrusted-derived: true` 注解）
  7. `finding`（四裁决发现、**规范 `E1/E2/E3` 定义与严格单调转移规则**、`fingerprint` 结构及 `$defs`: `Rating`/`Provenance`/`ProveRecord`）
  8. `dossier_export`（导出契约及 `$defs`: `chain-export.json`/`portable.json`）
  校验器加载时显式放行仅作注解的 `x-*` 键，向宿主 CLI 下发 `--json-schema`/`--output-schema` 前确定性剥离所有 `x-*` 键，**黄金测试断言剥离前后对同一组实例的校验结论一致**。
- **机器可读注册表（`registry/`，不占业务 Schema 名额）**：载荷内维护 `registry/schemas.json`（8 份 Schema 的生产者/消费者/校验入口）、`registry/events.json`（锁定下述 **16 个标准领域事件**，严守 `≤ 16` 红线；含字段、触发点与投影归属）与 `registry/probes.json`（外部探测工具强制安全参数档：`argv_profile`/`argv_deny`/`env_profile` 及四项不变量 `no_target_exec`、`no_network`、`readonly_plus_tmpdir`、`resource_caps`）；CI 对未登记事件、Schema 或未配安全档的探针直接报错失败（三份注册表与校验代码已落地：`contracts/registry.py`、`contracts/dag_guard.py`，CI 见 `tests/contracts/test_v21_registry_and_dag.py`）。调整上限时只改注册表与决议，不留“死预算”：
  > **16 个标准领域事件**：`run_prepared`、`run_state_changed`（`ready`/`active`/`paused`/`adjudicating`/`salvaging`/`finalizing`/`complete`/`incomplete`/`corrupt`）、`budget_adjusted`（三桶初始化/`--top-up`/桶 2→桶 3 让渡/背压校准）、`task_enqueued`、`attempt_claimed`、`attempt_submitted`、`attempt_failed`、`attempt_released`（2026-12-05 新增：租约释放/回收同事务落事件，重放映射回 `pending`，杜绝幽灵 `claimed`；2026-12-06 扩展：driver 孤儿回收同走此事件）、`recon_guard_recorded`、`analysis_gap_recorded`、`half_chain_recorded`、`chain_connected`、`finding_adjudicated`（含指纹与 `E1/E2/E3` 转移）、`rating_adjusted`、`artifact_published`、`gate_evaluated`。

---

### 3.3 静态前端（S0）、知识库与核心分析流水线（S1 → S4）

```mermaid
flowchart LR
    S0["S0 准备: 冻结复用快照 + 三档静态索引 + 平台判定 + 合批分桶计划"] --> S1["S1 侦察: 框架构造锚点 + 守卫基线 + 抽样证伪"]
    S1 --> S2["S2 Hunt: 甜点区包 + 防空包拦截 + cards_cited 与 skipped_ranges 例外"]
    S2 --> S3A["S3a 整理: 去重指纹 + 调用邻域匹配 + >=20k 批量连接簇"]
    S3A --> S3B["S3b Verify: untrusted_derived 隔离 + 强锚点与单调等级 + 异构/反向复核"]
    S3B -. "可选 S4 (run --enable-s4)" .-> S4["S4 动态复现: OS 沙箱最小复现 (E3 唯一生产者)"]
    S3B --> S5["S5-S6: 门禁 G0-G4 + 层 B1/B2 交付与精准词元自审"]
    S4 --> S5
    S5 -. "增量补全 finalize --adjudicate" .-> ADJ["adjudicating: 外部事实复核 E1"]
    ADJ --> S3B
```

#### 一、 S0 不可变复用快照与三档静态前端（`SyntaxIndexProvider`）
1. **快照解耦复用与双分母**：
   - **采集**：逐个复制纳入范围内常规源码文件（排除 VCS/构建产物/二进制，且**卫生排除优先级永高于显式 `include`**，`scope.include`/`exclude` 支持路径感知的 `**` 零或多层目录匹配以免遗漏顶层入口文件，二进制严禁建分析单元或扫信号；**默认不跟随符号链接**）并记录字节级 SHA-256 与行列元信息，按规范路径排序计算根哈希；同步采集可选 `source_control` 版本控制只读元信息（非 Git 仓如实记录而不阻断；〔实现细化〕`snapshot/collector.py` 的只读 `git` 子进程强制 `GIT_CONFIG_NOSYSTEM=1`、`GIT_CONFIG_GLOBAL=/dev/null`、`-c core.fsmonitor=false`、`-c core.hooksPath=/dev/null`、`-c protocol.file.allow=never` 与 `--no-optional-locks`）；采集前后复查元数据与摘要，**发现原位变更或空间不足立即失败中止**。
   - **scope 通配语义（2026-12-05 P3 定义，消除未定义行为）**：① 模式与路径归一化**仅剥离字面量 `./` 前缀**（可重复），点文件名逐字保留——`.env` 永远匹配 `.env`，绝不被字符集剥成 `env`（`lstrip("./")` 类字符集剥离已判定为缺陷并禁止）；② `*` 和 `?` 仅匹配单路径段内字符，分别等价于 `[^/]*` 和 `[^/]`，**不得采用 Python `fnmatch` 的跨段语义**，但可命中以点开头的段名；③ `**` 为**跨层**通配：`dir/**/` 形式命中 `dir/` 下**零或多层**子目录（故 `dir/**/*.ext` 同时命中顶层 `dir/a.ext` 与嵌套 `dir/sub/b.ext`），裸 `**` 命中任意路径；④ 模式无 `/` 时附加**basename 回退匹配**（`Makefile` 命中任意目录下同名文件）；⑤ 匹配在正斜杠规范路径上进行（反斜杠先归一为 `/`）。
   - **复用**：`snapshot_id`（含全局 S0 索引）与 `plan` 范围解耦，且**无隐式全局快照仓库——系统中只有各自独立的 `<run-dir>/`**：后续可通过 `prepare --snapshot-from <prior-run-dir>` 核验源 Run 快照清单与根哈希一致后复用，并在按 `scope`（`include`/`exclude`/`languages`）规划切片时过滤复用快照文件清单（优先 **COW/reflink** 挂载；不支持 COW 时仅在非特权运行 `euid != 0` 且逐文件清除写权限位校验通过后退回硬链接，特权环境改用整目录复制或拒绝复用），**挂载模式与校验结果写入 `run.json`，删除任一历史 Run 不影响其他 Run**；共享挂载下 `resume`/`finalize` 强制复核根哈希，任何侧写篡改立即判 `corrupt`。
   - **双分母**：报表同步列明 `snapshot_total`（全快照总量）与 `plan_scoped_total`（本 Run 计划范围分母）。**量纲裁决**：同名的两套计量各有固定量纲——`run.json`/`plan` 的 `denominators`、`run_prepared` 事件与 `G0` 以文件数计（`planned_units_original` 等另以单元数计）；`coverage.py` 与 `REPORT.md`/`COVERAGE.md` 的覆盖率以行数计，首屏显式标注 `(lines)`；`G1` 以原始计划单元对账。事件载荷字段不改名，以免破坏重放。
2. **三档语法与调用邻域索引**：
   - `ast_exact`：Python 直接调用标准库内置 `ast` 提取精确函数/类边界与调用点；
   - `tool_assisted`：严格按 `registry/probes.json` 安全参数档调用可选外部只读工具（`universal-ctags` 明确各语言支持矩阵与最低版本号，强制 `--options=NONE` + `resource_caps`（`timeout_seconds` 强制、`max_output_bytes` 通过流式管道读截断强制、`max_memory_mb` 由 `hosts/probe_runtime.py` 强制执行：非托管运行时工具经独立单线程 `RLIMIT_AS` 启动器执行，全工具叠加 Linux `/proc` 进程组 `VmRSS` 物理内存看门狗，防止 64 位 `javac`/Go 虚拟地址预留被 `RLIMIT_AS` 误杀）防选项注入与正则回溯；**能用 ctags 不用编译器，仅当 ctags 缺失对应语言且安全档可执行时才允许调用编译器前端**——如 `javac` 强制 `-proc:none` 并 deny `-processor*`/`-J*`（经纯标准库 `.class` `LineNumberTable` 解析器提取类/方法/字段精确行号），`go list` 强制 `GOPROXY=off`/`GOSUMDB=off`/`GOTOOLCHAIN=local`/`-mod=readonly -e`（仅产出包/导入 JSON 元数据，无函数级行边界，保持 `mitigated`），产物限落临时目录；工具包独占构造 argv/env，禁透传；profile 校验不通过即拒执行并诚实降级 `heuristic_regex`），探测到的工具版本与语言支持集写入 `run.json` 能力矩阵；
   - `heuristic_regex`：缺失外部工具时降级为括号栈+正则切块（重叠 ~40 行），并在报告首页明示各语言保真度等级，绝不夸大精确性。
3. **显式覆盖策略与粒度控制**：
   - **`exhaustive`（全量模式）**：计划范围内 `T1~T4` 全部深度审读，不设提前停机，由预算承担失控刹车；
   - **`tiered`（分层模式）**：`T1/T2` 全量深读，`T3` 强信号邻域按同目录/语言**合批拼装为 ≥20k token 批量分诊单元**（可疑自动提至 `T2`），`T4` 仅清点并在覆盖分母单列未深审部分。
   - **单元甜点区、合包与大文件切块**：单元目标 25k～40k token（默认 35k，硬上限 `min(宿主窗口×20%, 50k)`；窗口已知时合并目标取 `min(硬上限, 40k 甜点上界)`——目标随窗口上限下压而非拒审，20k 下限与 `窗口×20% < 20k` 的 fail-closed 拒审不变；`窗口×20% < 20k` 的小窗口宿主 fail-closed 拒审——20k 粒度下限优先于窗口比例，不向上抬升〔2026-11-30 裁决〕；未探明窗口时按 35k 默认并记 `unknown`）；超限大文件按符号边界切块，块间重叠约 40 行并附带符号大纲，识别不出符号时退回固定窗口并如实标注 `heuristic_regex` 保真度；派发序由可解释信号密度、敏感路径角色与攻击面分类（`remote > local > internal`）共同合成，且 **Verify 优先级始终高于 Hunt**；跨语言绑定两侧尽量合入同单元——S0 阶段 `BoundaryScanner` 逐文件扫描 FFI/跨语言绑定模式（`extern "C"`、Go `cgo`、.NET `P/Invoke`、Python `ctypes` 等）与子进程跨语言调用；声明侧与实现侧匹配且语言不同的文件经并查集聚成跨语言合并簇，两侧的 sub-20k 单元合包共审（同语言打包语义不变）；未匹配实现侧的边界以 `is_gap` 诚实留缺、不做猜测归并。`unit.kind` 枚举中的 `cross_boundary` 为显式边界单元保留值，当前计划器以跨语言合并簇实现绑定共审、不单独派发该 kind 单元。
   - **≥20k 粒度下限的适用范围**：约束 Hunt 深审包（零碎文件就近合包）、`T3` 批量分诊包与批量连接簇三类“为摊薄固定开销而合并”的任务；**Recon、Verify、Prove 与 `continuation` 子批不受此下限约束**（其规模由待核查对象决定）。Hunt 合包与 `T3` 分诊包的尾部不足 20k 时先尝试并入前一包（合并后不超硬上限），否则对两包做二分重平衡（仅当两半都落在 `[20k, 硬上限]` 内才采纳）；仍无法达到 20k 的残余（如整个计划范围本身不足 20k 的小仓库）保留为独立单元，并在 `unit.risk_factors` 留痕“低于 20000-token 粒度下限”，不静默放行。连接簇的尾部孤立残余不单独派发，而是并入目标 Sink 的 Verify 包作邻域附件（见 §3.3 三/3）。

#### 二、 平台条件化知识工程（16 语言 + 防过拟合门槛）
- 沿用 16 种语言名册（`C`、`C++`、`C#`、`Go`、`Java`、`Rust`、`Python`、`JavaScript`、`TypeScript`、`Kotlin`、`Scala`、`PHP`、`Ruby`、`Swift`、`Shell`、`Objective-C`），取消“新增必替换一条”的机械 10 条淘汰制（改用 `active`/`deprecated` 生命周期），目录外逻辑/业务流问题以 `other:<tag>` 平等入库，第三方框架通过独立可选扩展包挂载。
- **基座加载规则**：`TypeScript` 必加载 `JavaScript`；`Objective-C` 必加载 `C`（每个 `.m`/`.mm` 翻译单元本身就是 C 翻译单元）；`C++` 仅命中 C 接口/内存信号时附加载 `C`；`Kotlin`/`Scala` 仅在快照存在 JVM 构建证据时加载 `Java`，否则显式标为 `platform_unknown`。
- **双线质量门禁（信号 + 卡片并行卡控）**：
  - **信号正则三查**：漏洞正例准确命中 ∧ 对应安全反例零误报 ∧ 禁止绑定合成测试私有变量/固定测试路径/假数据字符串；
  - **知识卡片六检**：至少 3 个语言特有接口或语法形态、卡片间去重相似度低于阈值（不跨卡复制套话）、接口全部正向登记于 `knowledge/registry/apis.json`（含官方文档，未登记则 CI 失败）、配对正反合成测试示例、强制包含“不算候选的情形”安全限定节（坏味道类仅在落入鉴权/验签/证书/权限/输入校验路径时方算候选）、载荷文本统一使用英文。

#### 三、 S1～S4 核心分析、验证与等级不变量
1. **S1（框架线索 + 守卫抽样证伪）**：S0 先归纳路由/中间件/DI 入口文件交由 S1 识别目标类型与全局守卫基线；`Recon` 以最高侦察优先级（`priority=40`）排在普通单元之前，在多槽位并发窗口内若相邻 `Hunt` 槽位于 S1 完成前先期拉起，对应提示包显式获注 `"unknown"` 守卫基线（保守不依赖未经证实守卫）；程序随后对 S1 声称的“全局生效守卫”自动生成边缘路由/绕过模式**抽样证伪核验任务**，防目标注释诱导 S1 掩护后续全库漏报（未经证实守卫不得单独用于 S2 放行）。
2. **S2（分段提示预算 + 防空包 + 例外上报错位）**：
   - 提示包的**非代码固定协议与索引段**保持“稳定前置段（命中提示缓存：角色规则 ~250 + 方法核心 ~450 + 运行简报 ~500 + 守卫基线 ~300 + 输出契约 ~350）+ 动态索引段（单元范围 ~800 + 语言索引 ~1,300）”合计约 **4,000 token** 固定分段预算（省略记 `omitted_counts`/`packet_overflow`，禁止静默截断）；完整提示包总容量按三级优先解析（〔实现细化〕sf-002，`SDR21-026`）：显式 `RunConfig.packet_max_chars`（`16k..216k`，为 `50k token × 4 + 4k token × 4` 上界留足空间）> 窗口公式 `max(16k, (4k + min(50k, RunConfig.context_window_tokens×20%)) × 4)` > 保守默认上限 `16,000 chars`（超限自动拆出并行 `continuation`；`prepare` 估算 `est_hunt_packets` 时先扣除 4,000 固定协议字符）；`packet_continuation_budget_chars` 仅为拆批切分估算预算，不改变单包下发上限。**与 ≥20k 粒度红线的诚实调和（D1-A）**：`窗口×20% < 20k` 的 fail-closed 拒审只作用于**已声明窗口但窗口过小**的宿主；**未声明窗口**（无窗口≠小窗口）不触发该拒审，走保守 `16,000 chars` 包上限——这意味着单包实际代码容量低于 `≥20k token` 单元粒度（约合 80k 字符以上）而会被拆成多张并行续查包，**并非无冲突**：因此当 `context_window_tokens` 与 `packet_max_chars` 同时未声明时，`prepare()` 必须向 `warnings[]` 输出低容量拆分告警，提示显式声明窗口或 `packet_max_chars`。被拒载荷的**修复上下文段**（摘录 ≤4,000 chars + violations ≤20 条×300 chars）以 `<untrusted_derived>` 包裹（含闭合标签转义，见 §3.1 一/2）在包渲染后追加，不占用 4k 固定协议段预算。
   - 单片段超字符上限时**严禁下发不含 `<untrusted_code>` 的空包或虚报 `context_supplied`**，当即挂起并按冻结行宽贪婪拆为并行有界 `continuation`（触发单单元拆批或环保护深度上限〔`RunConfig.packet_continuation_max_depth`〕时诚实记 `packet_overflow`）。
   - 取消强制填报全量阴性 `cleared` 列表（遵守不依赖不可验证自我声明原则）；Worker 回执仅产出强信号处置代码、`records` 记录数组（完整候选、半链 `Frontier`/`SinkProbe`）、强制的 **`cards_cited`**（`hunt`/`verify`/`recon` 必须引用目录卡编号 `<lang>-<nn>` 或 `other:<tag>`，提交时由语义校验器与活跃目录闭合校验防虚构与零引用盲区）与未完例外 **`skipped_ranges`（最多按 continuation 同策略自动续查 1 次，走桶 1）** / **`unexamined_categories`（不派生续任务）**：残余按 **G1 gap 分类学（〔实现细化〕2026-12-09，SDR21-056/SWR21-027）** 处置——**可行动账本=单一谓词 `unmet_context_units`**（〔实现细化〕2026-12-15 RUN-LESSONS D3b：与 `resume --patch-holes` 同源）；**全部事件级计数器降为披露残差**——强信号域声明（**20 词表**：`auth`/`permission`/`token`/`secret`/`credential`/`password`/`crypt`/`verif` + 2026-12-23 追加-only 12 词 `injection`/`deserial`/`overflow`/`traversal`/`race`/`xxe`/`privilege`/`xss`/`csrf`/`redos`/`spoof`/`symlink`，写时标记 `strong_signal`，读时按文本回判兼容 legacy）经 `complete_residual` 回执与首屏显著披露、不再阻断 `complete`；其余跨边界声明降为 **`declared_scope_categories` 非阻断披露**（`G1-2` 检查消息与 `COVERAGE.md` 可见）——库目标该类声明随派发线性增长且永不为零，旧语义使 `complete` 结构性不可达；溢出残余按写时 `disposition` 分类（`queued_followup` 记账不阻断；`uncovered_tail` 为披露残差〔D3b/D2-B：程序侧现已为 `hunter_overflow`/未配对 `sink_probe` 派发深度 1、单类上限 16 的有界自动续查任务（`overflow-followup:*`、`sink-probe:*`，`unit_id` 带 `cont:` 前缀，桶 1 有余量才入队）；触顶或预算耗尽仍保留 `uncovered_tail` 披露残差、不回迁 G1 硬阻断，避免大仓死锁 `incomplete`〕），worker 自报 `disposition` 不作判别依据（仅程序侧记录可信），分类器对 legacy 载荷按 reason 形态保守回判。
3. **S3（批量邻域连线 + Verify 强绑定 + 抗同源复核 + `I×X` 定级）**：
   - **批量连线与确定性去重**：未配对的 `Frontier`/`SinkProbe` 先基于 S0 全局调用邻域聚簇为 ≥20k token 批量连接单元（末尾少量孤立残余直接并入目标 Sink 的 Verify 包，消灭微连接任务）。候选去重按 `sha256(issue_id + "|" + normalized_sink_path + "|" + normalized_sink_symbol + "|" + source_kind)` 归并（不含易变行号，数据结构及必填键写入 `finding.schema.json` `$defs`）并保留全量来源 ID。**自动归并键为“指纹 + `source.path`”**（设计裁决）：同指纹同来源路径自动归并（记 `candidate_deduplicated`，代表候选在 `provenance.candidates` 保留全部来源 ID）；同指纹不同来源路径视为不同攻击路径，双方均保留并各自 Verify，仅记 `dedup_suggested` 缺口供人工确认合并，避免一条路径未经验证即被吞并而漏报。因此不同发现可共享同一指纹摘要，跨 Run 关联只做成员判定，不受影响。
   - **完整输入与双防线 Verify**：强制注入完整待核查结构（候选/发现原文、`open_questions`、守卫分析、半链连接边证据描述；Hunter 自由文本包入 `<untrusted_derived>`）以及**直接由权威 Schema 派生的同一份 `output_contract`**（杜绝任务包契约与入库校验口径不一致，落实"一处定义、同源派生"）。
   - **独立性与软上限**：强制要求 `verify_attempt_id != hunt_attempt_id` 独立上下文闸门，严禁旁路直写 Findings，并对 Verifier 越界阅读深度与高危变体搜索设**由 `RunConfig` 透传的可配置单任务文件数（`verify_max_files`）/阅读跳数软上限，触顶时明确截断并留痕为 `needs_validation` 或分析缺口**。
   - **高危第二意见**：**`High`/`Critical` 的 `confirmed` 发现各派生 1 个第二意见 Verify 任务**（幂等键 `verify:second-opinion:<finding_id>` 保证每条发现至多 1 次，占用桶 3；`budgets.max_second_opinion_per_candidate` 默认 1，设 0 即关闭，此时记 `second_opinion_pending` 缺口且 `G2` 判 `incomplete`）；策略由 `RunConfig.second_opinion_mode` 选择：默认 `heterogeneous`（指示宿主改派异构模型），单模型环境应配置 `reverse_challenge`（先假定已被保护再找绕过铁证）。`in-session` 模式下系统无法检测宿主是否真的换了模型，`heterogeneous` 只是路由指示；`driver` 模式只有单一适配器即同一模型，`heterogeneous` 第二意见除记 `second_opinion_same_driver_model` 缺口显式披露外，提示渲染器自动附加同模型反向挑战引导以抑制同源确认偏误；第二意见与原裁决一致记 `corroborated`，冲突则降级为 `needs_validation` 并保留双方意见（`conflict_demoted`）；`reverse_challenge` 策略下第二意见 Worker 不改判而返回反向挑战论证（`reverse_challenge_reason`）：Verifier 将其记为 `resolution = reverse_challenge_reviewed`（`perspective = single_model_reverse_challenge`，附 `counter_hypothesis` 论证原文），原裁决与证据等级维持不变、反方论证随发现留存供人工复核，`G2` 将该 resolution 视为第二意见已完成。**E3 棘轮语义（有意设计）**：`E3` 发现遇 `conflict_demoted` 按统一收口降级为 `needs_validation(E1)`——动态实证不得被（`driver` 模式下实为同模型的）第二意见一次性抹除后无痕自动恢复；`prove/<id>.json` 与发现历史不删除，恢复须重新走完 `E1→E2`（新独立 verify）→`E2→E3`（重跑 S4 prove）证据链，或经 `finalize --adjudicate` 外部事实复核升至 `E2`。
   - **裁决 × 证据等级封闭转移矩阵（`finding.schema.json` 强制校验）**：
     - 合法终局组合：`confirmed → {E2, E3}`（须含强锚点且 `steps >= 2` 才可升 `E2`）；`needs_validation → {E1}`（必附封闭枚举 `blockers` 与 `validation_plan`）；`rejected → {E1, E2}`（**强制要求可核验反证锚点**；`E2` 须反证过强锚点判据，永不 `E3`）；`unverified → {E1}`（队列未能执行，**绝不伪装成安全**）。
     - **严格单调转移**：初始一律 `E1`；满足强锚点（路径+行+符号词元真实存在）与逐跳证据（至少两跳或对应支撑锚点）才升 `E2`；仅经 OS 沙箱 S4 动态复现记录（`prove/<id>.json`）才升 `E3`；因因子理由缺失降级时经唯一收口统一回落 `E1`（不存在 `E3` 直降路径），校验器拦截一切非法跨级或组合（如 `rejected+E3`、无 S4 宣称 `E3`）。
   - **`I × X` 定级映射与 `E1` 增量补全**：严格按已证实影响 `I(1..4)` × 可利用性 `X(1..4)` 计算严重度与紧迫度（`P0`: Critical 或 High+X=4；`P1`: 其余 High 或 Medium+X=4；`P2`: 其余 Medium 或 Low+X≥3；`P3`: 其余 Low/Info；`needs_validation` 与 `unverified` 等非终局/待验证项仅算验证优先级 `V1..V3`）；支持受约束调整严重度 ±1 档并记录操作者与理由后重算最终紧迫度；`finalize --adjudicate` 允许补充外部阻断事实在不碰快照与 Hunt 下把 `E1` 复核升级。

| 影响 `I` \ 可利用性 `X` | **4**（未认证远程默认配置） | **3**（低权认证/常见非默认） | **2**（邻接/交互/竞态/高权） | **1**（仅本地或特权） |
|---|---|---|---|---|
| **4**（RCE / 整体失陷 / 大规模泄漏） | Critical (`P0`) | High (`P1`) | High (`P1`) | Medium (`P2`) |
| **3**（认证绕过 / 越权读写 / 远程 DoS） | High (`P0`) | High (`P1`) | Medium (`P2`) | Low (`P3`) |
| **2**（有限越界） | Medium (`P1`) | Medium (`P2`) | Low (`P3`) | Low (`P3`) |
| **1**（轻微信息暴露） | Low (`P2`) | Low (`P2`) | Low (`P3`) | Info (`P3`) |

4. **可选 `S4` 动态复现（`E3` 唯一生产者）**：默认关闭，仅经 `run --enable-s4`（或 `prepare --enable-s4` / `RunConfig.enable_s4` 预授权）在 Run 未处于 `paused`/`corrupt` 等中断态时开启并从桶 3 支取额度，对选定高危 `confirmed` 项做最小化复现；CLI 未显式授权（fail-closed）或执行前未同时满足四项 OS 沙箱条件（**无外部网络、目标只读、仅可写指定临时目录、CPU/内存/时长硬上限**，缺任一条件即拒绝执行并维持静态等级）。由系统自身拉起目标命令时，先经同一沙箱包装前缀（`wrapper`）、环境、工作目录与 rlimit 拉起自探针子进程，**在 OS 层实测**四项条件（网卡仅 `lo`、目标根不可写、临时目录可写、生效 rlimit 不高于申请值），并将探针证据记录到 `prove/<id>.json`（`os_probe`）；实测与声明不符或探针无法运行即拒绝；嵌入方注入的执行器由嵌入方自证。成功后落盘 `prove/<id>.json` 并在 `provenance` 绑定 `Prove` 任务。

---

### 3.4 状态持久化、三桶预算、覆盖模型与门禁（S5 → S6）

#### 一、 Run 全生命周期状态机

```mermaid
stateDiagram-v2
    [*] --> preparing
    preparing --> ready: "S0 校验通过且 G0 合格"
    preparing --> prepare_failed: "三根/快照/一致性校验失败"
    ready --> active: "启动 driver 或 in-session 领取"
    ready --> corrupt: "就绪期共享快照遭篡改"
    active --> paused: "用户暂停 / 熔断暂停 / 引擎切换"
    paused --> paused: "重复暂停 / 熔断再暂停（幂等，记录新原因）"
    paused --> active: "integrity check 通过后 resume"
    active --> finalizing: "队列清空 / 预算触顶 / 中止收敛"
    paused --> finalizing: "提前结案出不完整报告"
    ready --> finalizing: "零派发直接结案 (G1 必判 incomplete)"
    finalizing --> complete: "G1-G4 全通过且原子发布"
    finalizing --> incomplete: "存在未覆盖/未验证/分析缺口"
    finalizing --> finalizing: "G3/G4 门禁失败搁置后修复卷宗内容重入 finalize（幂等，generation 不推进）"
    finalizing --> corrupt: "卷宗工件校验或 DB 投影损坏"
    active --> corrupt: "共享快照遭篡改"
    paused --> corrupt: "暂停期共享快照遭篡改（resume 完整性核验发现）"
    corrupt --> salvaging: "resume --salvage (仅事件账本可完好读取时)"
    salvaging --> incomplete: "重放重建投影且散列复核通过 (必标 salvaged_from_corrupt)"
    salvaging --> corrupt: "核心只追加事件页损坏，不可恢复"
    salvaging --> salvaging: "salvage 中途中断后 `resume --salvage` 幂等续跑"
    complete --> adjudicating: "finalize --adjudicate (仅 E1 补全)"
    incomplete --> adjudicating: "finalize --adjudicate (仅 E1 补全)"
    incomplete --> active: "resume --patch-holes 补洞入队后 run 续跑（incomplete 唯一消费路径；裸 resume 仍拒）"
    adjudicating --> finalizing: "增量复核完成"
```

> 图中除 `[*] → preparing` 入口外的 24 条转移边与 11 个状态即 `registry/events.json` 的 `state_transitions` / `allowed_states`，由 `tests/contracts/test_design_doc_consistency.py` 逐边比对。 **RUN-LESSONS 4run 运维与准备期增补（2026-12-22，回写对齐 SWD §4.1/§4.6）**：① `prepare` 写入 `.prepare_in_progress` 原子墓碑标记（发布 `ready` 后移除），重入时自动清理未发布尸体而保守拒绝 `ready` 尸体；② `prepare` 回执投影 `est_verify_demand = ⌈est_hunt_packets × 4.4⌉` 与 `est_escalate_demand = max(4, ⌈est_hunt_packets × 0.5⌉)` 并在种子不足时告警；③ `resume --patch-holes` 入队数超桶 1 余量时回执附 `budget_gap`（`short_by` 与建议 `--top-up`）；④ `status` 回执附 `provisional_findings`（未评级裁决计数，明示 P0–P3 仅在 `finalize` 计算）；⑤ 并发探测在获胜档位执行持续负载浸泡（默认 2 轮、`soak_rounds` 可调），限频即降档 `⌈ceiling/2⌉` 并披露 `stop_reason="sustained_rate_limited"`；⑥ `driver` 收敛回执附 `failure_reasons` 会话直方图，停机且队列仅余背压节流 Hunt 时判 `hunt_throttled_verify_starved` 并在非 `queue_drained` 停机披露 `blocked_on`。若 `prepare` 在迁移至 `ready` 前意外中断滞留 `preparing`，该半成品目录不具备续跑资格（须清理后使用新 `<run-dir>` 重新准备）。`salvaging` 在核心事件页完好时按事件流重建 `runs`、`guards`、`half_chains`、`connections`、`analysis_gaps`、`gate_results`、`findings`、`tasks`、`attempts` 及 `budget_dimensions` 投影（含 S4 授权与背压标记）。`coverage_intervals` 为 submit 事务内直写投影（非事件源：`attempt_submitted` 载荷不携带区间），`salvage_run` 不重建也不清除该表——已提交区间随库物理保留；**salvage 后由服务层从磁盘回执（`tasks/<id>/result.json` 的 `coverage[]`）按 submit 同口径再水化**〔2026-12-15 外评五：若损坏恰好伤及区间行而事件页通过 quick_check，纯重放恢复会以空/缺区间误判全盘 unmet——insert-only、按 (attempt_id, dimension, path, start, end) 去重、畸形回执显式计数，`resume --salvage` 回执携带 `coverage_intervals_rehydrated`〕；事件重放一致性断言仅覆盖事件源投影。salvage 进程若在重建中途崩溃，Run 停留 `salvaging`，再次 `resume --salvage` 经 `salvaging → salvaging` 幂等自环重新进入重放（重建逐表 `DELETE` 后重放，天然可重入）。**`finalize --adjudicate` 先校验后迁移**：复核载荷校验不通过时直接拒绝，Run 停留在原终态（`complete`/`incomplete`），不进入 `adjudicating`；若进程在 `adjudicating` 中途崩溃，执行一次不带 `--adjudicate` 的 `finalize` 即沿 `adjudicating → finalizing` 重新收敛并发布新一代报告。复核期间发现完整性漂移则经 `finalizing → corrupt` 落终态。**G3/G4 门禁失败**时暂存卷宗被丢弃、上一完好代保持不动，Run 搁置在 `finalizing`；修复卷宗内容（如 B1 层密钥字面量遮蔽缺陷）后重新执行 `finalize` 经 `finalizing → finalizing` 幂等重入（不推进 generation 编号），杜绝门禁失败把 Run 永久困死在无出边状态的死角。

#### 二、 数据读写流向与原子持久化不变量
1. **单事务提交与幂等冲突红线**：
   - 入队侧以 `task_key` 为幂等键：同键同载荷返回原任务，**同键不同载荷报冲突拒入**（禁止静默覆盖既有任务定义）；
   - 提交侧将 `submit` 写入任务 `done`、登记 `coverage_intervals`、引用工件元数据及派生 Verify/连接任务入队**全部封装在同一 SQLite `BEGIN IMMEDIATE` 事务内**（服务端按统一 JSON 规范重算 SHA-256 核验），彻底消除状态撕裂；**同一 `attempt_id` 同摘要重放幂等返回原回执，同 `attempt_id` 不同摘要提交直接拒收并保留原投影**（冲突样本记入 `validation.json` / `attempt_failed` 告警，不新增事件枚举）。
2. **文件先写后引与多代幂等覆盖**：报告与卷宗文件先写临时文件、`fsync` 后同一文件系统内原子 `rename` 到位；`artifacts` 表先幂等替换清理同 `relative_path` 旧行再带单调递增 `report_generation_id` 入库，崩溃重跑 `finalize` 绝不留双代混合残骸。
3. **`<run-dir>/` 卷宗目录布局（三档分离）**：
```text
<run-dir>/
  run.json                         # [层 A] prepare 冻结的不可变初始化快照（snapshot_id、保真度矩阵、双分母、策略、能力；实时状态与 revision 见 events.db）
  config.json                      # [层 A] prepare 固化的 RunConfig 副本（verify_max_files/verify_max_hops/second_opinion_mode/framework_packs 等）
  events.db                        # [层 A] SQLite WAL（16 类 append-only 事件 + 视图）
  lock & control/                  # [层 A] long/short 互斥锁 + pause/--top-up 收件箱
  snapshot/                        # [层 A] COW 或非特权只读硬链接隔离源码冻结副本
  inventory/ & plan/ & recon/      # [层 A] 清点统计、三桶计划、目标类型与守卫基线
  tasks/<task-id>/                 # [层 A] packet.json、result.json、validation.json、usage.json、attempts/<attempt_id>/claim.json
  candidates/ & findings/ & prove/ # [层 A] 去重候选、chain-export.json、逐条验证历史、可选 S4 证明
  report/                          # [层 B1 · 凭据字面值脱敏] REPORT.md、SECURITY-ISSUES.md（末尾含同根因聚类附加节〔RUN-LESSONS D1〕：按汇点精确恒等纯派生只读视图，confirmed 专属、单例不入组、成员链不合并）、findings.json、NEEDS-VALIDATION.md、COVERAGE.md/coverage.csv、AUDIT-TRAIL.md、COST.md、lessons.md
                                 # lessons.md 由 finalize 自动派生：模板注入运行元信息表、SelfReview 自审结论、遥测摘要（total_tokens、cards_cited 引用率）与基于 events.db 的 AUTO-xx 运行诊断行（attempt_failed 计数、expired/superseded 租约、analysis_gaps 分布、cards_cited 零引用告警等，逐行带证据与修复方向）；跨分区合并输出 FINAL-LESSONS.md 同机制
  skill-review/SKILL-REVIEW.md     # [层 B1 · 本地诊断体检]
  skill-review/portable.json       # [层 B2 · 匿名可移植导出] 始终生成，外传默认锁闭
```
4. **版本兼容与禁止隐式迁移**：`run.json` 固化记录 `schema_version`、`skill_version` 与 `knowledge_version`〔`knowledge_version` 由知识库内容散列派生的稳定短哈希 `2.1-<7hex>`——知识树任何变更即改变记录值，卷宗据此锚定实际使用的知识基线；家族校验仍取 major `2`〕；读取不受支持的旧格式或未来版本 Run 时直接报错拒绝，**严禁对活跃或未完成 Run 执行静默自动迁移**。

#### 三、 三桶隔离预算与动态背压
1. **配额隔离**：由于多数宿主暂不能强制可靠单次 token 硬件限额与细粒度子调用上限（仅作事后审计维度软预算），系统将唯一可跨宿主硬执行的 `tasks` 维度划为互不挪用的三桶（辅以可观测 token 软告警）：桶 1（计划配额，含可配置的 `continuation` 折算倍率〔`RunConfig.continuation_cost_multiplier`〕，单单元有拆批封顶〔`RunConfig.max_continuation_per_unit`〕；**默认桶 1 配额按扇出估算包数（`est_hunt_packets`，按冻结行宽与包预算贪心估算）+ `S1 recon` 预估续查数 + 安全余量计算——大文件目标不按单元数低估扇出，避免 `recon` 拆批或单包切分导致整库扫描半途停机**〔实现细化 sf-002〕）、桶 2（Verify 专享保留底座——**Hunt 绝对禁占**）、桶 3（高危第二意见 + 可选 S4 机动池；默认配额 `max(4, ⌈0.2 × 派发单元数⌉, ⌈0.1 × est_hunt_packets⌉)`〔2026-12-13 RUN-LESSONS M3：第二意见扇出按发现数放大，仅按单元数取底会在中后期反复触底、被迫多次手工加额清尾〕，未显式配置 `budgets.bucket_3_escalate` 且种子恰落下限 4 时 `prepare` 回执 `warnings[]` 点名 `resume --top-up bucket_3_escalate` 补救——显式配置视为操作者决策、不告警；可由 `budgets.bucket_3_escalate` 覆盖；每条发现至多 1 个第二意见任务，由幂等键与 `max_second_opinion_per_candidate` 共同强制；S4 默认关闭，仅 `run --enable-s4` 或 `prepare --enable-s4` / `RunConfig.enable_s4` 显式授权〔账本以 `budget_adjusted`（`operation=authorize_s4`）记录〕后对选定高危 `confirmed/E2` 发现执行，在桶 3 总额内另受账本强制的 S4 子额度 `s4_consumed ≤ s4_limit` 约束）；**当 Hunt 触及桶 1 限额时，调度器不得全局停机：Hunt 停发，自动继续派发桶 2 保留底座中的 Verify 任务，直至验证队清空或保留耗尽**；`--adjudicate` 由操作者另行授权增量额度（默认等于待复核条目数，不回扣已结清的三桶预算）。
2. **加额与防反哺红线**：通过 `resume --top-up bucket=N` 对桶 1 加额时按当前校准候选密度同步等比保留桶 2 Verify 配额；**严禁将桶 2 闲置残余回流给桶 1（Hunt）**（防止清尾 Hunt 产出无额度验证的假说），终局残余仅允许留存或显式让渡给桶 3（操作者经 `resume --cede-verify N` 显式触发 `BudgetLedger.cede_bucket2_to_bucket3` 原子让渡：仅当无桶 1/桶 2 待办、在领或失败任务时允许，记一对 `budget_adjusted`〔桶 2 −N、桶 3 +N〕；无任何命令自动让渡，残余默认留存）。
3. **动态候选率背压**：首批任务完成立即校准候选密度；当高密度威胁桶 2 时主动触发背压节流（记 `budget_adjusted` 并暂停/放缓低优先级 Hunt 派发），优先兑现高危 Verify 闭环；当排队 Verify 积压回落至安全水位以下时自动执行 `refresh_backpressure` 解除 Hunt 节流，避免队列饿死。

#### 四、 严格分层覆盖模型与无盲区门禁（G0–G4）
- **五层覆盖语义（由单一纯函数去重计算区间并集）**：`inventoried`（分母，区分全快照与计划范围）→ `signal_scanned` → `context_supplied`（**条件可信核心覆盖**：按甜点区下发并扣除 `unexamined_categories`/`skipped_ranges`）→ `observed_read`（辅助宿主日志，缺即 `unknown`）→ `verified_anchor`（最高语义确认覆盖）。
- **洞信号与台账分离**：`finalize` 终态值携带 `coverage_holes` 洞清单（`uncovered_tail` 溢出、未消化 `skipped_ranges`、隔离/丢失任务对应的真实未覆盖段），与 `analysis_gaps` 台账记录（`coverage_gap` 等）分列披露；`COVERAGE.md` 渲染维度语义图例（区间并集口径 "union of lines, not sums"）并把洞清单前置于台账明细。
- **五道机械门禁（G0～G4）**：
  - **`G0`**：三根隔离、快照（含共享散列/索引）完备、每条排除存在显式规则与原因、计划覆盖模式（`RunConfig.coverage_strategy`：`exhaustive` 或显式 `tiered`）及 `plan_scoped_total` 与三桶预算自洽。
  - **`G1`**：以 `plan_scoped_total` 为基数对账每个**原始计划单元**终态与覆盖（严格剔除 `cont:` 子批对单元分母的计数虚增；原始计划单元指 `T1～T3` 深读/分诊单元，`tiered` 模式的 `T4` 仅清点并入覆盖分母单列、不入 `G1` 对账——否则按字面 tiered Run 必然阻断）；**可行动账本=单一谓词 `unmet_context_units`**（与 `resume --patch-holes` 同源计算，非空即有在跑消费者、阻断 `complete`）；**事件级计数器降为披露残差**〔2026-12-15 RUN-LESSONS D3b，三真实 run 证据：收敛 run 在无消费者的计数器上永久 incomplete〕——未消化 `skipped_ranges` 声明、**强信号域 `unexamined_categories`**（词表命中，F9 补偿控制改为首屏/回执显著披露）、**`uncovered_tail` 溢出**（含 worker 自报不可信、仅程序侧 disposition 可信的 F8 约束；D2-B 已补深度 1、单类上限 16 的有界自动续查，触顶/耗尽仍按披露残差不阻断 `complete`）不再阻断；普通跨边界 `unexamined_categories` 与 `queued_followup` 溢出维持非阻断披露（`declared_scope_categories` / 记账计数进检查消息）；`G1-1` 增活条件〔D3b〕——队列全排空（pending/in-flight=0）后未完成单元的缺口已在 unmet 账本记账，按 **residual-pass** 处理（消息点名），队列未排空仍 fail；`complete` 且残差非零时 finalize 回执携带 `complete_residual`（与 G1-2 pass 消息同数）、报告首屏以 **complete（含残差披露）** 结论呈现——结构性残差永不静默。
  - **`G2`**：Verify Task 级守恒（`total_verify_tasks == verified_done + quarantined + unverified_on_halt`，`complete` 强制要求 `unverified_on_halt == 0` 且在途活跃 `in_flight == 0`；提前停机 `incomplete` 时允许 `unverified_on_halt > 0` 并附明原因）；`confirmed` 均满足独立上下文、合法 `E2`/`E3`、`E2` 语义强锚点（文件/行存在且含声称符号词元）、确定性指纹及定级公式自洽；**高危发现按档位完成第二意见裁决**；**`budget_exhausted` 终态缺口按活条件判定**〔2026-12-13 RUN-LESSONS D3a〕——仅当"存在排队工作 ∧ 该工作唯一供资桶余额为零"才构成 `incomplete` 理由；历史 `budget_exhausted` 事件只留 `analysis_gaps` 台账（收件箱 `--top-up` 加额续跑是设计内补救路径），不单独强制终态 `incomplete`。
  - **`G3`**：`report/*` 与 `events.db` 同代同 revision 精确对账；`salvaging` 恢复必标 `salvaged_from_corrupt` 且禁止判 `complete`。
  - **`G4`**：`skill-review/` 完整产出且缺失指标按 `null` 注明原因；层 B1 交付校验无明文密钥字面值残留（允许合法保留目标路径与符号名）；层 B2 `portable.json` 始终完整落盘且通过零私有名、零自由文本与默认外传锁定校验。

#### 五、 S5/S6 机械报告编排与精准词元自审
1. **机械派生与固定版式（S5）**：模型全程不撰写收尾文档，所有交付产物由确定性程序从账本机械渲染（自然语言描述跟随操作者指定语言〔`RunConfig.report_language`〕，JSON 键与枚举固定英文），并**严格按两阶段原子发布顺序执行：先评 `G1`/`G2` 定目标终态 → 按目标终态暂存渲染全部交付物（含层 A `candidates/chain-export.json` 跨运行链导出、全套层 B1 交付与始终落盘的层 B2 `portable.json`）→ 再评 `G3`/`G4` → 全通过方在**单个账本事务**内登记完整 `artifacts` 清单、推进 `report_generation_id` 并提交终态**——事务（而非任何文件替换）是唯一提交点；暂存字节先完整写入并 `fsync` 不可变代次目录 `report/generations/<gen>/`，提交后尽力镜像到固定遗留路径（`report/REPORT.md` 等）；读者（`report`/`read_artifact`/导出）按账本代次优先解析 `report/generations/<gen>/`，遗留路径仅作兼容回退，因此发布中途故障下并发读者只见完整旧代或完整新代，失败仅遗留不可见暂存目录（任一校验失败即中止且不损既有完好代次）：
   - `REPORT.md` 第一屏固定呈现终态结论、语言解析保真度声明、双口径覆盖率声明与按紧迫度降序排列的发现总表；逐路径细节一律分流至 `coverage.csv`；REPORT.md 第一屏固定呈现真实终态缺口清单（`coverage_holes`，与历史台账 `coverage_gaps` 记账分列、空清单显式呈现）〔2026-12-12 外审：洞清单合并 `unmet_context` 区间差集条目——事件清单对该缺口类型不视〕；主报告设总体积预算（默认 512 KiB）且为硬上限，首屏统计与优先条目永不外移，超出预算的发现卡片整卡移入 `report/details/<fid>.md`、主报告只留一行指针，单条调用链超内联上限时亦单独外移；仍超限时发现总表迭代分页至 `report/details/findings-table.md` 并留指针（至多保留首行，最小文档仍超限则显式披露超出字节数）——分页每轮由冻结的首屏/表头/尾段区域重新组合整份文档，禁止原地复用陈旧下标〔2026-12-12 外审 P0 修订：原地改写同一列表使第二轮起切片位移、吞掉卡片正文〕，验收要求每条发现都保留完整正文或有效附件指针而非仅总字节数达标；
   - 单条发现采用固定卡片结构（编号与紧迫度 → 裁决/证据等级/定级因子 → `Source → Sink` 有序调用链 → 守卫分析 → 利用前提 → 修复建议 → 来源溯源〔列出 `provenance` 中的 Hunt/Verify/Prove 任务与尝试 ID，缺省标“未记录”〕），作为黄金测试逐字回归基线；硬编码凭据类发现在层 B1 忠实保留代码位置与结构标记，仅字面值经脱敏器遮蔽。
2. **自审度量与精准词元滤波（S6）**：
   - `SKILL-REVIEW.md` 统计协议开销比、**分保真度检出与确认率**、卡片复用/零产出统计、驳回分布、**重试/隔离损失**与**派生自由文本注入模式告警**（`<untrusted_derived>` 防线的运行时体检项）；外部遥测缺失项一律记 **`null`** 并注原因（严禁填 `0`，核心汇总函数禁止静默丢弃设计指标）；
   - `portable.json` 脱敏放弃整段抹除策略，采用**高基数/复合私有标识符词元精确边界匹配 + 通用工程安全词汇白名单（保留 `auth`/`token`/`sql`/`upload` 等通用词） + 通用路径/URL/Email/Hash 正则遮蔽**，兼顾防泄漏与跨仓分析诊断价值。

---

## 4. 系统瓶颈、扩展性与风险应对（Bottlenecks, Scaling & Risk Mitigation）

> **本节核心结论**：本系统的核心瓶颈不在 CPU 算力，而在于**大模型的固定调用税、长上下文注意力衰减、候选率爆炸对 Verify 的预算挤压，以及单机 SQLite 锁竞争**；扩展手段围绕“分层合批”与“同源快照分区链接”展开。

### 4.1 关键性能瓶颈与应对设计

| 瓶颈环节 | 量级边界与瓶颈本质 | 本版设计的结构性解法 |
|---|---|---|
| **无头 CLI 固定开销税** | 单次 CLI 拉起固定输入耗 3.2k～11.7k token；微任务会瞬间吞噬总预算 | 强制 **≥20k** 任务粒度：小文件就近合包、`T3` 合批分诊、连接簇批处理或并入 Verify，限死每单次调用性价比底线 |
| **长窗口注意力衰减** | 当单元高达 10 万+ token 时，模型漏看与敷衍填表率陡升 | 将单元上限硬压在 **`min(窗口×20%, 50k)`**（目标 25k～40k；`窗口×20% < 20k` 的小窗口宿主 fail-closed 拒审），并用例外申报 + `G1` 硬拦截替代无效自我声明 |
| **超长行/大文件切片爆炸** | 压缩脚本或单行超长文本按纯行数切分后会反复触顶溢出并截断尾部 | 字符容量对齐的贪婪批 `continuation` + 并行平铺 + 单单元拆批封顶（防无限裂变失控） |
| **高候选密度引发验证饥饿** | 安全密集模块触发超预期候选，普通排队会让 Verify 预算先期枯竭 | 桶 2 物理隔离绝不挪用 + 首批校准后对低优 Hunt 实施背压降速 + `--top-up` 按比例联动追加 |
| **SQLite 并发写竞争** | 多进程交错写易锁库；长跑意外强杀易留陈锁或坏投影 | `driver` 单写者集中入库；`in-session` 采用短锁有界退避 + `BEGIN IMMEDIATE`；`run` 遇陈锁按 PID 活性自动回收，非损伤性视图坏可 `salvaging` 重放 |

### 4.2 可扩展性策略（Scaling Strategy）

1. **仓库规模纵向/横向扩展（S → M → L → 500 万行+ XL）**：
   - S/M 规模（50 万行以下）默认直接单 Run `exhaustive` 或 `tiered`；L 级启用 `tiered` + `T3` 合批分诊即可在一次 Run 内维持完整跨模块邻域索引。
   - **XL 级（500 万行以上）**：优先单 Run `tiered` 保持全局连线；必须切分运维窗口时，通过 `prepare --snapshot-from` 一次冻结全仓快照供各组件分区 Run 零重采共享（COW 挂载），并用 `--link-prior-run` 按**同一 `snapshot_id`（即全局根哈希一致）**校验并摄取前序导出 `chain-export.json` 接续跨组件数据流；**由跨运行衔接边支撑的发现初始为 `E1`，必须经本 Run verifier 独立确认后才可升至 `E2`**（与 `finalize --adjudicate` 同一"受控外部事实"哲学），分区覆盖按组件以 `snapshot_total`/`plan_scoped_total` 双分母分列。
2. **语言与技术栈生态扩展**：保持 16 语言内核精简，新框架规则按独立可选扩展包接入；解析能力通过 `registry/probes.json` 接入更多只读本地工具逐步把语言从 `heuristic_regex` 推高到 `tool_assisted`/`ast_exact`。
3. **规范与知识演进纪律（防旁路补丁与目标污染）**：禁止以追加勘误补丁的方式并存冲突设计——机制变更必须直接收敛修订本规范与权威 Schema 并清理过期条目；真实审计暴露的 Skill 缺陷先归档至本地 `report/lessons.md`，抽离为跨仓通用规则并经**纯虚构合成夹具**回归与泄漏词清零检查后方可进入公共载荷。

### 4.3 风险评估矩阵与五层发布验证门槛

#### 一、 核心风险与缓解预案

| 风险类别 | 具体风险场景 | 可能性 | 影响 | 缓解与兜底机制 | 早期信号（在哪看） | 责任方 |
|---|---|---|---|---|---|---|
| **漏报（假阴性）** | 单元内漏看、守卫基线过宽或断链未连上，真实漏洞未出现在报告中 | 高 | 高 | 五层覆盖 + `G1` 拦截未消化例外；半链批量连线；分保真度发布真实检出率 | `COVERAGE.md` 中 `context_supplied` 占比、`analysis_gap` 计数、`heuristic_regex` 语言占比 | 维护者（知识库/评测） |
| **同源推理误判** | `hunter` 与 `verifier` 使用同款大模型产生系统性一致错判并获 `E2` | 中 | 高 | 强制独立尝试 + 强锚点符号词元核验 + 高危第二意见（异构为路由指示，单模型配 `reverse_challenge`） | `findings.json` 中 `second_opinion.resolution = conflict_demoted` 的比例 | 维护者 + 操作者（选择异构宿主） |
| **S1 基线误导放行** | 恶意注释或默认配置诱导 S1 产出过宽的全局守卫基线 | 中 | 高 | S1 全局守卫强制挂钩抽样证伪任务；未经证实守卫不得单独用于 S2 放行 | 守卫证伪任务的否决数 | 维护者 |
| **宿主参数/日志不稳** | CLI 升级破坏参数契约，或目标模型未提供工具调用日志/用量 | 高 | 中 | `doctor` 能力变更即失效拦截；所有未知维度标 `unknown`/`null`，剥离 `x-*` 保格式纯净 | `doctor` 能力项回落 `unknown`；`usage_task_coverage_ratio` 下降 | 维护者（每次 CLI 升级重测） |
| **计费与限流** | 宿主限流、配额耗尽或单价变化使 Run 中断或成本超预期 | 高 | 中 | 分钟级限流退避 + 连续失败熔断置 `paused`（不丢任务）；`tasks` 三桶硬预算 + token 软告警；`resume` 续跑 | `COST.md` 的 `total_tokens`、重试/隔离损失；熔断 `paused` 原因 | 操作者 |
| **二段提示注入 & 探测越权** | 目标仓恶意字符串经 Hunter 注入 Verify；`javac`/`go list`/`ctags` 加载仓内恶意插件 | 中 | 高 | `<untrusted_derived>` 定界隔离；`probes.json` 强制禁插件/离线/无配置参数档 | 金丝雀对抗夹具回归失败 | 维护者 |
| **盘满/意外强杀损坏** | 运行目录损坏导致 `corrupt` 丢失全跑成果，或共享硬链接被特权进程穿透 | 低 | 高 | `resume --salvage` 凭事件账本重建（降级标注）；非 COW 特权环境禁止硬链接并复核根哈希 | Run 状态 `corrupt`、根哈希复核失败 | 操作者 |

#### 二、 五层独立验证架构与发布红线

所有宣称的能力必须通过以下五层验证后才可从 `unknown` 转正发布（严禁以文档叙述或纯 mock 替代真实宿主证据）：

1. **确定性单测与契约交叉测试**：覆盖流式清点、三档索引行并集、sub-20k 合包、指纹计算、`I×X` 定级矩阵穷举、三桶竞争与黄金报告；**所有 Schema 必须有真实生产者与校验器全覆盖，消灭不运行校验的死契约**；CI 对未登记事件/Schema/探测安全档以及非法 `E1/E2/E3` 转移（如 `rejected+E3`、无 S4 写 `E3`）、旧 `generation` 提交与重复幂等键**一票否决**（`registry/` 清单闭环）。
2. **故障注入与并发恢复测试**：覆写事务前后/重命名前后崩溃、超长行溢出、**畸形 JSON 输出**、限流静默退出、双 `run`/`resume` 排他拒启（及长锁存在时 `finalize` 拒启）、`control/` 收件箱单 tick 消费、特权/非特权共享快照侧写拦截、`salvaging` 重建与 salvage 中途崩溃后的 `salvaging → salvaging` 续跑、**driver 进程死亡后的孤儿回收与重派**（`run` 重启/`resume`/`pause --reclaim` 三路径）。
3. **安全对抗诱捕测试**：路径穿越、符号链接逃逸、`Prompt Injection` 与 `<untrusted_derived>` 二段注入、**探测工具诱导对抗夹具（恶意 `.ctags.d/*.ctags` 下行为与无配置基线一致；恶意 `META-INF/services` processor 不产生金丝雀文件；依赖未缓存离线 `go list` 干净降级且无网络拨号；探测前后目标树散列/`mtime` 不变且临时目录外写被拒）**，以及**已知秘密样本的层 B1/B2 脱敏防线验证**。
4. **合成 160 格与隔离真实留出评测**：验证正例命中 ∧ 反例零误报 ∧ 无过拟合，并**按索引保真度（`ast_exact`/`tool_assisted`/`heuristic_regex`）分层发布真实检出率、误报率、待验证占比与实际消费成本**。
5. **双 CLI 真实端到端矩阵**：实测已声明支持的 Claude Code / Codex 版本、`driver` 与 `in-session`、认证与用量遥测；任一关键能力未知则明示不支持或阻断对应承诺。

### 4.4 机制落地清单与已知残余（诚实披露）

下表列出设计中“看起来有、但当前强度弱于字面”的机制，避免读者高估保证强度；变更任一行须同步修订本表与对应 SDR/SWR。

| 机制 | 当前实际行为 | 残余 / 未覆盖 |
|---|---|---|
| 运行前安全确认（§1.5/1、§3.1 二） | `prepare` 按保守默认能力卡判定，任一维非 `enforced` 即要求 `safety_acceptance.user_approved` | **设计裁决：探针不可豁免确认**。`doctor --probe` 的隔离反例探针是单向的——观测到越界时说明无法完全隔离（只能保守判为 `mitigated` 或 `unknown`，而非 `enforced`），无法区分沙箱拒绝与模型未遵从，永远产出不了 `enforced`，故读取探针结果也不可能豁免确认；豁免需对宿主执行上下文做正向实测（同 S4 沙箱包装自探针），列为后续扩展 |
| 第二意见（§3.3 三/3） | `High`/`Critical` 的 `confirmed` 发现各 1 个第二意见任务，策略为 `heterogeneous`（默认）或 `reverse_challenge`，结论为 `corroborated` / `conflict_demoted` / `reverse_challenge_reviewed`（裁决不变 + 反方论证留存） | `max_second_opinion_per_candidate`（默认 1，0 即关闭并记 `second_opinion_pending`、`G2` 判 `incomplete`）与幂等键共同强制“至多 1 次”；`driver` 模式下 `heterogeneous` 实为同模型，记 `second_opinion_same_driver_model` 缺口披露；**残余**：`in-session` 模式下系统无法检测宿主是否真换了模型；driver 亦未自动为第二意见任务逐任务指定异构 `--model`——逐任务换模型依赖宿主多模型可用性与计费行为，未经真实双模型环境验证（属 L5 残余），缓解依赖 `reverse_challenge` 与操作者选择异构宿主 |
| S4 额度（§3.4 三/1） | 由 `--enable-s4` 开关门控（账本以 `budget_adjusted`（`operation=authorize_s4`）记录），Prove 任务计入桶 3，并经 `reserve_s4`/`settle_s4` 强制 `s4_consumed ≤ s4_limit` 子额度 | 无 |
| 桶 2 → 桶 3 让渡（§3.4 三/2） | 操作者经 `resume --cede-verify N` 显式触发 `BudgetLedger.cede_bucket2_to_bucket3`，仅在无桶 1/桶 2 待办、在领或失败任务时允许，原子记一对 `budget_adjusted`（桶 2 −N、桶 3 +N） | 无自动让渡，终局残余默认留存（设计选择） |
| S4 沙箱四条件（§3.3 三、§3.4 三/1） | 系统自身拉起目标命令时，经同一 `wrapper` 前缀拉起自探针子进程，在 OS 层实测网卡仅 `lo`、目标根不可写、临时目录可写、rlimit 不高于申请值，不符即拒绝且目标不执行；`prove/<id>.json` 记 `os_probe.mode=measured` | 嵌入方注入执行器路径为嵌入方自证（`os_probe.mode=executor_attested`）；实测正向路径需宿主支持用户/网络命名空间（如 `bwrap`）；CLI 不下发 S4 沙箱配置，CLI 下 S4 恒 fail-closed（`s4_sandbox_unavailable`） |
| `claim_token`（§3.2 二） | 绑定 `claim.json` 与账本摘要；迟到提交由 attempt 状态/`generation`/租约拒收 | 不是身份鉴权因子；同 UID 子 Agent 可互读凭证（`doctor` 以 `mcp_os_sandbox` 披露） |
| ≥20k 粒度下限（§3.3 一/3） | Hunt 合包、`T3` 分诊包按下限合并并做尾包重平衡；连接簇按下限聚簇，尾部残余并入 Sink Verify 附件 | 计划范围本身不足 20k 时保留低于下限的单元并在 `risk_factors` 留痕 |
| 双 CLI 真实端到端（§4.3 二/5） | Claude Code 2.1.332（端到端）/2.1.337（usage 字段）真实宿主端到端通过（非 root 账户；root 下宿主拒绝 `--dangerously-skip-permissions`，无头调用退出码 1） | Codex 0.167.0 真实宿主无头探针 90 s 超时未稳定通过，其 `headless_cli` 等能力保持 `unknown`；需在可用宿主上重跑矩阵 |
| G1 gap 分类学（§3.3 三/2、§3.4 四） | 溢出 `disposition` 仅采信程序侧记录（worker 自报剥离，legacy 载荷按 reason 形态保守回判）；强信号域 `unexamined_categories`（词表命中 + 写时 `strong_signal` 标记）与 `uncovered_tail` 溢出为披露残差〔D3b：`complete_residual` 回执 + 首屏显著披露，不阻断〕，普通跨边界声明降为 `declared_scope_categories` 非阻断披露，`queued_followup` 溢出记账不阻断；唯一可行动阻断谓词=`unmet_context_units` | 文本回判对 legacy 载荷依赖 reason 形态启发式（保守偏阻断）；词表宽匹配可能把非安全域声明误判为强信号（宁严勿漏的有意取舍） |
