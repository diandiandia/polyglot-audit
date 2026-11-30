# polyglot-audit 系统设计文档（v2.1）

> **文档元信息**
> - **系统代号**：`polyglot-audit`（通用多语言静态源码安全审计 Skill）
> - **文档地位**：单一权威系统设计基线（整合 v2.0 及其全部 35 项演进优化，按“问题与边界 → 顶层架构 → 核心组件与权衡 → 瓶颈、扩展与风险”四步组织；**取代并归档早期 [SYSTEM_DESIGN.md](SYSTEM_DESIGN.md)、[SYSTEM_DESIGN_V2.md](SYSTEM_DESIGN_V2.md) 与 [DESIGN_ALIGNMENT_NOTES.md](DESIGN_ALIGNMENT_NOTES.md)**）。
> - **阅读导航**：
>   - 想在 5 分钟内看懂“系统解决什么问题、边界在哪、怎么做取舍”：读 **第 1～2 章**；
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
| **分析范式** | 基于渐进式静态语法/引用索引与大模型语义推理的源码脆弱性证据链审计；15 种语言底座与通用逻辑边界审计 | 不是独立静态规则扫描器（正则与语法索引仅用于排序、切块与聚簇，不直接下脆弱性结论） |
| **运行与探测** | 默认纯静态只读分析；动态复现（`S4/E3`）默认关闭，仅经 `run --enable-s4` 在全条件验证的 OS 沙箱内显式开启 | 不默认编译/执行目标代码；不做在线服务主动渗透探测；不内置第三方重型 Web 框架私有漏洞库（由可选扩展包挂载） |
| **安全与合规担保** | 记录完整过程追溯链与程序门禁自洽核验 | 门禁通过仅证明流程完整与账实一致，**不构成代码零漏洞证明或安全合规认证** |
| **系统复杂度** | 单机可恢复事件账本、面向有限引擎的务实并发模型 | 不把运行时状态机做成通用分布式任务编排器，不为极小概率需求背负分布式一致协议开销 |

### 1.4 硬约束、服务等级指标（SLI / SLO）与架构特性取舍

#### 一、 不可逾越的硬性约束（Hard Constraints）
1. **依赖约束**：工具包核心完全由 **Python 3 标准库实现（零第三方 Python 包依赖）**，保证受限离线容器开箱即用。
2. **宿主不假定约束**：不能假设宿主 CLI 一定强制结构化输出、一定支持硬 token 上限、一定暴露完整工具调用日志；一切未经 `doctor` 实测确认的能力一律标为 `unknown` 并由自身协议兜底。
3. **机制复杂度红线**：CLI 核心子命令 **≤ 12 个**；持久化领域事件枚举 **≤ 16 个**；顶层权威 Schema **≤ 8 份**；协调侧 `SKILL.md` 入口文本 **≤ 200 行 / 12 KB**；单个模型任务最低有效工作粒度 **≥ 20k token**（消除高固定开销微任务）。

#### 二、 核心服务等级指标与工程目标（SLI / SLO）
下表指标在自审阶段自动核算；**任何依赖外部遥测而不可得的数据必须记录 `null` 并写明原因，严禁以 `0` 填充**：

| 维度 | 度量指标（SLI） | 设计目标（SLO） | 说明与约束边界 |
|---|---|---|---|
| **有效推理比** | Hunt 审读阶段消耗占 Worker 总投入比例 | **≥ 60%** | 防止验证/协调反客为主 |
| **协议自耗率** | 固定提示、契约修复、整份重做等非目标代码 token 占比 | **≤ 15%** | 重做率控制在 **≤ 3%**；无效任务 **≤ 5%** |
| **输出稀疏度** | 无发现单元的 Worker 单次输出体积；模型撰写收尾材料 | **≤ 1 KB / 次；收尾为 0** | 全部报告与对账由程序机械派生；`REPORT.md` 发现总表置第一屏，逐路径明细入附属文件 |
| **验证扇出度** | 每条候选触发的后续验证任务均值 | **≤ 1.3** | 依赖邻域合批与机械预检控制扇出 |
| **遥测完整度** | 带真实 token 用量记录的任务比例 | `driver` **100%**；`in-session` 缺则 `null` | 禁止由 Worker 自报用量 |
| **上下文甜点区** | Hunt 单任务目标源码容量与硬上限 | **25k～40k**（默认 35k），上限 **clamp(窗口×20%, 20k, 50k)**——20k 粒度下限优先于窗口比例，`窗×20% < 20k` 的小窗口宿主 fail-closed 拒审 | 避免长上下文注意力衰减与 `sub-20k` 微任务税 |
| **恢复一致性** | 进程崩溃、限流熔断或迟到提交后的数据错乱与任务误隔离 | **零静默数据覆盖，熔断零误隔离** | 单事务原子落账 + 熔断只暂停不丢任务 |

#### 三、 核心架构特性取舍（Architecture Trade-offs，CAP 视角）

一个审计系统无法同时拉满安全性、极致通用兼容、最低开发复杂度和最低单次开销；本设计明确做出以下三项核心取舍：

| 取舍轴心 | 本版选择 | 主动放弃了什么（代价） | 为什么这样取舍更优 |
|---|---|---|---|
| **Security & Reliability vs. Performance** | 启用三根隔离、快照内容寻址校验、`probes.json` 沙箱参数档以及原子 `BEGIN IMMEDIATE` + `fsync` 落盘 | 牺牲了 S0 首轮冻结磁盘/哈希开销，以及高 I/O 场景下无法盲信文件 `mtime` 的高速捷径 | 安全工具自身若被目标仓恶意配置反制或因崩溃污染账本，整次审计结论归零；宁可付出线性可预估的 I/O 成本 |
| **Simplicity vs. Engine Symmetry** | 采用**非对称双引擎**：`driver` 无墙钟租约、单写者集中入库；仅 `in-session` 保留 `attempt` 级短租约 | 放弃了“运行中途不暂停直接无缝热切换引擎”的对称灵活性 | 前代为了少数协同场景给全部单写者任务挂租约与手写协调状态，70% 代码都在维护状态机自身；主路径减负收益巨大 |
| **Fidelity vs. Pure Zero-Dependency** | 保持标准库底座同时引入**三档保真 `SyntaxIndexProvider`**（内置 `ast` → 受控探测外部工具 → 启发式正则） | 放弃了“同一仓库在不同宿主机环境上永远产出完全一致的切片行号”的绝对环境无感性（通过元数据披露解决） | 纯正则无法看清跨文件调用拓扑，会逼出大量低效微连接任务；渐进提升静态保真度是提升真仓召回与省 token 的核心杠杆 |

### 1.5 核心假设与外部依赖

1. **宿主能力边界**：假设宿主至少支持“只读文件访问”与某种形式的结构化文本输出；当宿主不提供 OS 级写入/执行/网络强制沙箱（能力矩阵为 `unknown` / `mitigated`）时，系统必须阻断无授权运行并要求操作者知情确认。
2. **局部文件系统语义**：`events.db` 的事务一致性依赖本地文件系统正常的 POSIX `flock` 与原子 `rename` 语义；网络文件系统（NFS/SMB）明确列为不受支持的运行目录位置。
3. **冻结期稳定性前提**：系统假设 `S0` 短暂的文件采集复查窗口内底层操作系统或用户未在毫秒内改写并回滚原文件元数据；采集复查发现漂移即中止准备。

---

## 2. 顶层设计（High-Level Design）

> **本节核心结论**：整个系统自顶向下划分为四层——**指令与知识层、接入与引擎适配层、确定性核心服务层、持久化与卷宗层**；控制流永远保留在工具包程序内部，大模型只以受控 Worker 身份在单向数据流末端工作。

### 2.1 四层顶层架构图

```mermaid
flowchart TB
    subgraph L1 ["1. 交互与知识指令层 (只读载荷)"]
        SKILL["SKILL.md 入口 (<=200行/12KB) & guide/audit 分流"]
        KB["通用 method.md + 15 语言按需知识卡片 + api/registry"]
    end

    subgraph L2 ["2. 接入与执行适配层"]
        CLI["12 个标准 CLI 子命令 (--format json|human)"]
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
        DB["SQLite WAL 单账本 (15 标准事件 + 投影表 + 短/长 flock + control/)"]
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
| **1. 交互与知识指令层** | 区分 `guide` 与 `audit`、提供最小协调指令与 15 语言方法知识 | 载荷运行期绝对只读；协调层绝不把长循环调度逻辑塞进模型上下文 |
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

---

## 3. 核心组件设计（Core Components Design）

> **本节核心结论**：每个核心组件都围绕“**接口怎么暴露、数据怎么原子读写、信任边界怎么卡死、以及关键取舍的原因**”四件事展开设计。

---

### 3.1 安全边界、信任隔离与三档敏感模型

#### 一、 三根物理分离与双定界防注入
1. **三根路径与信任单向封闭**：**Skill 载荷目录**（运行期只读，**严禁任何从运行结果自动回写 Skill 资产的通道**）、**目标代码目录**（仅 S0 默认不跟随符号链接的流式快照读取，之后彻底脱离接触）与 **运行输出目录 `<run-dir>/`**（必须位于前两者路径树外，唯一可写位置）在 `prepare` 阶段完成规范化解析与防符号链接逃逸校验。
2. **不可信输入双定界隔离**：目标仓的源码、注释、文档与 Agent 配置文件，以及 **Hunter 产出的自由文本字段（`note`、`guard_analysis`、`impact_claim` 等）** 均处于同一不可信信任级（防“目标代码 → Hunter 输出 → Verifier 上下文”二段注入）。无头 Worker 以独立任务目录为 `cwd` 启动；代码片段包入 `<untrusted_code>`，上游派生自由文本按 Schema 注解自动包入 `<untrusted_derived>`。同时，面向人类工程师的层 B1 报告保持忠实机械渲染（不采用脆弱的正则去删改可能包含 PoC 指令的漏洞描述，避免破坏证据保真度）。

#### 二、 能力诚实分级矩阵
`doctor` 在启动审计前探测并产出宿主真实能力状态，**`unknown` 视为未受控，启动前须用户显式接受风险，禁止静默降级**：

| 安全维度 | `enforced`（已实证强制） | `mitigated`（应用层缓解） | `unknown`（未验证，默认） |
|---|---|---|---|
| **文件写入与路径限制** | OS 沙箱或已验参数将写操作锁死在指定范围 | 仅凭切换 `cwd` 与提示词约束 | 启动前须用户确认接受 |
| **命令执行与联网** | 沙箱禁止 Shell 执行与网络拨号（经反例探针实证） | 仅在工具白名单隐藏执行/联网工具 | 严禁宣称受控，报告首页警示 |
| **目标配置防加载** | 已验证无头调用忽略目标仓内置设置/Hook | 仅通过独立工作目录切换规避 | 若隔离开关导致认证失败则拒绝静默退回 |
| **MCP 定位声明** | **MCP 永远不是安全沙箱**，仅作接口传输约束 | — | 子 Agent 若未剥离宿主读写/执行工具，不得标为只读 |

#### 三、 三档数据敏感隔离（化解 `G4` 报告真实性与防泄漏冲突）

| 层级 | 包含路径 | 脱敏与保留策略 | `G4` 门禁验收规则 |
|---|---|---|---|
| **层 A：本地原始过程卷宗** | `run.json`、`events.db`、`lock`、`control/`、`snapshot/`、`inventory/`、`plan/`、`recon/`、`tasks/`、`candidates/`、`findings/`、`prove/` | 原样保留代码锚点与调试事实；**除 per-attempt `claim.json`（唯一明文凭证落点，权限 `0600`，见 §3.2 二）外，严禁写入 `claim_token` 或宿主认证凭据；账本与凭证投影仅存 SHA-256 摘要** | 校验工件完整与哈希一致，不做脱敏误杀 |
| **层 B1：项目交付与本地复盘** | `report/*`（`REPORT.md`、`findings.json`、`NEEDS-VALIDATION.md`、`COVERAGE.md`/`coverage.csv`、`AUDIT-TRAIL.md`、`COST.md`、`lessons.md`）+ `skill-review/SKILL-REVIEW.md` | **允许合法保留目标仓库路径、类名与符号**（否则报告失去修复指引价值）；强制遮蔽明文密钥/Token 字面值；`lessons.md` 与 `SKILL-REVIEW.md` 禁止进入跨仓导出 | 仅检验**无未脱敏密钥字面值残留**（不因存在目标文件路径报错） |
| **层 B2：跨仓可移植导出** | `skill-review/portable.json`（及 `report --export portable`） | 每次结束运行**始终生成并落盘**，内容严格限定为固定枚举、统计数字与“高基数私有名词元过滤 + 通用安全词白名单（保留 `auth`/`sql`/`token` 等）”脱敏后的短标签；**默认禁止自动外传/导入** | 严格校验**完整落盘 ∧ 无秘密 ∧ 无目标私有名 ∧ 无自由文本 ∧ 外传锁闭** |

---

### 3.2 执行引擎、并发锁、凭证隔离与通信 API

#### 一、 非对称双引擎设计

| 架构特性 | `driver` 主引擎（标准推荐） | `in-session` 协同引擎（环境后备） |
|---|---|---|
| **控制与并发方式** | 主进程持有调度循环、子进程组句柄与超时控制（超时直接杀进程组） | 宿主会话批量拉取任务委派子 Agent；依赖宿主并发委派 |
| **持久化与租约** | **无墙钟租约**，唯一写者集中入库，凭 `attempt_id` 与 SHA-256 摘要幂等提交 | **仅此模式启用短独占事务租约**（`attempt_id` + 单调 `generation` + 时限），防并发提交冲突与迟到覆盖 |
| **切换策略** | 停机即可由 `in-session` 凭幂等账本续跑 | 存在活跃租约时不支持热切换；须先 `pause` 待租约收敛或过期再切回 `driver` |

#### 二、 按 `attempt_id` 不可变隔离的 `claim_token` 机制
为消除“过期子 Agent 读取已被新代次覆写的 `claim.json` 进而冒名交卷”的并发漏洞，设计遵循以下通信协议：
1. `next` 在 `BEGIN IMMEDIATE` 事务内分配唯一 `attempt_id` 与递增 `generation`，并将凭证只写一次落盘至 **`tasks/<task_id>/attempts/<attempt_id>/claim.json`**（权限 `0600`，层 A，记录 `attempt_id`、`generation`、`claim_token` 与时限；**绝不覆写旧文件**）。`driver` 主引擎不产生 `claim.json`，`attempt` 上下文由主进程内存独占持有。
2. `next` 返回的 stdout/MCP 结果只包含 `task_id`、`attempt_id` 与提示包路径（**绝不含 token**）；提示包内指令绑定为 `submit --attempt <attempt_id>`，由 `submit` 进程自行核对对应凭证文件与账本状态。
3. 一旦超时重派，旧 `<attempt_id>` 在账本中标为 `expired`，新代次生成全新文件。即便迟到的旧子 Agent 自己去读取旧文件，提交时也会确定性触发 `STALE_ATTEMPT` 拒收。
4. **诚实边界声明**：在多个并发子 Agent 共享同一操作系统 UID 读文件权限且共享无身份鉴权的 stdio MCP 管道时，纯应用层无法阻止同 UID 越权互读，该场景的隔离必须依赖宿主或 OS 级子 Agent 沙箱。

#### 三、 三级并发锁与控制收件箱（`lock` + `control/`）
为解决“运行中执行 `pause`/`--top-up` 撞锁”与“双 `run --resume` 交错写账本”的冲突，并发控制分为三级：
- **锁载体**：`<run-dir>/lock` 使用 OS `flock(LOCK_EX|LOCK_NB)` 并写入 `holder PID + 启动时间 + 持锁类型（long / short）`，加锁前经 `kill(pid, 0)` 自动清理崩溃残留的陈锁。
- **级 1 · `long` 排他长锁（仅 `run` 调度循环）**：凡遭遇活跃 `long` 锁的 `run`、`resume`、`resume --salvage` 一律非阻塞立即拒启（防止双调度循环损坏状态）；`finalize` 遇长锁同样拒启。
- **级 2 · `short` 事务短锁（`finalize`/`resume` 无长锁时/`in-session` 的 `next`/`submit`）**：持锁窗口严格对齐 `BEGIN IMMEDIATE` 事务期；遇同级别 `short` 锁时执行与 SQLite `busy_timeout` 对齐的有界短退避重试，避免并发提交出现偶发碰撞拒启。
- **级 3 · 零持有控制收件箱（`pause` 与 `resume --top-up bucket=N`）**：若存在活跃 `long` 锁，命令**直接向 `<run-dir>/control/` 原子投递控制请求文件并立即返回**，由当前唯一的 `driver` 调度主体在下一个派发 tick 事务内消费执行；若无长锁，则获取 `short` 锁直写账本。只读命令（`status`/`report`/`guide`/`doctor`）永不取锁。**全系统铁律：账本写入永远只发生在当前锁持有者的事务内。**

#### 四、 宿主适配、传输提取与安全熔断
1. **标准流封闭与基线参数**：`driver` 拉起的无头进程禁止继承调度器自身交互 `stdin`，大体积提示包经专用写入管道写入后立即关闭 EOF（极小探针绑定 `DEVNULL`）。两宿主候选基线如下（每项须经 `doctor` 实测方可标 `enforced`）：

| 能力 | Claude Code 候选参数 | Codex 候选参数 |
|---|---|---|
| 无头执行与用量输出 | `-p` + `--output-format json` / `stream-json`（采集结果 `usage`/费用/窗口/子 agent 统计） | `codex exec --json`，`-o` 取结果（采集 `turn.completed` `usage`） |
| 结构化输出 | `--json-schema`（下发前剥离 `x-*` 注解键） | `--output-schema`（同左） |
| 只读与目录隔离 | `--tools "Read,Grep,Glob"`、显式 `--permission-mode`、独立任务 `cwd` + `--setting-sources user` + `--add-dir` | `--sandbox read-only`、`-C` 指向任务目录（目标以绝对路径读取） |
| 修复与限额 | `--resume <session>`、`--max-budget-usd`、`--model`/`--effort` | `codex exec resume`、driver 超时 + token 统计兜底、`-m`/`-c` |

> **CLI 变更与实测反例约束**：宿主 CLI 版本升级须重过 `doctor` 探针。已知两条本机实测反例作为 `doctor` 反回归夹具长期保留：① 忽略用户级配置的隔离开关会丢失认证；② 用户级默认权限模式在无头环境可能被拒，必须显式指定 `--permission-mode`。

2. **严格分层提取**：适配器允许剥离传输层代码围栏与前后散文包裹；**严禁做业务语义修复**（缺字段、错误键名一律拒收为可重试格式错误，记录原始被拒载荷到 `tasks/<id>/validation.json`，原会话有界修复或重排）。
3. **双流故障分类与温和熔断**：联合解析 `stderr` ∪ `stdout`（认证失败等不可重试，无明确诊断签名的异常退出默认可重试以防误隔离）；限流采取分钟级退避日程并钳制指数上界。触发连续失败熔断时，**调度器将 Run 安全置为 `paused` 并将触达任务重排回队列，绝不级联批量隔离**。

#### 五、 标准 API 面与机制契约注册表

- **12 个核心 CLI 子命令（统一支持 `--format json|human`，凭证仅走 stdin 或 per-attempt 隔离文件，禁经 argv 传递）**：

| 命令 | 核心职责 | 并发锁与状态副作用 |
|---|---|---|
| `guide` | 基于知识库的安全问答（空/过短/无动作词的模糊请求先澄清） | 只读，不创建运行目录 |
| `doctor` | 探测 Python、静态工具（`registry/probes.json`）、宿主 CLI 与隔离/用量能力 | 只读，不隐式降级 |
| `prepare` | 校验三根、冻结或复用快照（`--snapshot-from <prior-run-dir>`）、建静态索引与三桶计划、评 `G0`（支持 `--link-prior-run`） | 创建不可变 `run.json` |
| `run` | `driver` 主循环（`long` 锁、AIMD 并发、背压、消费 `control/`、可选 `--enable-s4`） | 单写者调度循环 |
| `next` | `in-session` 批量领取任务（**按桶独立判定**：Hunt 桶 1 触顶不影响桶 2 Verify 照常领取；写不可变 `attempts/<attempt_id>/claim.json`，stdout 不回显 token） | `short` 锁事务领占并直接置 `in_flight` |
| `submit` | 按 `--attempt <attempt_id>` 提交结果（或经 `--status failed` 上报失败：同一 `short` 锁事务内记 `attempt_failed`，可重试失败重排回队列、不可重试失败隔离并记诚实覆盖缺口，仅对 `in_flight` attempt 生效；含 `--dry-run` 预检）；同摘要重放幂等返回原回执，异摘要冲突拒收 | `short` 锁单事务写结果/覆盖/下游入队 |
| `status` | 查询阶段进度、分层覆盖计数、三桶余额与能力未知项 | 纯只读，不取锁 |
| `pause` | 安全暂停派发并报告在途状态 | 长锁→投 `control/`；无锁→`short` 锁写 `paused` |
| `resume` | 核验摘要与工件完整后恢复（支持 `--salvage` 事件重放）；`--top-up bucket=N` 仅追加额度，**不修改 `paused` 等 Run 状态** | 恢复路径遇长锁非阻塞拒启；`--top-up` 走控制请求 |
| `finalize` | 收敛评 `G1～G4`、按层 B1/B2 渲染产物、落终态；`--adjudicate` 补充 `E1` 外部事实复核 | `short` 锁原子多代发布（先文件后 DB） |
| `report` | 读取最近完整代次报告与摘要（`--export sarif\|csv\|portable\|chains`） | 纯只读，不取锁 |
| `mcp` | 为 `in-session` 暴露固定四工具（`next`/`submit`/`status`/`read_artifact`）标准 JSON-RPC 服务 | 传输薄封装；`read_artifact` 严格按 `artifact_id` 查 `artifacts` 表读取已发布工件，**严禁按任意相对路径读取未发布文件或 `events.db`** |

- **8 份顶层权威 Schema（`$defs` 收纳子对象，严禁不跑校验的死契约）与 `x-*` 剥离规则**：
  1. `run_config`（运行输入配置）
  2. `run_state`（`run.json` 不可变元数据、解析保真度矩阵、双分母与状态视图）
  3. `snapshot_manifest`（冻结清单、可复用 `snapshot_id` 与根哈希）
  4. `unit`（常规单元、sub-20k 合包单元、T3 批量分诊单元与边界单元）
  5. `task_spec`（`Recon`/`Hunt`/`Verify`/`Prove` 分支及 `$defs`: `claim`/`output_contract`；派生自由文本字段以 `x-untrusted-derived: true` 注解标记）
  6. `worker_result`（统一回执及 `$defs`: `Candidate`/`Frontier`/`SinkProbe`/`Guard`/`Usage`/`Coverage`/`cards_cited`/`unexamined_categories`·`skipped_ranges`/`ValidationLog`；Hunter 自由文本如 `note`/`guard_analysis`/`impact_claim` 带 `x-untrusted-derived: true` 注解）
  7. `finding`（四裁决发现、**规范 `E1/E2/E3` 定义与严格单调转移规则**、`fingerprint` 结构及 `$defs`: `Rating`/`Provenance`/`ProveRecord`）
  8. `dossier_export`（导出契约及 `$defs`: `chain-export.json`/`portable.json`）
  校验器加载时显式放行仅作注解的 `x-*` 键，向宿主 CLI 下发 `--json-schema`/`--output-schema` 前确定性剥离所有 `x-*` 键，**黄金测试断言剥离前后对同一组实例的校验结论一致**。
- **机器可读注册表（`registry/`，不占业务 Schema 名额）**：载荷内维护 `registry/schemas.json`（8 份 Schema 的生产者/消费者/校验入口）、`registry/events.json`（锁定下述 **15 个标准领域事件**，严守 `≤ 16` 红线；含字段、触发点与投影归属）与 `registry/probes.json`（外部探测工具强制安全参数档：`argv_profile`/`argv_deny`/`env_profile` 及四项不变量 `no_target_exec`、`no_network`、`readonly_plus_tmpdir`、`resource_caps`）；CI 对未登记事件、Schema 或未配安全档的探针直接报错失败；**三份注册表文件与对应 CI 校验代码为当前唯一待实现项（承接 v2.0 台账 B-5）**。调整上限时只改注册表与决议，不留“死预算”：
  > **15 个标准领域事件**：`run_prepared`、`run_state_changed`（`ready`/`active`/`paused`/`adjudicating`/`salvaging`/`finalizing`/`complete`/`incomplete`/`corrupt`）、`budget_adjusted`（三桶初始化/`--top-up`/桶 2→桶 3 让渡/背压校准）、`task_enqueued`、`attempt_claimed`、`attempt_submitted`、`attempt_failed`、`recon_guard_recorded`、`analysis_gap_recorded`、`half_chain_recorded`、`chain_connected`、`finding_adjudicated`（含指纹与 `E1/E2/E3` 转移）、`rating_adjusted`、`artifact_published`、`gate_evaluated`。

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
1. **快照解耦复用与双分母**：逐个复制纳入范围内常规源码文件（排除 VCS/构建产物/二进制，且**卫生排除优先级永高于显式 `include`**，二进制严禁建分析单元或扫信号；**默认不跟随符号链接**）并记录字节级 SHA-256 与行列元信息，按规范路径排序计算根哈希；采集前后复查元数据与摘要，**发现原位变更或空间不足立即失败中止**。`snapshot_id`（含全局 S0 索引）与 `plan` 范围解耦，且**无隐式全局快照仓库——系统中只有各自独立的 `<run-dir>/`**：后续可通过 `prepare --snapshot-from <prior-run-dir>` 核验源 Run 快照清单与根哈希一致后复用（优先 **COW/reflink** 挂载；不支持 COW 时仅在非特权运行 `euid != 0` 且逐文件清除写权限位校验通过后退回硬链接，特权环境改用整目录复制或拒绝复用），**挂载模式与校验结果写入 `run.json`，删除任一历史 Run 不影响其他 Run**；共享挂载下 `resume`/`finalize` 强制复核根哈希，任何侧写篡改立即判 `corrupt`。报表同步列明 **`snapshot_total`（全快照总量）** 与 **`plan_scoped_total`（本 Run 计划范围分母）**。
2. **三档语法与调用邻域索引**：
   - `ast_exact`：Python 直接调用标准库内置 `ast` 提取精确函数/类边界与调用点；
   - `tool_assisted`：严格按 `registry/probes.json` 安全参数档调用可选外部只读工具（`universal-ctags` 明确各语言支持矩阵与最低版本号，强制 `--options=NONE` + `resource_caps` 防选项注入与正则回溯；**能用 ctags 不用编译器，仅当 ctags 缺失对应语言且安全档可执行时才允许调用编译器前端**——如 `javac` 强制 `-proc:none` 并 deny `-processor*`/`-J*`，`go list` 强制 `GOPROXY=off`/`GOSUMDB=off`/`GOTOOLCHAIN=local`/`-mod=readonly -e`，产物限落临时目录；工具包独占构造 argv/env，禁透传；profile 校验不通过即拒执行并诚实降级 `heuristic_regex`），探测到的工具版本与语言支持集写入 `run.json` 能力矩阵；
   - `heuristic_regex`：缺失外部工具时降级为括号栈+正则切块（重叠 ~40 行），并在报告首页明示各语言保真度等级，绝不夸大精确性。
3. **显式覆盖策略与粒度控制**：
   - **`exhaustive`（全量模式）**：计划范围内 `T1~T4` 全部深度审读，不设提前停机，由预算承担失控刹车；
   - **`tiered`（分层模式）**：`T1/T2` 全量深读，`T3` 强信号邻域按同目录/语言**合批拼装为 ≥20k token 批量分诊单元**（可疑自动提至 `T2`），`T4` 仅清点并在覆盖分母单列未深审部分。
   - **单元甜点区、合包与大文件切块**：单元目标 **25k～40k** token（默认 35k，硬上限 **`clamp(宿主窗口×20%, 20k, 50k)`**：20k 粒度下限优先于窗口比例，`窗×20% < 20k` 的小窗口宿主 fail-closed 拒审〔2026-11-30 裁决〕；未探明窗口时按 35k 默认并记 `unknown`）；小仓库或零碎文件低于 `20k` 时就近合包至 ≥20k 并在 `unit.schema` 留痕；超限大文件按符号边界切块，**块间重叠约 40 行并附带符号大纲，识别不出符号时退回固定窗口并如实标注 `heuristic_regex` 保真度**；派发序由可解释信号密度、敏感路径角色与攻击面分类（`remote > local > internal`）共同合成，且 **Verify 优先级始终高于 Hunt**；跨语言绑定两侧尽量合入同单元。

#### 二、 平台条件化知识工程（15 语言 + 防过拟合门槛）
- 沿用 15 种语言名册（`C`、`C++`、`C#`、`Go`、`Java`、`Rust`、`Python`、`JavaScript`、`TypeScript`、`Kotlin`、`Scala`、`PHP`、`Ruby`、`Swift`、`Shell`），取消“新增必替换一条”的机械 10 条淘汰制（改用 `active`/`deprecated` 生命周期），目录外逻辑/业务流问题以 `other:<tag>` 平等入库，第三方框架通过独立可选扩展包挂载。
- **基座加载规则**：`TypeScript` 必加载 `JavaScript`；`C++` 仅命中 C 接口/内存信号时附加载 `C`；`Kotlin`/`Scala` 仅在快照存在 JVM 构建证据时加载 `Java`，否则显式标为 `platform_unknown`。
- **双线质量门禁（信号 + 卡片并行卡控）**：
  - **信号正则三查**：漏洞正例准确命中 ∧ 对应安全反例零误报 ∧ 禁止绑定合成测试私有变量/固定测试路径/假数据字符串；
  - **知识卡片六检**：至少 3 个语言特有接口或语法形态、卡片间去重相似度低于阈值（不跨卡复制套话）、接口全部正向登记于 `knowledge/registry/apis.json`（含官方文档，未登记则 CI 失败）、配对正反合成测试示例、强制包含“不算候选的情形”安全限定节（坏味道类仅在落入鉴权/验签/证书/权限/输入校验路径时方算候选）、载荷文本统一使用英文。

#### 三、 S1～S4 核心分析、验证与等级不变量
1. **S1（框架线索 + 守卫抽样证伪）**：S0 先归纳路由/中间件/DI 入口文件交由 S1 识别目标类型与全局守卫基线；程序随后对 S1 声称的“全局生效守卫”自动生成边缘路由/绕过模式**抽样证伪核验任务**，防目标注释诱导 S1 掩护后续全库漏报（未经证实守卫不得单独用于 S2 放行）。
2. **S2（分段提示预算 + 防空包 + 例外上报错位）**：
   - 提示包保持“稳定前置段（命中提示缓存：角色规则 ~250 + 方法核心 ~450 + 运行简报 ~500 + 守卫基线 ~300 + 输出契约 ~350）+ 动态后置段（单元范围 ~800 + 语言索引 ~1,300 + 代码片段）”合计约 **4,000 token** 固定分段预算（省略记 `omitted_counts`/`packet_overflow`，禁止静默截断）。
   - 单片段超字符上限时**严禁下发不含 `<untrusted_code>` 的空包或虚报 `context_supplied`**，当即挂起并按冻结行宽贪婪拆为并行有界 `continuation`（触发单单元拆批或环上限诚实记 `packet_overflow`）。
   - 取消强制填报全量阴性 `cleared` 列表（遵守不依赖不可验证自我声明原则）；Worker 回执仅产出强信号处置代码、完整候选、半链（`Frontier`/`SinkProbe`）、辅助定性的 **`cards_cited`** 与未完例外 **`skipped_ranges`（最多按 continuation 同策略自动续查 1 次，走桶 1）** / **`unexamined_categories`（不派生续任务）**，残余一律在 `G1` 阻断 `complete` 并标为 `incomplete(analysis_gap)`。
3. **S3（批量邻域连线 + Verify 强绑定 + 抗同源复核 + `I×X` 定级）**：
   - **批量连线与确定性去重**：未配对的 `Frontier`/`SinkProbe` 先基于 S0 全局调用邻域聚簇为 ≥20k token 批量连接单元（末尾少量孤立残余直接并入目标 Sink 的 Verify 包，消灭微连接任务）。候选去重按 `sha256(issue_id + "|" + normalized_sink_path + "|" + normalized_sink_symbol + "|" + source_kind)` 归并（不含易变行号，数据结构及必填键写入 `finding.schema.json` `$defs`）并保留全量来源 ID。
   - **完整输入与双防线 Verify**：强制注入完整待核查结构（候选/发现原文、`open_questions`、守卫分析、半链连接边证据描述；Hunter 自由文本包入 `<untrusted_derived>`）以及**直接由权威 Schema 派生的同一份 `output_contract`**（杜绝任务包契约与入库校验口径不一致，落实"一处定义、同源派生"）；强制要求 `verify_attempt_id != hunt_attempt_id` 独立上下文闸门，严禁旁路直写 Findings，并对 Verifier 越界阅读深度与高危变体搜索设**可配置的单任务文件数/阅读跳数软上限，触顶时明确截断并留痕为 `needs_validation` 或分析缺口**；高危以上发现的**第二意见**优先调度异构模型，单模型环境下强制采用反向挑战视角（先假定已被保护再找绕过铁证）。
   - **裁决 × 证据等级封闭转移矩阵（`finding.schema.json` 强制校验）**：
     - 合法终局组合：`confirmed → {E2, E3}`；`needs_validation → {E1}`（必附封闭枚举 `blockers` 与 `validation_plan`）；`rejected → {E1, E2}`（**强制要求可核验反证锚点**；`E2` 须反证过强锚点判据，永不 `E3`）；`unverified → {E1}`（队列未能执行，**绝不伪装成安全**）。
     - **严格单调转移**：初始一律 `E1`；满足强锚点（路径+行+符号词元真实存在）与逐跳证据才升 `E2`；仅经 OS 沙箱 S4 动态复现记录（`prove/<id>.json`）才升 `E3`；因因子理由缺失降级时经唯一收口统一回落 `E1`（不存在 `E3` 直降路径），校验器拦截一切非法跨级或组合（如 `rejected+E3`、无 S4 宣称 `E3`）。
   - **`I × X` 定级映射与 `E1` 增量补全**：严格按已证实影响 `I(1..4)` × 可利用性 `X(1..4)` 计算严重度与紧迫度（`P0`: Critical 或 High+X=4；`P1`: 其余 High 或 Medium+X=4；`P2`: 其余 Medium 或 Low+X≥3；`P3`: 其余 Low/Info；`needs_validation` 仅算验证优先级 `V1..V3`）；支持受约束调整严重度 ±1 档并记录操作者与理由后重算最终紧迫度；`finalize --adjudicate` 允许补充外部阻断事实在不碰快照与 Hunt 下把 `E1` 复核升级。

| 影响 `I` \ 可利用性 `X` | **4**（未认证远程默认配置） | **3**（低权认证/常见非默认） | **2**（邻接/交互/竞态/高权） | **1**（仅本地或特权） |
|---|---|---|---|---|
| **4**（RCE / 整体失陷 / 大规模泄漏） | Critical (`P0`) | High (`P1`) | High (`P1`) | Medium (`P2`) |
| **3**（认证绕过 / 越权读写 / 远程 DoS） | High (`P0`) | High (`P1`) | Medium (`P2`) | Low (`P3`) |
| **2**（有限越界） | Medium (`P1`) | Medium (`P2`) | Low (`P3`) | Low (`P3`) |
| **1**（轻微信息暴露） | Low (`P2`) | Low (`P3`) | Low (`P3`) | Info (`P3`) |

4. **可选 `S4` 动态复现（`E3` 唯一生产者）**：默认关闭，仅经 `run --enable-s4` 开启并从桶 3 支取额度，对选定高危 `confirmed` 项做最小化复现；执行前必须同时满足四项 OS 沙箱条件（**无外部网络、目标只读、仅可写指定临时目录、CPU/内存/时长硬上限**，缺任一条件即拒绝执行并维持静态等级），成功后落盘 `prove/<id>.json` 并在 `provenance` 绑定 `Prove` 任务。

---

### 3.4 状态持久化、三桶预算、覆盖模型与门禁（S5 → S6）

#### 一、 Run 全生命周期状态机

```mermaid
stateDiagram-v2
    [*] --> preparing
    preparing --> ready: "S0 校验通过且 G0 合格"
    preparing --> prepare_failed: "三根/快照/一致性校验失败"
    ready --> active: "启动 driver 或 in-session 领取"
    active --> paused: "用户暂停 / 熔断暂停 / 引擎切换"
    paused --> active: "integrity check 通过后 resume"
    active --> finalizing: "队列清空 / 预算触顶 / 中止收敛"
    paused --> finalizing: "提前结案出不完整报告"
    ready --> finalizing: "零派发直接结案 (G1 必判 incomplete)"
    finalizing --> complete: "G1-G4 全通过且原子发布"
    finalizing --> incomplete: "存在未覆盖/未验证/分析缺口"
    finalizing --> corrupt: "卷宗工件校验或 DB 投影损坏"
    active --> corrupt: "共享快照遭篡改"
    paused --> corrupt: "暂停期共享快照遭篡改（resume 完整性核验发现）"
    corrupt --> salvaging: "resume --salvage (仅事件账本可完好读取时)"
    salvaging --> incomplete: "重放重建投影且散列复核通过 (必标 salvaged_from_corrupt)"
    salvaging --> corrupt: "核心只追加事件页损坏，不可恢复"
    complete --> adjudicating: "finalize --adjudicate (仅 E1 补全)"
    incomplete --> adjudicating: "finalize --adjudicate (仅 E1 补全)"
    adjudicating --> finalizing: "增量复核完成"
```

#### 二、 数据读写流向与原子持久化不变量
1. **单事务提交与幂等冲突红线**：
   - 入队侧以 `task_key` 为幂等键：同键同载荷返回原任务，**同键不同载荷报冲突拒入**（禁止静默覆盖既有任务定义）；
   - 提交侧将 `submit` 写入任务 `done`、登记 `coverage_intervals`、引用工件元数据及派生 Verify/连接任务入队**全部封装在同一 SQLite `BEGIN IMMEDIATE` 事务内**（服务端按统一 JSON 规范重算 SHA-256 核验），彻底消除状态撕裂；**同一 `attempt_id` 同摘要重放幂等返回原回执，同 `attempt_id` 不同摘要提交直接拒收并保留原投影**（冲突样本记入 `validation.json` / `attempt_failed` 告警，不新增事件枚举）。
2. **文件先写后引与多代幂等覆盖**：报告与卷宗文件先写临时文件、`fsync` 后同一文件系统内原子 `rename` 到位；`artifacts` 表先幂等替换清理同 `relative_path` 旧行再带单调递增 `report_generation_id` 入库，崩溃重跑 `finalize` 绝不留双代混合残骸。
3. **`<run-dir>/` 卷宗目录布局（三档分离）**：
```text
<run-dir>/
  run.json                         # [层 A] 不可变元数据（snapshot_id、保真度矩阵、双分母、策略、能力）
  events.db                        # [层 A] SQLite WAL（15 类 append-only 事件 + 视图）
  lock & control/                  # [层 A] long/short 互斥锁 + pause/--top-up 收件箱
  snapshot/                        # [层 A] COW 或非特权只读硬链接隔离源码冻结副本
  inventory/ & plan/ & recon/      # [层 A] 清点统计、三桶计划、目标类型与守卫基线
  tasks/<task-id>/                 # [层 A] packet.json、result.json、validation.json、usage.json、attempts/<attempt_id>/claim.json
  candidates/ & findings/ & prove/ # [层 A] 去重候选、chain-export.json、逐条验证历史、可选 S4 证明
  report/                          # [层 B1 · 凭据字面值脱敏] REPORT.md、findings.json、NEEDS-VALIDATION.md、COVERAGE.md/coverage.csv、AUDIT-TRAIL.md、COST.md、lessons.md
  skill-review/SKILL-REVIEW.md     # [层 B1 · 本地诊断体检]
  skill-review/portable.json       # [层 B2 · 匿名可移植导出] 始终生成，外传默认锁闭
```
4. **版本兼容与禁止隐式迁移**：`run.json` 固化记录 `schema_version`、`skill_version` 与 `knowledge_version`；读取不受支持的旧格式或未来版本 Run 时直接报错拒绝，**严禁对活跃或未完成 Run 执行静默自动迁移**。

#### 三、 三桶隔离预算与动态背压
1. **配额隔离**：由于多数宿主暂不能强制可靠单次 token 硬件限额与细粒度子调用上限（仅作事后审计维度软预算），系统将唯一可跨宿主硬执行的 **`tasks` 维度**划为互不挪用的三桶（辅以可观测 token 软告警）：**桶 1（计划配额，含可配置的 `continuation` 折算倍率，单单元有拆批封顶）**、**桶 2（Verify 专享保留底座——Hunt 绝对禁占）**、**桶 3（高危第二意见 + 可选 S4 机动池，受单候选最大复核次数限制；S4 默认关闭配额为 `0`，仅 `run --enable-s4` 后对选定高危 `confirmed/E2` 发现消费）**；**当 Hunt 触及桶 1 限额时，调度器不得全局停机，必须自动转入消费桶 2 保留底座，直至验证队清空或保留耗尽**；`--adjudicate` 由操作者另行授权增量额度（默认等于待复核条目数，不回扣已结清的三桶预算）。
2. **加额与防反哺红线**：通过 `resume --top-up bucket=N` 对桶 1 加额时按当前校准候选密度同步等比保留桶 2 Verify 配额；**严禁将桶 2 闲置残余回流给桶 1（Hunt）**（防止清尾 Hunt 产出无额度验证的假说），终局残余仅允许留存或显式让渡给桶 3。
3. **动态候选率背压**：首批任务完成立即校准候选密度；当高密度威胁桶 2 时主动放缓或暂停低优先级 Hunt 派发，优先兑现高危 Verify 闭环。

#### 四、 严格分层覆盖模型与无盲区门禁（G0–G4）
- **五层覆盖语义（由单一纯函数去重计算区间并集）**：`inventoried`（分母，区分全快照与计划范围）→ `signal_scanned` → `context_supplied`（**条件可信核心覆盖**：按甜点区下发并扣除 `unexamined_categories`/`skipped_ranges`）→ `observed_read`（辅助宿主日志，缺即 `unknown`）→ `verified_anchor`（最高语义确认覆盖）。
- **五道机械门禁（G0～G4）**：
  - **`G0`**：三根隔离、快照（含共享散列/索引）完备、每条排除存在显式规则与原因、计划覆盖模式（`exhaustive` 或显式 `tiered`）及 `plan_scoped_total` 与三桶预算自洽。
  - **`G1`**：以 `plan_scoped_total` 为基数对账每个**原始计划单元**终态与覆盖（严格剔除 `cont:` 子批对单元分母的计数虚增）；未消化 `skipped_ranges` / `unexamined_categories` / 溢出一律阻断 `complete`。
  - **`G2`**：Verify Task 级守恒（`total_verify_tasks == verified_done + quarantined + unverified_on_halt`，`complete` 强制要求 `unverified_on_halt == 0` 且在途活跃 `in_flight == 0`；提前停机 `incomplete` 时允许 `unverified_on_halt > 0` 并附明原因）；`confirmed` 均满足独立上下文、合法 `E2`/`E3`、`E2` 语义强锚点（文件/行存在且含声称符号词元）、确定性指纹及定级公式自洽；**高危发现按档位完成第二意见裁决**。
  - **`G3`**：`report/*` 与 `events.db` 同代同 revision 精确对账；`salvaging` 恢复必标 `salvaged_from_corrupt` 且禁止判 `complete`。
  - **`G4`**：`skill-review/` 完整产出且缺失指标按 `null` 注明原因；层 B1 交付校验无明文密钥字面值残留（允许合法保留目标路径与符号名）；层 B2 `portable.json` 始终完整落盘且通过零私有名、零自由文本与默认外传锁定校验。

#### 五、 S5/S6 机械报告编排与精准词元自审
1. **机械派生与固定版式（S5）**：模型全程不撰写收尾文档，所有交付产物由确定性程序从账本机械渲染（自然语言描述跟随操作者指定语言，JSON 键与枚举固定英文），并**严格按两阶段原子发布顺序执行：先评 `G1`/`G2` 定目标终态 → 按目标终态暂存渲染全部交付物（含层 B1 与始终落盘的层 B2 `portable.json`）→ 再评 `G3`/`G4` → 全通过方执行 `fsync` + 原子 `rename` + `artifacts` 幂等替换发布**（任一校验失败即中止且不损既有完好代次）：
   - `REPORT.md` 第一屏固定呈现终态结论、语言解析保真度声明、双口径覆盖率声明与按紧迫度降序排列的发现总表；逐路径细节一律分流至 `coverage.csv`，主报告设体积上限，超限自动拆入附属文档；
   - 单条发现采用固定卡片结构（编号与紧迫度 → 裁决/证据等级/定级因子 → `Source → Sink` 有序调用链 → 守卫分析 → 利用前提 → 修复建议 → 来源溯源），作为黄金测试逐字回归基线；硬编码凭据类发现在层 B1 忠实保留代码位置与结构标记，仅字面值经脱敏器遮蔽。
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
| **长窗口注意力衰减** | 当单元高达 10 万+ token 时，模型漏看与敷衍填表率陡升 | 将单元上限硬压在 **clamp(窗口×20%, 20k, 50k)**（目标 25k～40k；小窗口宿主 fail-closed 拒审），并用例外申报 + `G1` 硬拦截替代无效自我声明 |
| **超长行/大文件切片爆炸** | 压缩脚本或单行超长文本按纯行数切分后会反复触顶溢出并截断尾部 | 字符容量对齐的贪婪批 `continuation` + 并行平铺 + 单单元拆批封顶（防无限裂变失控） |
| **高候选密度引发验证饥饿** | 安全密集模块触发超预期候选，普通排队会让 Verify 预算先期枯竭 | 桶 2 物理隔离绝不挪用 + 首批校准后对低优 Hunt 实施背压降速 + `--top-up` 按比例联动追加 |
| **SQLite 并发写竞争** | 多进程交错写易锁库；长跑意外强杀易留陈锁或坏投影 | `driver` 单写者集中入库；`in-session` 采用短锁有界退避 + `BEGIN IMMEDIATE`；`run` 遇陈锁按 PID 活性自动回收，非损伤性视图坏可 `salvaging` 重放 |

### 4.2 可扩展性策略（Scaling Strategy）

1. **仓库规模纵向/横向扩展（S → M → L → 500 万行+ XL）**：
   - S/M 规模（50 万行以下）默认直接单 Run `exhaustive` 或 `tiered`；L 级启用 `tiered` + `T3` 合批分诊即可在一次 Run 内维持完整跨模块邻域索引。
   - **XL 级（500 万行以上）**：优先单 Run `tiered` 保持全局连线；必须切分运维窗口时，通过 `prepare --snapshot-from` 一次冻结全仓快照供各组件分区 Run 零重采共享（COW 挂载），并用 `--link-prior-run` 按**同一 `snapshot_id`（即全局根哈希一致）**校验并摄取前序导出 `chain-export.json` 接续跨组件数据流；**由跨运行衔接边支撑的发现初始为 `E1`，必须经本 Run verifier 独立确认后才可升至 `E2`**（与 `finalize --adjudicate` 同一"受控外部事实"哲学），分区覆盖按组件以 `snapshot_total`/`plan_scoped_total` 双分母分列。
2. **语言与技术栈生态扩展**：保持 15 语言内核精简，新框架规则按独立可选扩展包接入；解析能力通过 `registry/probes.json` 接入更多只读本地工具逐步把语言从 `heuristic_regex` 推高到 `tool_assisted`/`ast_exact`。
3. **规范与知识演进纪律（防旁路补丁与目标污染）**：禁止以追加勘误补丁的方式并存冲突设计——机制变更必须直接收敛修订本规范与权威 Schema 并清理过期条目；真实审计暴露的 Skill 缺陷先归档至本地 `report/lessons.md`，抽离为跨仓通用规则并经**纯虚构合成夹具**回归与泄漏词清零检查后方可进入公共载荷。

### 4.3 风险评估矩阵与五层发布验证门槛

#### 一、 核心风险与缓解预案

| 风险类别 | 具体风险场景 | 缓解与兜底机制 |
|---|---|---|
| **同源推理误判** | `hunter` 与 `verifier` 使用同款大模型产生系统性一致错判并获 `E2` | 强制独立尝试 + 强锚点符号词元核验 + 高危优先异构模型或反向挑战第二意见 |
| **S1 基线误导放行** | 恶意注释或默认配置诱导 S1 产出过宽的全局守卫基线 | S1 全局守卫强制挂钩抽样证伪任务；未经证实守卫不得单独用于 S2 放行 |
| **宿主参数/日志不稳** | CLI 升级破坏参数契约，或目标模型未提供工具调用日志/用量 | `doctor` 能力变更即失效拦截；所有未知维度标 `unknown`/`null`，剥离 `x-*` 保格式纯净 |
| **二段提示注入 & 探测越权** | 目标仓恶意字符串经 Hunter 注入 Verify；`javac`/`go list`/`ctags` 加载仓内恶意插件 | `<untrusted_derived>` 定界隔离；`probes.json` 强制禁插件/离线/无配置参数档 |
| **盘满/意外强杀损坏** | 运行目录损坏导致 `corrupt` 丢失全跑成果，或共享硬链接被特权进程穿透 | `resume --salvage` 凭事件账本重建（降级标注）；非 COW 特权环境禁止硬链接并复核根哈希 |

#### 二、 五层独立验证架构与发布红线

所有宣称的能力必须通过以下五层验证后才可从 `unknown` 转正发布（严禁以文档叙述或纯 mock 替代真实宿主证据）：

1. **确定性单测与契约交叉测试**：覆盖**流式清点、三档索引行并集**、sub-20k 合包、指纹计算、**`I×X` 定级矩阵穷举**、三桶竞争与黄金报告；**所有 Schema 必须有真实生产者与校验器全覆盖，消灭不运行校验的死契约**；CI 对未登记事件/Schema/探测安全档以及**非法 `E1/E2/E3` 转移（如 `rejected+E3`、无 S4 写 `E3`）、旧 `generation` 提交与重复幂等键**一票否决（`registry/` 清单闭环）。
2. **故障注入与并发恢复测试**：覆写事务前后/重命名前后崩溃、超长行溢出、**畸形 JSON 输出**、限流静默退出、双 `run`/`resume` 排他拒启（及长锁存在时 `finalize` 拒启）、`control/` 收件箱单 tick 消费、特权/非特权共享快照侧写拦截与 `salvaging` 重建。
3. **安全对抗诱捕测试**：路径穿越、符号链接逃逸、`Prompt Injection` 与 `<untrusted_derived>` 二段注入、**探测工具诱导对抗夹具（恶意 `.ctags.d/*.ctags` 下行为与无配置基线一致；恶意 `META-INF/services` processor 不产生金丝雀文件；依赖未缓存离线 `go list` 干净降级且无网络拨号；探测前后目标树散列/`mtime` 不变且临时目录外写被拒）**，以及**已知秘密样本的层 B1/B2 脱敏防线验证**。
4. **合成 150 格与隔离真实留出评测**：验证正例命中 ∧ 反例零误报 ∧ 无过拟合，并**按索引保真度（`ast_exact`/`tool_assisted`/`heuristic_regex`）分层发布真实检出率、误报率、待验证占比与实际消费成本**。
5. **双 CLI 真实端到端矩阵**：实测已声明支持的 Claude Code / Codex 版本、`driver` 与 `in-session`、认证与用量遥测；任一关键能力未知则明示不支持或阻断对应承诺。
