# polyglot-audit 系统开发需求规格（v2.1）

> **文档元信息**
> - **系统版本**：`v2.1`（对应设计基线：[SYSTEM_DESIGN_V2_1.md](SYSTEM_DESIGN_V2_1.md)）
> - **文档定位**：将 v2.1 系统设计导出为面向工程实施、并行开发与五层验收的可派工、可测试、双向可追溯**系统开发需求基线**；取代早期分散的 [SYSTEM_REQUIREMENTS.md](SYSTEM_REQUIREMENTS.md)、[SOFTWARE_DEVELOPMENT_REQUIREMENTS.md](SOFTWARE_DEVELOPMENT_REQUIREMENTS.md) 与 [DETAILED_DEVELOPMENT_REQUIREMENTS.md](DETAILED_DEVELOPMENT_REQUIREMENTS.md)。
> - **效力与裁决**：本文件是设计基线的下游派生需求，**不含独立效力**——与 `SYSTEM_DESIGN_V2_1.md` 冲突时一律以设计基线为准；允许对设计条款做**实现细化**（须在条目内以〔实现细化〕标注），**不得引入设计基线之外的新机制**——新增机制必须先回写设计基线、经其修订后方可在此登记。
> - **前置红线**：需求状态为**待实现/待验收**。任何宣称受支持的能力（宿主隔离、CLI 版本、用量遥测、索引保真度、检出与成本 SLO）在对应实测验证通过前一律视为 `unknown`，严禁以文档描述、mock 或固定响应测试替代真实宿主与对抗测试证据。
> - **安全约定**：本文所有示例、测试用例与合成夹具必须使用纯虚构标识，严禁写入任何真实被审计仓库名称、路径、源码片段或结论。

---

## 1. 开发约束、责任域与工程里程碑

### 1.1 不可逾越的工程硬约束

| 约束维度 | 强制要求 | 设计依据 |
|---|---|---|
| **运行时零第三方依赖** | 核心工具包（`auditkit` 与 CLI/MCP 入口）100% 采用 **Python 3 标准库**实现；禁止要求被审宿主环境通过 `pip` 安装第三方包 | [§1.4 一/1](SYSTEM_DESIGN_V2_1.md) |
| **机制预算红线（机读强校验）** | CLI 核心子命令 `≤ 12`；领域事件枚举 `≤ 16`（当前锁定 15 个）；顶层权威 Schema `≤ 8` 份（`registry/` 不占业务名额）；`SKILL.md ≤ 200 行 / 12 KB`；单模型任务最小源码粒度 `≥ 20k token` | [§1.4 一/3](SYSTEM_DESIGN_V2_1.md)、[§3.2 五](SYSTEM_DESIGN_V2_1.md) |
| **一处定义、同源派生** | 每类交换数据仅存一份顶层权威 JSON Schema；CLI 校验、MCP 接口、任务包内嵌 `output_contract` 与状态归约同源派生；全覆盖校验消灭“不运行的死契约” | [§1](SYSTEM_DESIGN_V2_1.md)、[§3.2 五](SYSTEM_DESIGN_V2_1.md) |
| **信任边界单向封闭** | Skill 载荷绝对只读；严禁任何运行产物自动回写载荷；目标源码、衍生自由文本与本地仓配置一律不可信 | [§3.1 一](SYSTEM_DESIGN_V2_1.md) |
| **缺失观测禁止伪造** | 无法获得的外部用量或日志指标一律记录 `null` 并注明原因，严禁以 `0` 填充或丢弃设计指标 | [§1.4 二](SYSTEM_DESIGN_V2_1.md)、[§3.4 五/2](SYSTEM_DESIGN_V2_1.md) |

### 1.2 责任域划分（Parallel Ownership）

为便于多人或多 Agent 并行开发且避免文件写冲突，沿用清晰的子域责任边界：

| 责任域 | 职责范围与交付边界 |
|---|---|
| **`CON`（契约与门禁）** | 8 份权威 Schema、`x-*` 剥离转换器、3 份 `registry/` 注册表、标准库 Schema/语义校验器、`G0～G4` 机械门禁框架 |
| **`SNP`（快照与静态前端）** | 三根与非本地 FS 校验、只读快照冻结与 COW/非特权硬链接复用、三档 `SyntaxIndexProvider`、双分母清点、覆盖策略、`sub-20k` 合包与大文件切块 |
| **`LED`（账本、锁与预算）** | SQLite WAL 15 事件账本、11 态 Run 状态机、`BEGIN IMMEDIATE` 单事务提交、`long`/`short` 三级 `flock` + `control/` 收件箱、三桶隔离与背压、`salvaging` 恢复 |
| **`HST`（宿主探测与引擎适配）** | `doctor` 能力与探测基线、Claude/Codex `driver` 适配器、传输级剥离、双流故障分类与熔断暂停、`in-session` 不可变 `claim.json`、MCP 四工具服务 |
| **`ANA`（S1～S4 分析流水线）** | S1 框架导引与全局守卫抽样证伪、S2 ~4k 分段提示与防空包/并行 `continuation`、S3a 批量邻域连接与去重、S3b Verify/`E1-E3`/`I×X`/`--adjudicate`、可选 OS 沙箱 `S4` |
| **`KNW`（知识工程与治理）** | 15 语言生命周期索引、信号三查门禁、卡片六检与 `knowledge/registry/apis.json`、第三方框架扩展包、`lessons.md` 通用化抽象与零泄漏治理 |
| **`RPT`（覆盖、报告与自审）** | 五层覆盖单一纯函数、S5 机械报告渲染（固定卡片/双语/多代原子发布）、层 B1/B2 敏感脱敏与精准词元滤波、S6 `SKILL-REVIEW.md` 指标与 `portable.json` |
| **`INT`（入口、CLI 与发布集成）** | `SKILL.md`（≤200行/12KB）、`guide`/`audit` 分流、12 个 CLI 子命令装配、全链路串联、运维与发布准入清单汇总 |
| **`QAV`（独立五层验证与评测）** | 第 1～5 层独立测试套件、故障注入、安全对抗与探测诱导金丝雀夹具、150 格合成与留出语料评测台、双 CLI E2E 矩阵与 SLO 实测报告 |

### 1.3 工程里程碑与依赖路径（Milestones DAG）

```mermaid
flowchart LR
    M0["M0 契约、注册表与探测基线<br/>(CON + HST probes)"] --> M1["M1 安全边界与持久化底座<br/>(SNP + LED + CON gates)"]
    M0 --> M2["M2 双引擎接入与 CLI/MCP<br/>(HST + INT 12 CLI/MCP)"]
    M1 --> M2
    M1 --> M3["M3 S1-S4 流水线、知识与 S5-S6<br/>(ANA + KNW + RPT)"]
    M2 --> M3
    M3 --> M4["M4 五层验证、对抗诱捕与发布准入<br/>(QAV + INT)"]
```

| 里程碑 | 阶段目标与完成判定（Exit Criteria） |
|---|---|
| **`M0` 契约与探测基线** | 8 份权威 Schema、3 份 `registry/` 注册表、标准库 Schema 校验器、`x-*` 剥离器及 `doctor` 只读探针框架开发完毕；注册表穷举 CI 反例夹具就位 |
| **`M1` 安全隔离与持久化底座** | 三根与非本地 FS 检查、S0 快照采集/复用、三档 `SyntaxIndexProvider`、`events.db`、三级 `flock` + `control/`、三桶预算、`salvaging` 与 `G0～G4` 门禁完成 |
| **`M2` 宿主适配与接入层** | `driver` / `in-session` 非对称引擎、`attempts/<attempt_id>/claim.json`、`mcp` 四工具、12 个 CLI 命令、`guide`/`audit` 分流与精简 `SKILL.md` 集成完成 |
| **`M3` 核心审计流水线与知识报告** | S1～S4 全流水线、`I×X` 定级、`--adjudicate`、15 语言信号与卡片双门禁、`REPORT.md` 机械派生、层 B1/B2 精准脱敏与 `SKILL-REVIEW.md` 完成 |
| **`M4` 独立五层验证与发布裁决** | 统一运行第 1～5 层完整验证与对抗诱捕测试、完成双 CLI 矩阵、150 格正反例与留出评测及 SLO 核算，未闭环能力一律标 `unknown` 并缩减承诺边界 |

---

## 2. 系统开发需求规范清单（`SDR21-001` ～ `SDR21-043`）

### 域 A · 契约、Schema、注册表与门禁框架（`CON`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-001`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M0` / — | 将系统全部交换格式收敛为 **8 份顶层权威 JSON Schema**（`$defs` 内嵌全部子对象）：`run_config`、`run_state`、`snapshot_manifest`、`unit`、`task_spec`（`Recon`/`Hunt`/`Verify`/`Prove`、`claim`/`output_contract`、`x-untrusted-derived: true`）、`worker_result`（`Candidate`/`Frontier`/`SinkProbe`/`Guard`/`Usage`/`Coverage`/`cards_cited`/`unexamined_categories`·`skipped_ranges`/`ValidationLog`、Hunter 自由文本 `x-untrusted-derived: true`）、`finding`（四裁决、规范 `E1/E2/E3` 定义与转移、`fingerprint`、`Rating`/`Provenance`/`ProveRecord`）、`dossier_export`（`chain-export.json`/`portable.json`）。 | 顶层 Schema 文件总数 ≤ 8；每份 Schema 均有唯一真实生产者与调用链校验器，无未运行的“死契约”；缺必填字段/未知关键字示例均被拒。 |
| **`SDR21-002`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md)、[§1.4 一/1](SYSTEM_DESIGN_V2_1.md) | `M0` / `SDR21-001` | 基于 Python 标准库实现通用 JSON Schema 校验器，并在下发宿主 `--json-schema`/`--output-schema` 前构建确定性 `x-*` 剥离器：校验器加载时显式放行并忽略 `x-*` 注解键，下发前剥离全部 `x-*` 键使宿主只见纯净 Schema。 | 黄金交叉测试：正例与反例同一批样本在**剥离 `x-*` 前后校验结论 100% 一致**；未支持非 `x-*` 未知关键字直接报错拒绝而非静默忽略。〔实现细化〕"非 `x-*` 未知关键字报错拒绝"为需求侧细化——设计基线仅规定放行 `x-*` 注解，对其余未知关键字的处置以本条为准。 |
| **`SDR21-003`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M0` / `SDR21-001` | 交付 `registry/` 目录下三份机读注册表（不占业务 Schema 名额）及对应 CI 硬检查：① `registry/schemas.json`（8 份 Schema 生产者/消费者/校验入口）；② `registry/events.json`（锁定 15 个标准领域事件枚举、载荷字段、触发点与投影归属）；③ `registry/probes.json`（外部只读探测工具 `argv_profile`/`argv_deny`/`env_profile` 及四不变量 `no_target_exec`、`no_network`、`readonly_plus_tmpdir`、`resource_caps`）。 | CI 读取注册表强卡计数（事件 ≤ 16、Schema ≤ 8）；代码或反例中出现**未登记事件类型、未登记 Schema、未配安全档的探测工具或透传额外旗标**时 CI 一票否决。 |
| **`SDR21-004`** | [§3.3 三/3](SYSTEM_DESIGN_V2_1.md) | `M0` / `SDR21-001` | 实现 Finding 语义与等级转移唯一校验入口：① 裁决×等级封闭枚举校验（`confirmed→{E2,E3}`、`needs_validation→{E1}` 必附封闭 `blockers` 与 `validation_plan`、`rejected→{E1,E2}` 永不 `E3` 且需可核验反证锚点、`unverified→{E1}`）；② 初始 `E1`，单调晋升（`E1→E2` 需 `verify_attempt_id != hunt_attempt_id` + 语义强锚点存在且含符号词元 + 逐跳证据；`E2→E3` 仅限存在 S4 `prove/<id>.json`）；③ 因子/理由缺失统一经唯一收口回落 `E1`，禁止 `E3` 直降与旁路直写 Findings；④ 计算确定性去重指纹 `sha256(issue_id+"\|"+normalized_sink_path+"\|"+normalized_sink_symbol+"\|"+source_kind)`。 | 反例测试必拒：`rejected+E3`、`confirmed+E1`、无 S4 记录直写 `E3`、同 `attempt` 自审自批、锚点行不存在或不含符号词元升 `E2`、`needs_validation` 缺 `blockers`/`validation_plan`。 |
| **`SDR21-005`** | [§3.4 四](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-004` | 实现 `G0～G4` 可程序化门禁引擎：① `G0` 核查三根、快照散列/共享索引、显式排除依据、覆盖模式（`exhaustive`/`tiered`）与 `plan_scoped_total`/三桶预算自洽；② `G1` 以 `plan_scoped_total` 逐个对账**原始计划单元**终态与 `context_supplied` 并集，剔除 `cont:` 子批计数膨胀，任何未消化 `skipped_ranges`/`unexamined_categories`/溢出阻断 `complete`（标 `incomplete(analysis_gap)`）；③ `G2` 核查 `total_verify_tasks == verified_done + quarantined + unverified_on_halt`（`complete` 强要求 `unverified_on_halt == 0 ∧ in_flight == 0`；`incomplete` 允许 `unverified_on_halt > 0` 并附明原因）、`confirmed` 合法性及高危第二意见裁决；④ `G3` 同 `report_generation_id` 与 ledger `revision` 对账、`salvaging` 强制标 `salvaged_from_corrupt` 且禁判 `complete`；⑤ `G4` 校验 `skill-review/` 完整性（缺失按 `null` 注原因）、层 B1 无明文密钥字面值残留、层 B2 `portable.json` 始终落盘且零私有名/零自由文本/默认锁外传。 | 每个门禁均配套至少 1 个通过夹具与多组精准定位失败原因的必失败反例（含 `cont:` 凑数掩盖未审单元、高危缺第二意见、`salvaging` 伪判 `complete`、B1 密钥残留与 B2 私有名泄漏）。 |

### 域 B · 物理安全边界与三档敏感隔离（`SNP` / `INT` / `HST`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-006`** | [§3.1 一](SYSTEM_DESIGN_V2_1.md)、[§1.5](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-001` | 在 `prepare` 与路径访问统一入口实现**三根物理分离与单向封闭检查**：解析规范真实路径校验 `<run-dir>/` 严格位于 Skill 载荷目录与目标代码目录路径树之外；防御路径别名、目录穿越与符号链接逃逸；检测 `<run-dir>/` 所在挂载点，**明确拦截不受支持的非本地 POSIX 文件系统（NFS/SMB）**；确保运行期载荷只读且无任何从运行结果自动回写 Skill 资产的通道。 | 将 `<run-dir>` 设在目标仓库/载荷内部、`..` 穿越、符号链接指向外部文件及模拟 NFS 挂载均立即报错拒启；正常独立本地路径通过。 |
| **`SDR21-007`** | [§3.1 一/2](SYSTEM_DESIGN_V2_1.md)、[§3.3 三/3](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-001` | 实现**目标文本与上游派生自由文本双定界引擎**：提示包渲染器将所有源码片段与仓内派生文件包裹进 `<untrusted_code>`；并依据 Schema 上的 `x-untrusted-derived: true` 字段注解，将源自 Hunter 的自由文本（`note`、`guard_analysis`、`impact_claim` 等）自动包裹进 `<untrusted_derived>`；所有无头 Worker 强制在独立空任务目录 `cwd` 下启动。 | 对包含 `AGENTS.md` / `.claude` 恶意指令及 Prompt Injection / Hunter 二段诱导语句的夹具，验证渲染包定界完整、指令不越界逃逸、工作目录不自动加载仓内设置。 |
| **`SDR21-008`** | [§3.1 三](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-001` | 落地**三档数据敏感分区模型**：① 层 A（`run.json`、`events.db`、`lock`、`control/`、`snapshot/`、`inventory/`、`plan/`、`recon/`、`tasks/`、`candidates/`、`findings/`、`prove/`）原样保存证据但不写入宿主凭据/口令（且 `driver` 不落盘 `claim.json`）；② 层 B1（`report/*` + `skill-review/SKILL-REVIEW.md`）忠实保留合法目标路径/函数名及漏洞结构，仅通过脱敏器遮蔽密钥/Token 字面值，`lessons.md` 与 `SKILL-REVIEW.md` 禁止跨仓导出；③ 层 B2（`skill-review/portable.json`）在每次 `finalize` 始终匿名生成落盘，外传/导入通道默认锁闭。 | 已知硬编码密钥样本在 B1 输出位置与凭据标签完整保留而明文值归零遮蔽；B1 不因存在目标文件路径报错；尝试将 `lessons.md` 或未经确认 `portable.json` 外传时被默认锁拦截。 |

### 域 C · 能力探测、双引擎与通信接口（`HST` / `INT`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-009`** | [§3.1 二](SYSTEM_DESIGN_V2_1.md)、[§3.2 四](SYSTEM_DESIGN_V2_1.md) | `M0` / `SDR21-003` | 实现 `doctor` 纯只读能力探测器与四维矩阵（文件写入/路径、命令执行/联网、目标配置隔离、MCP 非沙箱声明）：逐一实测 Python 版本、静态解析前端工具（按 `probes.json`）、Claude Code 与 Codex CLI 支持版本；每项严区分 `enforced`/`mitigated`/`unknown`，禁止静默降级；CLI 升级须重探；当核心隔离维度（写入/执行/网络）任一为 `unknown`/`mitigated` 时，`prepare` 须要求 `RunConfig.safety_acceptance.user_approved = true`，否则以 `SafetyApprovalRequiredError` 拒绝建 Run，并在报告首页逐维警示〔实现细化：当前按保守默认能力卡判定，不读取 `doctor --probe` 实测结果〕；内置 2026-11 两条实测反例回归测试；`doctor` 须以 `mcp_os_sandbox` 能力项披露同 UID 子 Agent 互读缺口。 | 无真实 CLI 或探针失败时能力矩阵保持 `unknown`，缺 `safety_acceptance.user_approved` 的 `prepare` 被拒；模拟“忽略用户级配置导致丢认证”和“默认权限模式无头被拒”均被探针准确检出而不误标 `enforced`。 |
| **`SDR21-010`** | [§1.1](SYSTEM_DESIGN_V2_1.md)、[§1.4 一/3](SYSTEM_DESIGN_V2_1.md)、[§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-006` | 编写并集成轻量化入口 `skill/SKILL.md`（严格 **≤ 200 行 / 12 KB**，零长循环调度文案）与 `guide` / `audit` 分流控制器：`guide` 基于方法与知识库直接问答且永不创建运行目录或写账本；面对空输入、过短或缺少明确分析动作词的模糊请求先返回澄清问题，绝不静默启动高消耗全仓流水线。 | 静态检查 `SKILL.md` 行数与字节数严格低于红线；测试 `guide` 模式与模糊指令均不创建 `<run-dir>` 或 `events.db`。 |
| **`SDR21-011`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-001` | 冻结并实现 **12 个标准 CLI 子命令**：`guide`、`doctor`、`prepare`（支持 `--snapshot-from`、`--link-prior-run`、可重复的 `--framework-pack <dir>`）、`run`（支持 `--host`、`--concurrency`、`--task-timeout`、`--max-tasks`、`--max-verify-tasks`、`--enable-s4`）、`next`、`submit`（支持 `--attempt`、`--status failed`、`--dry-run`）、`status`、`pause`（支持 `--reclaim` 立即释放活跃 `in-session` 租约）、`resume`（支持 `--salvage`、`--top-up bucket=N`、`--cede-verify N`）、`finalize`（支持 `--adjudicate`）、`report`（支持 `--export sarif\|csv\|portable\|chains`）、`mcp`。除 `mcp` 外统一支持 `--format json\|human`〔实现细化：`mcp` 的 stdout 承载 JSON-RPC 帧，仅接受 `--format json`〕；取消独立 `start`〔实现细化：延续 v2.0 收敛约定，仅保留 `next` 直接置 `in_flight`〕；凭证仅走 `stdin` 或隔离文件，禁止经 `argv` 传递。 | CLI 契约测试：子命令总数 `== 12`；非法命令、越界参数与试图经 CLI 参数传递 token 均返回非零退出码；`--dry-run` 不产生任何 DB 或文件副作用；`pause --reclaim` 可立即回收未及时提交的 `in-session` 租约。 |
| **`SDR21-012`** | [§3.2 一/四](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-002`, `SDR21-009` | 实现 **`driver` 主引擎调度循环与双宿主 CLI 适配器**：采用无墙钟租约、单写者集中入库与进程组超时强杀；AIMD 动态并发控制；封闭标准输入流（大包经专用管道写入并关 EOF，探针绑 `DEVNULL`）；**只读与目录隔离参数为适配器必选默认参数、每次调用必下发**（Claude `--tools Read,Grep,Glob`/`--permission-mode dontAsk`/`--setting-sources user`；Codex `--sandbox read-only`/`-C`+绝对路径），其余为按需参数（Claude `--print`/`--output-format json\|stream-json`/`--json-schema`/`--add-dir`/`--resume`/`--max-budget-usd`/`--model`/`--effort`；Codex `codex exec --json`/`-o`/`--output-schema`/`codex exec resume`/超时+token 兜底/`-m`/`-c`）；两宿主适配器满足同一 `DriverAdapter` 协议；下发 Schema 前剥离 `x-*`；采集结果内 `usage` 块并按 `exact`/`estimated`/`unavailable` 阶梯诚实标注（无块即 `USAGE_UNKNOWN`，不编造计数）〔后续扩展：费用、上下文窗口与子 agent 统计当前基线未采集，记录于矩阵 `residual_gap`；采集须先扩展权威契约 `worker_result` 的 `$defs/usage`（`additionalProperties:false`）并在真实宿主核实字段名，未核实前不编造〕。 | 在独立任务 `cwd` 模拟大包 stdin EOF、超时进程组强杀、AIMD 升降窗、剥离后 schema 下发及用量 envelope 提取；**`run` 构造的生产适配器 argv 必含上述只读必选参数**；无真宿主通过前不得宣称对应 CLI 版本受支持。 |
| **`SDR21-013`** | [§3.2 四/2-3](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-012` | 实现**传输层剥离提取与双流故障温和熔断**：允许剥离代码围栏与前后散文包裹提取 JSON，**严禁做业务语义修复**（缺字段/错键/错态立即拒收，记录原始被拒载荷到 `tasks/<id>/validation.json`，原会话 `--resume` 有界修正或重排：每个 attempt 至多 2 轮修复，第 3 次拒收即按可重试失败结束该 attempt、释放额度并重排任务；任何拒收〔含事务内回调拒收〕回滚后均写 `validation.json` 并记 `rejection_count`/`repair_rounds_used`/`max_repair_rounds`/`requeued`）；联合 `stderr ∪ stdout` 分类故障（认证失败等不可重试，无明确诊断签名的异常退出默认判可重试防误杀；限流走分钟级退避日程并钳制指数上界）；连续失败触发全局熔断时将 Run 幂等置为 `paused` 并重排受波及任务，**严禁级联批量隔离**。 | 注入半截围栏 JSON、语义缺键、认证错误、`stderr` 无签名异常退出与触发熔断，验证缺键不被自动补全、原始文本入 `validation.json`、同一 attempt 第 3 次拒收后任务重排且额度释放、Run 安全置 `paused` 且不丢任务/不 mass-quarantine。 |
| **`SDR21-014`** | [§3.2 一/二](SYSTEM_DESIGN_V2_1.md)、[§3.4 二/1](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-016`, `SDR21-018` | 实现 **`in-session` 协同引擎与按 `attempt_id` 不可变凭证隔离**：仅 `in-session` 启用短独占事务租约；`next` 事务分配 `attempt_id` 与递增 `generation`，直接置 `in_flight`，凭证只写一次至 `tasks/<task_id>/attempts/<attempt_id>/claim.json`（权限 `0600`，含 `attempt_id`/`generation`/`claim_token`/时限，**永不覆写旧文件**），stdout 仅返回 `task_id`、`attempt_id` 与包路径（绝不含 token）；`submit --attempt <attempt_id>` 核对对应文件与当前代次；超时重派旧尝试置 `expired`，迟到提交返回 `STALE_ATTEMPT`；支持与 `driver` 非对称切换（`driver` 停即切；`in-session` 须先 `pause` 待租约收敛/过期再切回 `driver`）；文档与状态明示多子 Agent 共享 UID/stdio MCP 时的隔离依赖宿主/OS 沙箱。 | 并发领取、超时重派生成第 2 代 `claim.json`、模拟迟到子 Agent 提交旧 `attempt_id` 必得 `STALE_ATTEMPT`；活跃租约期尝试热切 `driver` 被拒；同 attempt 同摘要重放返回原回执（不新增事件），同 attempt 不同摘要提交必被拒收保留原投影并告警（`CONTENT_CONFLICT`〔实现细化：错误类命名〕）。 |
| **`SDR21-015`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-014` | 实现面向 `in-session` 的 **MCP stdio JSON-RPC 2.0 服务**：仅暴露 4 个固定工具（`next`、`submit`、`status`、`read_artifact`）；与 CLI 共用底层事务服务层（`next`/`submit` 同样遵循 `claim_token` 不回显原则）；**`read_artifact` 严格按 `artifact_id` 查 `artifacts` 表读取已发布工件，严禁根据任意相对路径读取未发布文件或 `events.db`**；明确声明 MCP 非安全沙箱。 | 反例测试：请求读取 `events.db`、相对路径穿越文件、`claim.json` 或未发布临时文件均被拒；`next`/`submit` 返回结构与 CLI 完全一致。 |

### 域 D · 事件账本、原子提交、三级并发锁与预算恢复（`LED`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-016`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md)、[§3.4 一/二](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-003` | 构建 SQLite WAL 单事件账本 `events.db`：支持且仅限于注册表锁定的 **15 个标准领域事件**；实现 **11 态** Run 生命周期状态机迁移守卫（`preparing`/`prepare_failed`/`ready`/`active`/`paused`/`adjudicating`/`salvaging`/`finalizing`/`complete`/`incomplete`/`corrupt`，共 20 条合法迁移边（另含 `[*] → preparing` 入口；与 SD §3.4 一状态图逐边一致，含 `paused→paused` 幂等再暂停与 `paused→corrupt` 暂停期篡改入口，由 `tests/contracts/test_design_doc_consistency.py` 比对））；`TaskQueue` 收件端按全库统一规范化 JSON 规则自行重算 SHA-256，严禁盲信调用方上送摘要；同时实现：① 连接参数固定 `journal_mode=WAL`、`synchronous=FULL`、`foreign_keys=ON`，`busy_timeout` 与短锁退避对齐〔实现细化〕；② `task_key` 入队幂等——同键同 payload 返回原 TaskId，同键不同 payload 报冲突拒入（对应 `CONTENT_CONFLICT`〔实现细化：错误类归属〕）；③ `claims` 表仅存 `token_sha256`/generation/时限，绝不落明文 token〔实现细化〕；④ 打开 `schema_version`/`skill_version`/`knowledge_version` 不匹配的旧格式或未来版本 Run 直接报错拒绝（对应 `VersionMismatchError`〔实现细化：错误类归属〕），严禁静默迁移。 | 测试每条合法迁移与非法跨态迁移拦截；重放全部领域事件与视图投影完全一致；窜改 JSON 摘要或占位摘要提交均被服务端重算拦截；同键异 payload 入队被拒；不匹配版本的 `run.json` 打开报错且无任何静默改写。 |
| **`SDR21-017`** | [§3.4 二/1-2](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-016` | 实现**单事务结果包络与多代原子发布**：① 每次合法 `submit` 将任务 `done`、登记 `coverage_intervals`、工件引用与派生连接/Verify 入队封装在**同一个 SQLite `BEGIN IMMEDIATE` 事务**内，任一步异常整体回滚；② 卷宗与报告文件先写临时文件、`fsync` 后同一文件系统内原子 `rename` 到位，随后在 `artifacts` 表对同一 `relative_path` 幂等清理旧行并插新行（带单调递增 `report_generation_id`）。 | 在扇出阶段、文件 `fsync` 前、`rename` 后及 DB 入库前分别注入进程崩溃，验证无“主任务 done 但下游未入队”的状态撕裂、无混合两代产物或孤儿半写文件。 |
| **`SDR21-018`** | [§3.2 三](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-016` | 实现 **三级 Run 级互斥锁（`lock`）与控制收件箱（`control/`）**：锁载体使用 `flock(LOCK_EX\|LOCK_NB)` 记录 `holder PID + 启动时间 + 持锁类型（long / short）`，加锁前 `kill(pid, 0)` 自动清理崩溃陈锁；① **级 1 `long`**：仅 `run` 循环持有，所有 `run`/`resume`/`resume --salvage`/`finalize` 遇活跃 `long` 锁立即非阻塞拒启并报 holder PID；② **级 2 `short`**：仅对齐写事务 `BEGIN IMMEDIATE` 窗口（无长锁下的 `finalize`/`resume`〔含 `--salvage`〕及 `in-session` 的 `next`/`submit`），遇同级 `short` 锁做与 `busy_timeout` 对齐的有界短退避重试；③ **级 3 零持有收件箱**：`pause`、`resume --top-up bucket=N` 与 `resume --cede-verify N` 遇活跃 `long` 锁时向 `control/` 原子投递请求立即返回，由当前 `driver` 在下一派发 tick 事务内消费；无长锁时取 `short` 锁直写；只读命令（`status`/`report`/`guide`/`doctor`）永不取锁。**铁律：账本写入仅发生于当前锁持有者事务内。** | 并发验证：双 `run`/`resume` 拒启、活跃 `run` 期执行 `finalize` 拒启、活跃 `run` 下 `pause`/`--top-up` 秒返回并在单 tick 内事务生效、同毫秒并发 `next`/`submit` 短退避不碰撞报错、无长锁时 `resume` 取 `short` 锁并在同级锁后有界退避、杀进程留死锁可自动清理回收、只读命令不被写锁阻塞。 |
| **`SDR21-019`** | [§3.2 五](SYSTEM_DESIGN_V2_1.md)、[§3.4 三](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-017`, `SDR21-018` | 实现**三桶隔离预算器与动态候选密度背压**：由于宿主暂不可跨端硬强制单次 token 限额（token 仅作可观测软告警），在 `tasks` 硬维度分设互不挪用的三桶——**桶 1（计划配额 + 可配置 `continuation` 折算倍率，单单元拆批封顶）**、**桶 2（Verify 专享保留底座，Hunt 绝对禁占；Hunt 触顶桶 1 时调度器不全局停机，自动转入消费桶 2 直至验证队清空或保留耗尽）**、**桶 3（高危第二意见 + 可选 S4 机动池；默认配额 `max(4, ⌈0.2 × 派发单元数⌉)`、可由 `budgets.bucket_3_escalate` 覆盖；每条发现至多 1 个第二意见任务，由幂等键与 `budgets.max_second_opinion_per_candidate`〔默认 1，设 0 即关闭并记 `second_opinion_pending`〕共同强制；S4 默认关闭，仅 `--enable-s4` 后〔账本记 `authorize_s4`〕在桶 3 内另受 `reserve_s4`/`settle_s4` 强制的 `s4_consumed ≤ s4_limit` 子额度约束）**；实现 `resume --top-up bucket=N`：向桶 1 加额时按当前校准密度联动保留桶 2，**严格保持当前 Run 状态（`paused` 态加额不解除暂停，恢复须不带 `--top-up` 显式调用 `resume`）**；严禁桶 2 残余回流桶 1，只准留存或显式让渡给桶 3（仅由操作者经 `resume --cede-verify N` 触发，要求无桶 1/桶 2 待办、在领或失败任务，原子记一对 `budget_adjusted`〔桶 2 −N、桶 3 +N〕；无自动让渡，默认留存）；`--adjudicate` 使用操作者单批专项增量额度不回扣三桶；首批完成即校准候选率并对低优 Hunt 实施背压降速，待排队 Verify 积压回落至安全阈值以内由 `refresh_backpressure` 解除 Hunt 节流防止饿死。 | 模拟高候选率场景验证 Hunt 停发优先 Verify 闭环并在 Verify 队列消化后解除节流恢复 Hunt；桶 1 耗尽不停机而是继续排 Verify；未配置 `bucket_3_escalate` 时桶 3 默认配额非零且足以容纳高危第二意见；试图桶 2→桶 1 挪用失败；存在桶 1/桶 2 未结任务时 `--cede-verify` 被拒、让渡后账本重放与实时余额一致；超 `s4_limit` 的 S4 预留被拒；`paused` 态执行 `--top-up` 后 Run 仍为 `paused` 且两并发争夺最后一单位额度最多 1 个成功；`next` 领取按桶独立判定——Hunt 桶 1 触顶仅产生 Hunt 类空批次、桶 2 Verify 任务照常可领（防 `in-session` 误饿死）。〔实现细化〕并发额度互斥语义为需求侧测试细化，设计基线未定处以本条为准。 |
| **`SDR21-020`** | [§3.4 一/四](SYSTEM_DESIGN_V2_1.md)、[§3.4 四](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-016` | 实现 **`corrupt → salvaging` 灾难重建路径**：支持经 `resume --salvage` 在核心 append-only 事件页完好可读的前提下从零重放事件重建视图投影与账本索引，并对已引用工件逐一核验 SHA-256；校验通过转入 `incomplete` 并强制标记 **`salvaged_from_corrupt`**，永久禁止判 `complete`；若核心事件页损坏无法恢复则停留在 `corrupt` 并输出故障位置。 | 注入 DB 投影视图损坏（事件表完好）、工件缺失与事件页物理截断三类故障，分别准确收敛为 `incomplete(salvaged_from_corrupt)` 与不可恢复 `corrupt`。 |

### 域 E · S0 不可变复用快照、三档语法前端与规划（`SNP`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-021`** | [§3.3 一/1](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-006` | 实现 **S0 不可变复用快照与双口径分母**：流式采集常规源码文件（**卫生排除 VCS/构建产物/二进制优先级永高于显式 `include`**，二进制只清点严禁建单元或扫信号，**默认不跟随符号链接**），逐文件计算字节级 SHA-256 与行列元信息，按规范路径排序得全局根哈希；同步只读采集 `source_control` Git 仓元信息（非 Git 仓如实记录非 Git 而不阻断），采集前后复查元数据与摘要，**原位变更或磁盘空间不足立即失败中止**；`snapshot_id`（含全局 S0 索引）与 `plan` 范围解耦，**无隐式全局快照仓库——仅存在独立 `<run-dir>/`**；实现 `prepare --snapshot-from <prior-run-dir>`：验核源 Run 清单与根哈希一致后复用（**COW/reflink 首选**；无 COW 时仅在 `euid != 0` 且逐文件清写位校验通过后退回硬链接，特权环境整目录复制或拒复用），挂载模式与校验结果写 `run.json`（删除任一旧 Run 不影响新 Run）；共享挂载下 `resume`/`finalize` 强制复核根哈希防同 UID/特权侧写穿透；同步产出 **`snapshot_total`** 与 **`plan_scoped_total`**；行区间采用 **1-based 闭区间**统一口径（空文件无行区间、CRLF 计一行结束、末尾换行不额外创造空行），切块/覆盖/信号扫描共享同一文本视图约定〔实现细化〕；路径含 C0 控制字符或 DEL 的文件按卫生规则 `hygiene_control_char_path` 排除出快照并记 `control_char_path` 缺口，保证根哈希逐行编码无歧义〔实现细化〕。 | 注入脏 Git、非 Git、同大小同 mtime 改写、采集中变动与磁盘满；验证特权下禁硬链接、非特权硬链接下 Run A 强改文件在 Run B `resume`/`finalize` 时被根哈希复核判 `corrupt`；删除先序 Run 后复用 Run 完整可读；含 CRLF、无尾换行与空文件夹具的行区间口径全部一致；文件名含换行/控制字符的夹具被排除并留缺口，根哈希不受其影响。 |
| **`SDR21-022`** | [§3.3 一/2](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-021`, `SDR21-003` | 实现**三档渐进式 `SyntaxIndexProvider`**：① `ast_exact`（Python 内置标准库 `ast` 提取精确函数/类行边界、参数列表与调用点）；② `tool_assisted`（严格依据 `registry/probes.json` 四不变量构造 `argv`/`env`，**禁透传额外旗标**；优先使用 `universal-ctags` 明确语言矩阵与最低版本号并强制 `--options=NONE` + `resource_caps`；**能用 ctags 不用编译器，仅当 ctags 缺失语言且安全档可执行时允许**——如 `javac -proc:none` deny `-processor*`/`-J*`、`go list` `GOPROXY=off`/`GOSUMDB=off`/`GOTOOLCHAIN=local`/`-mod=readonly -e`，产物限落临时目录；profile 校验不通过拒执行并降级 `heuristic_regex`，工具版本与语言支持集写入 `run.json` 能力矩阵）；③ `heuristic_regex`（括号栈+正则切块，含 ~40 行重叠，报告首页诚实标明低保真语言，不虚称精确函数边界）。 | 同一仓在无工具、仅 ctags、有 Python 环境下分别产出对应等级且均合法写入 `run.json`；透传自定义 `--extra` 参数或 profile 篡改立即拒绝执行。 |
| **`SDR21-023`** | [§3.3 二](SYSTEM_DESIGN_V2_1.md)、[§3.3 三/1](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-021`, `SDR21-022` | 实现**平台条件化语言映射与 S0 框架构造归纳**：`TypeScript` 必加载 `JavaScript` 运行时基座；`C++` 仅命中 C 接口/内存信号时附加载 `C`；`Kotlin`/`Scala` 仅在冻结快照清单含 JVM 构建证据时才展开 `Java`，否则显式标 `platform_unknown`；非目录通用逻辑问题以 `other:<tag>` 平等纳入；同时在 S0 通用扫描归纳路由/控制器注册、全局中间件/过滤器与 DI 入口文件交由 S1。 | 构造纯 Native Kotlin/Scala、混写 TS/JS、含 C FFI 的 C++ 及纯 Spring/Express 路由入口样本，验证映射精准与路由清单自动导出。 |
| **`SDR21-024`** | [§3.3 一/3](SYSTEM_DESIGN_V2_1.md)、[§1.4 一/3](SYSTEM_DESIGN_V2_1.md) | `M1` / `SDR21-022` | 实现**显式双重覆盖策略与甜点区单元划分器**：① **`exhaustive`** 计划范围内 `T1～T4` 全量深读，无提前停机，由预算负责失控刹车；② **`tiered`** `T1/T2` 全量深读，`T3` 强信号邻域按同目录/语言**合批为 `≥ 20k token` 批量分诊单元**（可疑自动提 `T2`），`T4` 仅清点并在覆盖分母单列未深审部分；③ **单元甜点区与小包/大文件切块**：目标 **25k～40k token**（默认 35k，硬上限 **`min(宿主窗口×20%, 50k)`**；`窗口×20% < 20k` 时 prepare fail-closed 拒审——20k 下限优先、不向上抬升〔设计裁决 2026-11-30，回写自 SD §3.3 一/3〕；未探明窗口按 35k 并记 `unknown`）；**`sub-20k` 小单元按同组件/同语言就近合包至 `≥ 20k`**，尾包不足 20k 时并入前包或二分重平衡，仍不足的残余在 `unit.risk_factors` 留痕；≥20k 下限仅约束 Hunt 合包、`T3` 分诊包与连接簇，Recon/Verify/Prove/`continuation` 豁免；超大文件按符号边界切块（重叠 ~40 行并附带符号大纲，识别不出符号退回固定窗口并如实标 `heuristic_regex`）；派发序结合信号密度、路径角色与攻击面（`remote > local > internal`），**Verify 永远高于 Hunt**，跨语言绑定尽量同包。 | S/M/L 规模与微文件集合夹具测试：`T3` 批量单元 `≥ 20k`、`sub-20k` 合包 `≥ 20k` 且 `unit.schema` 记录映射；尾包不足 20k 时被重平衡且两包均落在 `[20k, 硬上限]`；超限大文件行范围并集 100% 完整且无重叠重复计数。 |

### 域 F · 核心分析流水线 S1～S4 与定级（`ANA`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-025`** | [§3.3 三/1](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-023` | 实现 **S1 侦察与全局守卫抽样证伪生成器**：S1 产出目标类型（应用/库/工具脚本/混合）、攻击者模型与全局防线基线（注册锚点、声称范围、例外/`unknown`）；`Recon` 以最高侦察优先级（`priority=40`）先于普通单元入队，若并发窗口内相邻 `Hunt` 槽位先于 S1 完成前拉起，对应提示包显式获注 `"unknown"` 守卫基线而不据此放行；程序随后对 S1 声称的每个“全局生效守卫”自动选择未显式白名单的边缘入口点或绕过模式**派发抽样证伪核验任务**；未经核验证实的守卫仅作参考提示，**S2 不得仅凭其存在静默放行候选**。〔实现细化〕证伪指令经 `task_spec` 的 `hunt_spec.falsification` 对象（`hypothesis`/`mechanism` 标注 `x-untrusted-derived: true`）随任务规格下发并在提示包中以 `<untrusted_derived>` 定界送达 worker；证伪结论经 `worker_result` `$defs/guard` 的可选 `falsified` 布尔字段回写守卫基线事件。 | 对仓内恶意注释诱骗“全接口已鉴权”的样本，验证 S1 后自动派生边缘未鉴权路由验证任务；未经证伪证实前 S2 候选不被自动抑制；`Recon` 先于 `Hunt` 入队且先发并发 `Hunt` 获 `"unknown"` 基线。 |
| **`SDR21-026`** | [§3.3 三/2](SYSTEM_DESIGN_V2_1.md)、[§4.1](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-007`, `SDR21-024` | 实现 **S2 分段提示渲染器、防空包机制与并行有界 `continuation`**：① 固定分段顺序“稳定前置（命中缓存：角色规则 ~250、方法核心 ~450、运行简报 ~500、守卫基线 ~300、同源派生 `output_contract` ~350）+ 动态后置（单元范围 ~800、语言索引 ~1,300、代码片段）”合计约 **4,000 token**；任何段因预算省略留 `omitted_counts`/`packet_overflow`，**禁止静默截断**；② 单片段超单包字符上限时**严禁下发不含 `<untrusted_code>` 的空包或虚报 `context_supplied`**，当即挂起原任务并按冻结 manifest 行宽贪婪切分为**扁平并行**有界 `continuation` 子任务（而非长串行链），受单单元拆批与环保护深度封顶，触顶停裂诚实记 `packet_overflow`。 | 构造 200KB〔实现细化：验证夹具采用 200KB 单行超长样本〕单行压缩 JS 与多段超大文件夹具，验证零空包发出、零静默截断、切分批任务并行非串行链、触拆批上限记缺口并传给 `G1`。 |
| **`SDR21-027`** | [§3.3 三/2](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-026` | 实现 **S2 稀疏回执与例外上报错位处理**：取消全量阴性 `cleared` 枚举填表要求；无发现单元维持 ≤ 1 KB 输出；回执接收强信号处置、完整候选、半链（`Frontier`/`SinkProbe`）、辅助定性 **`cards_cited`** 及例外范围；严格按固定口径消化例外——**`skipped_ranges`（精确行区间）按 `continuation` 策略至多自动拆发 1 次续查（走桶 1、拆批封顶内），`unexamined_categories`（类别声明）不派生续任务**，两者任何残余一律入 `G1` 阻断 `complete`（标 `incomplete(analysis_gap)`）。 | 分别验证无发现回执 ≤ 1 KB、`skipped_ranges` 仅自动续查 1 次（再次跳过则转 `analysis_gap`）、`unexamined_categories` 零自动派生并阻断 `complete`。 |
| **`SDR21-028`** | [§3.3 三/3](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-022`, `SDR21-027` | 实现 **S3a 批量邻域连接与确定性去重**：废除“微连接任务”；对未能按词元级精确配对的 `Frontier`/`SinkProbe`，先利用 S0 全局调用邻域聚簇为 **≥ 20k token** 批量连接单元一次判定；尾部不足 20k 的孤立残余直接作为候选邻域附件并入目标 Sink 的 Verify 包；候选去重严格按 `sha256(issue_id+"\|"+normalized_sink_path+"\|"+normalized_sink_symbol+"\|"+source_kind)` 归并并保留全量来源候选 ID，保留 `other:<tag>`。〔设计裁决〕指纹是发现身份，自动归并键为“指纹 + `source.path`”：同指纹同来源路径自动归并（记 `candidate_deduplicated`）；同指纹不同来源路径双方保留并各自 Verify，仅记 `dedup_suggested` 缺口供人工合并，防止一条攻击路径未经验证被吞并而漏报。 | 测试跨文件 `Frontier`/`SinkProbe` 样本，验证生成 `≥ 20k` 连接批或合并入 Verify（零 `sub-20k` 微连接任务）；同 sink 不同 `issue_id`/`source_kind` 不误合并，跨行号微调指纹稳定且溯源列表完整；同指纹不同来源路径不自动归并、双方均被 Verify 并留 `dedup_suggested`。 |
| **`SDR21-029`** | [§3.3 三/3](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-004`, `SDR21-028` | 实现 **S3b 独立 Verify、抗同源偏置第二意见与 `finalize --adjudicate`**：① Verify 包必注完整待核查结构（原文、`open_questions`、守卫分析、连接边证据；Hunter 文本包入 `<untrusted_derived>`）与同源派生 `output_contract`；② 强制 `verify_attempt_id != hunt_attempt_id` 唯一写入口，禁旁路写 Finding；③ 设 Verifier 单任务越界读文件数（从 `RunConfig` 透传 `verify_max_files`）/跳数及**高危变体搜索**可配置软上限，触顶截断并留痕为 `needs_validation` 或分析缺口；④ 高危（High/Critical）`confirmed` 各派生 1 个第二意见任务（幂等键 `verify:second-opinion:<finding_id>`，上限 `budgets.max_second_opinion_per_candidate`，设 0 即关闭并记 `second_opinion_pending`），策略取 `RunConfig.second_opinion_mode`：默认 `heterogeneous`（`in-session` 下为路由指示，系统无法检测宿主是否真换模型；`driver` 模式单适配器即同模型，除记 `second_opinion_same_driver_model` 缺口披露外并在提示包注入同模型反向挑战引导），单模型环境配置 **`reverse_challenge` 反向挑战视角**（先假定存在全局保护/不可达再找绕过铁证），策略写入任务 spec 与 `output_contract`；一致记 `corroborated`，冲突降级 `needs_validation` 并保留双方（`conflict_demoted`）；⑤ 实现 `finalize --adjudicate`：**先完整校验复核载荷，任一条不合法（含目标不存在、裁决非法或目标已非 `E1`）即整批拒绝且 Run 停留原终态**，校验通过后才进入 `adjudicating`；接入受控只读外部配置/事实与独立增量额度，仅为目标 `E1` 创建独立复核 `verify_attempt` 升至 `E2 confirmed` 或 `rejected`，不改冻结快照与 Hunt 历史并发布新一代报告；中途崩溃滞留 `adjudicating` 时，一次普通 `finalize` 即可收敛。 | 验证缺失待核查结构包不放行；同 `attempt` 被拒；配置较小 `verify_max_files` 时触及阅读/变体文件软上限准确截断并留痕；第二意见 spec 携带所配策略；`driver` 模式 `heterogeneous` 第二意见留同模型缺口并附反向挑战引导；非法复核载荷（含非 `E1` 目标）不改变 Run 状态/revision/报告代次；触发 `adjudicating` 后不改既有快照/Hunt 且成功递升 `report_generation_id`；滞留 `adjudicating` 的 Run 经普通 `finalize` 恢复终态。 |
| **`SDR21-030`** | [§3.3 三/3](SYSTEM_DESIGN_V2_1.md)、[§4.2](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-029` | 实现 **`I(1..4) × X(1..4)` 因子定级矩阵与 XL 跨运行同源衔接**：严格按 4×4 矩阵算出 `calculated_severity` 与 `calculated_urgency`（`P0`–`P3` 规则上限、`needs_validation` 仅算 `V1`–`V3`）；支持受约束调整严重度至多 ±1 档（须记操作者与理由，且重算最终紧迫度）；实现 `prepare --link-prior-run <run-dir>`：按**同一 `snapshot_id`（全局根哈希一致）**核验并摄取前序导出 `candidates/chain-export.json` 作外部证据，跨运行边支撑的发现初始 `E1`、经本 Run verifier 确认方升 `E2`。 | 穷举 16 格 `I×X` 与 ±1 档边界（±2 档/缺理由/对 `needs_validation` 误赋修复紧迫度 `P0～P3` 必失败）；`--link-prior-run` 不同 `snapshot_id` 拒接，同源接入经独立 Verify 前恒为 `E1`。 |
| **`SDR21-031`** | [§3.3 三/4](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-019`, `SDR21-029` | 实现**可选 `S4` 动态复现执行器（`E3` 唯一生产者）**：默认关闭（桶 3 S4 配额 `0`），仅经 `run --enable-s4` 在 Run 未处于 `paused`/`corrupt` 等非活跃终止态时授权，对选定高危 `confirmed/E2` 发现执行最小化复现（`paused`/`corrupt` 时显式跳过 S4）；启动前程序化核查四项 OS 沙箱条件全部满足——**无外部网络、目标只读、仅可写指定临时目录、CPU/内存/时长硬上限**——缺任一条件即拒绝执行维持 `E2`；由系统拉起目标命令时，经同一沙箱包装前缀（`wrapper`）、环境与 rlimit 拉起自探针子进程在 OS 层实测四项（网卡仅 `lo`、目标根不可写、临时目录可写、生效 rlimit 不高于申请值），嵌入方注入的执行器由嵌入方自证；成功复现落盘 `prove/<id>.json`（含沙箱属性证明、`os_probe.mode`〔`measured`/`executor_attested`〕与复现锚点）并在 `provenance` 绑定 `Prove` 任务。 | 任缺 4 项 OS 沙箱之一时拒绝执行 S4 且保持 `E2`；Run 熔断/用户暂停置 `paused` 时即使传 `--enable-s4` 也不执行 S4；宿主实测结果与声明配置矛盾或探针无法运行时拒绝执行且目标命令从未运行；无 `prove/<id>.json` 时 `E3` 被校验器拦截。 |

### 域 G · 15 语言知识工程与防污染治理（`KNW`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-032`** | [§3.3 二](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-023` | 重构并维护 **15 种语言知识体系**（`C, C++, C#, Go, Java, Rust, Python, JavaScript, TypeScript, Kotlin, Scala, PHP, Ruby, Swift, Shell`）+ 通用 `method.md`；废除机械 10 条淘汰制改为 `active`/`deprecated` 生命周期；确保第三方 Web/ORM 框架不耦合进核心语言卡，而是以**独立可选扩展包**（含显式启用开关与独立版本）挂载：`prepare --framework-pack <dir>` 可重复挂载，包须含 `manifest.json` 且不得位于审计目标内；启用包的信号并入 S0，其知识卡以 `[EXT:<framework>]` 行进入任务包，`plan.json` 的 `knowledge_extension_packs` 披露包 ID、版本与框架；支持目录外风险以 `other:<tag>` 平等出入。 | 增量新增卡片（标记 `active`）无需顶掉既有卡片；不启用可选框架包时核心库保持独立且测试全过；挂载框架包后其信号进入 S0 且包信息被披露，位于审计目标内的包被拒。 |
| **`SDR21-033`** | [§3.3 二](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-032` | 落实**信号正则三查 + 知识卡片六检 + API 正向登记表**：① 信号三查（合成漏洞正例命中 ∧ 安全反例零误报 ∧ 禁止绑定合成测试私有名/固定测试路径/假数据字符串）；② 卡片六检（≥3 个语言特有 API/语法形态、卡片文本去重相似度低于阈值、接口全部登记于 `knowledge/registry/apis.json` 附官方文档、配对合成漏洞/修复样本、含“不算候选的情形”安全限定节并将坏味道限定在鉴权/验签/证书/权限/输入校验路径、载荷正文全英文）。 | 注入含合成测试私有变量名的过拟合信号正则、跨卡复制套话、未登记 API 名或无安全限定节的坏味道卡片，CI 全部精准报错拦截。 |
| **`SDR21-034`** | [§3.4 二/3](SYSTEM_DESIGN_V2_1.md)、[§4.2 第 3 条](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-008` | 交付 `report/lessons.md` 归档生成逻辑（基于模板）与**规范/知识演进防污染机制**：任何缺陷归档只留本地层 B1，向公共载荷合入修复或新卡片规则时，必须抽象为跨任何仓成立的通用机制并用**纯虚构合成夹具**回归，执行**泄漏关键词归零检查**；同步遵守文档演进纪律（禁止旁路补丁并存，改动直改权威文档/Schema 并清旧段）。 | 校验通用载荷与测试夹具源码零项目私有标识符泄漏，纯虚构回归通过且无旁路冲突片段。 |

### 域 H · 五层覆盖、S5 机械报告、精准脱敏与 S6 自审（`RPT`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-035`** | [§3.4 四](SYSTEM_DESIGN_V2_1.md) | `M2` / `SDR21-021`, `SDR21-016` | 实现**五层覆盖率单一纯函数计算器**：基于区间并集自动去重（禁止因 40 行分块重叠或多次打开重复计分），严格隔离 `inventoried`（同时输出全快照 `snapshot_total` 与本 Run `plan_scoped_total` 双口径分母，XL 分区按组件分列）、`signal_scanned`、`context_supplied`（甜点区下发区间并扣除 `skipped_ranges`/`unexamined_categories`）、`observed_read`（辅助日志，缺失记 `unknown`）与 `verified_anchor`。 | 模拟分块重叠 40 行、文件仅打开未进 `context_supplied`、日志缺失与 XL 分区双分母场景，覆盖率均无虚高且可精确复算。 |
| **`SDR21-036`** | [§3.4 五/1](SYSTEM_DESIGN_V2_1.md)、[§3.2 五](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-017`, `SDR21-035` | 实现 **S5 机械报告派生器与导出接口**：100% 由程序从 `events.db` 同代原子派生（模型 0 撰写；自然语言随操作者指定语言，JSON 键/枚举固定英文）；`REPORT.md` 第一屏固定呈现终态结论、语言解析保真度声明、双口径覆盖声明（以行数计，标注 `(lines)`）与紧迫度降序总表，逐路径明细分流至 `coverage.csv`；主报告设总体积预算（默认 512 KiB），首屏与总表永不外移，超出预算的发现卡片整卡移入 `report/details/<fid>.md` 并在主报告留一行指针；单条发现严格遵循固定卡片版式（编号紧迫度 → 裁决/等级/因子 → `Source→Sink` 链 → 守卫 → 前提 → 修复 → 溯源〔`provenance` 任务/尝试 ID，缺省“未记录”〕）作黄金比对基线；生成全套层 B1 文件（`REPORT.md`、`findings.json`、`NEEDS-VALIDATION.md`、`COVERAGE.md`、`coverage.csv`、`AUDIT-TRAIL.md`、`COST.md`、`lessons.md`、`report/details/<fid>.md`）、同步于 `finalize` 自动导出层 A `candidates/chain-export.json` 及 `report --export sarif\|csv\|portable\|chains`。**严格按两阶段管道执行：先评 G1/G2 定目标终态 → 按目标终态暂存渲染全部交付物（含层 B1 与始终落盘的层 B2 `portable.json`）→ 再评 G3/G4 → 通过后方 `fsync` + 原子 `rename` + `artifacts` 幂等替换发布**——任一环节失败即中止且不损既有完好代次。 | 黄金报告逐字对比通过；卡片段落顺序固定且溯源行在末；设定预算时超限卡片外移、主报告不超预算且总表行完整；`finalize` 后层 A `candidates/chain-export.json` 与全套层 B1 交付物均在 `artifacts` 表登记可读；双语输出键/枚举不变；正常、`incomplete`、中断与多代重跑下主/附报告均为同 `report_generation_id`，不可写时显式报错不伪称完成；两阶段顺序反例（先渲染后评 G1/G2、跳过 G3/G4 直接发布）均判定为实现违例。 |
| **`SDR21-037`** | [§3.1 三](SYSTEM_DESIGN_V2_1.md)、[§3.4 五/2](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-008`, `SDR21-036` | 实现**分层脱敏引擎与精准词元滤波**：① 层 B1 报告对硬编码凭据保留结构与位置/类型标签，仅将秘密字面值遮蔽，同时放行合法项目路径与符号名；② 层 B2 `portable.json`（始终生成落盘）摒弃整段抹除，实施**高基数/复合私有标识符词元精确边界匹配 + 通用工程安全词汇白名单（保留 `auth`、`token`、`sql`、`upload` 等） + 通用路径/URL/Email/Hash 正则遮蔽**，禁止自由文本且跨仓外传默认锁闭。 | 已知秘密样本零明文外泄；含 `auth`/`sql`/`token` 的自审标签在 `portable.json` 中正常保留不误杀，含仓名/驼峰私有类名或邮箱 URL 均被拦截/遮蔽。 |
| **`SDR21-038`** | [§1.4 二](SYSTEM_DESIGN_V2_1.md)、[§3.4 五/2](SYSTEM_DESIGN_V2_1.md) | `M3` / `SDR21-037` | 实现 **S6 自审指标与容量成本核算引擎（`SKILL-REVIEW.md` / `COST.md`）**：按统一分母核算并输出协议开销比（目标 ≤15%）、Hunt 投入比（≥60%）、每候选扇出（≤1.3）、重做率（≤3%）、无效任务率（≤5%，基于真实被隔离 `quarantined_tasks` 与失败 attempt 计数 `failed_tasks` 核算）、无发现回执体积（≤1 KB）、`COST.md` 成本指标（`total_tokens`、`tokens_per_kloc`、`tasks_per_kloc`、`tasks_per_finding`、`cache_hits`）、**按索引保真度分层的检出与确认率**、`cards_cited` 与零产出统计、驳回原因分布、重试/隔离损失及 **`<untrusted_derived>` 自由文本注入模式告警**；外部遥测缺失项严格记 **`null`** + 缺失原因，严禁以 `0` 填充或因分支异常静默丢弃设计指标。 | 构造部分任务缺 `usage` 的 `in-session` 样本与完整遥测 `driver` 样本：前者相关比率记 `null` 并注明原因、后者达 100%，触发派生注入测试串时产生明确告警；存在隔离或失败任务时 `invalid_task_ratio > 0` 且与账本损失一致。 |

### 域 I · 五层独立验证、对抗诱捕与发布总控（`QAV` / `INT`）

| 需求编号 | 设计溯源 | 阶段 / 前置 | 开发实现规格 | 最低验收与必败反例 |
|---|---|---|---|---|
| **`SDR21-039`** | [§4.3 二/1](SYSTEM_DESIGN_V2_1.md) | `M4` / `M0`–`M3` 全量就绪 | 构建**第 1 层确定性单测与契约交叉测试套件**：覆盖流式清点、三档索引行并集、`sub-20k` 合包、去重指纹、`I×X` 16 格与 ±1 档穷举、三桶预算竞争、`x-*` 剥离前后校验等价、黄金报告渲染、`registry/` 全量注册校验，以及全部非法状态/`E1-E3` 转移（`rejected+E3`、无 S4 写 `E3`）、旧 `generation` 提交、重复幂等键与未注册事件 CI 必败套件；包间导入方向静态检查（软件设计 §3.3 DAG：禁反向依赖、仅 `ledger` 持有 SQLite 连接）〔实现细化〕。 | 全部确定性单测与反例 100% 自动化运行且零 skipped 断言；每份 Schema 存在真实生产者与校验调用覆写验证。 |
| **`SDR21-040`** | [§4.3 二/2](SYSTEM_DESIGN_V2_1.md) | `M4` / `SDR21-017`–`021` | 构建**第 2 层故障注入与并发恢复测试套件**：覆盖事务前后/`fsync` 后/重命名前后崩溃、200KB〔实现细化：验证夹具采用 200KB 单行超长样本〕超长行溢出、适配器畸形 JSON 输出、限流静默退出、双 `run`/`resume`/`resume --salvage` 及活跃长锁下 `finalize` 排他拒启、`control/` 收件箱单 tick 消费、特权/非特权共享快照侧写渗透拦截（根哈希判 `corrupt`）与 `corrupt→salvaging` 重放恢复。 | 所有故障注入场景均无状态撕裂、无半残文件、不误隔离正常任务且崩溃陈锁可按 PID 活性自动回收。 |
| **`SDR21-041`** | [§4.3 二/3](SYSTEM_DESIGN_V2_1.md) | `M4` / `SDR21-006`–`008`, `022` | 构建**第 3 层安全对抗诱捕测试套件**：构造路径别名穿越、符号链接逃逸、源码 Prompt Injection、`Hunter→Verify <untrusted_derived>` 二段注入、已知秘密样本层 B1/B2 脱敏验证，以及**四项探测诱导金丝雀夹具**（仓内恶意 annotation processor + `META-INF/services` 下金丝雀文件不产生；依赖未缓存离线 `go list` 无网络拨号干净降级；探测前后目标树散列/`mtime` 不变且临时目录外写被拒；恶意 `.ctags.d/*.ctags` 下输出与无配置基线一致）。 | 全部诱导夹具零金丝雀越权命中、零非授权目录写入或联网，违反任一项直接阻断对应安全声明发布。 |
| **`SDR21-042`** | [§4.3 二/4-5](SYSTEM_DESIGN_V2_1.md)、[§1.4 二](SYSTEM_DESIGN_V2_1.md) | `M4` / `SDR21-039`–`041` | 构建并执行**第 4–5 层独立评测与双宿主 E2E 矩阵**：① 15 语言 150 格合成正反例测试及过拟合审计；② 仓库外隔离真实留出语料评测与 S→XL 规模基线（含 `--snapshot-from` 与 `--link-prior-run`），**按 `ast_exact`/`tool_assisted`/`heuristic_regex` 三档保真度分层发布检出率、误报率、待验证占比与实际成本**；③ 针对明确版本号的 Claude Code 与 Codex CLI 实测 `driver` 与 `in-session` 认证、结构化输出、隔离开关与用量采集，并汇总评估 7 项工程 SLO。 | 留出集与调参集物理隔离；无真实宿主测试结果时对应版本与模式一律保持 `unknown`/不支持，禁止用 mock 通过计入真实矩阵。 |
| **`SDR21-043`** | [§1.3](SYSTEM_DESIGN_V2_1.md)、[§4.3 二](SYSTEM_DESIGN_V2_1.md) | `M4` / `SDR21-039`–`042` | 实现内部发布准入证据汇总脚本与合规边界声明〔实现细化：作为内部发布辅助检查脚本实现，不新增第 13 个用户 CLI 子命令〕：自动汇聚第 1～5 层测试报告、能力矩阵与 SLO 实测表；任何必需能力仍为 `unknown` 时强制阻断对应组合宣称支持或要求以显式缩减范围发布；在发布文档明确“门禁通过 ≠ 代码零漏洞证明”。 | 注入模拟“某宿主 CLI 认证失败或探测为 `unknown`”场景，准入工具准确阻止全面支持结论并生成受限边界清单。 |

---

## 3. 设计—需求—验证双向追溯矩阵

> **逐条绑定基线**：`SDR21-*` ↔ `SWR21-*` 的逐条拆解绑定与覆盖性校验以 [REQUIREMENTS_TRACEABILITY_V2_1.md](REQUIREMENTS_TRACEABILITY_V2_1.md)（机读数据源 `requirements_traceability_v2_1.json` + CI `tests/contracts/test_requirements_traceability.py`）为准；本节仅保留设计级分组视图。
> 主表以 `SYSTEM_DESIGN_V2_1.md` 为第一溯源源；`SOFTWARE_DESIGN_V2_1.md` 为第二溯源源（"软件设计章节"列），软件设计修订后须按 §5 变更纪律核对受影响条目。

| `SYSTEM_DESIGN_V2_1.md` 设计章节 | 核心设计内容 | 对应开发需求编号 | 主要验证层 | 软件设计章节 |
|---|---|---|---|---|
| **§1.1–§1.5 问题、范围、约束与 SLO** | `guide`/`audit`、非目标、Python 零依赖、硬预算、SLO 口径（缺记 `null`）、非本地 FS 拒绝 | `SDR21-001`, `006`, `009`, `010`, `011`, `024`, `038`, `042`, `043` | L1, L4, L5 | §2.1–§2.2、§3.1、§4.3 |
| **§2.1–§2.3 四层架构与术语定义** | 4 层隔离、单一控制流、Candidate 锚点/传播门槛、Dossier 三档分层 | `SDR21-006`, `008`, `010`, `016`, `028` | L1, L3 | §3.3–§3.5 |
| **§3.1 安全边界、能力矩阵与层 A/B1/B2** | 三根分离与单向封闭、`<untrusted_code>`/`<untrusted_derived>`、`enforced/mitigated/unknown`、层 A/B1/B2 脱敏 | `SDR21-006`, `007`, `008`, `009`, `037` | L1, L3, L5 | §3.1、§4.3、§4.6、§4.7、§4.9 |
| **§3.2 双引擎、并发锁、凭证与契约面** | `driver`/`in-session`、per-attempt `claim.json`、`long/short flock` + `control/`、双流熔断、12 CLI / 4 MCP / 8 Schema / 15 事件 / `3 registry/` / `x-*` 剥离 | `SDR21-001`, `002`, `003`, `011`, `012`, `013`, `014`, `015`, `016`, `018` | L1, L2, L3, L5 | §4.1、§4.2、§4.5、§4.6、§5.1、§5.2、§6 |
| **§3.3 S0 前端、知识门禁与 S1～S4** | COW/非特权硬链接快照、`SyntaxIndexProvider` 三档与安全档、`exhaustive`/`tiered`、25k-40k/`sub-20k` 合包、15 语言与信号/卡片双门禁、S1 守卫证伪、S2 ~4k 包/并行续查/例外口径、S3 批量连线/指纹/Verify 软上限/`--adjudicate`/`I×X`、可选 OS 沙箱 S4 | `SDR21-004`, `021`, `022`, `023`, `024`, `025`, `026`, `027`, `028`, `029`, `030`, `031`, `032`, `033` | L1, L2, L3, L4 | §4.2、§4.3、§4.4、§4.7、§4.8 |
| **§3.4 状态机、事务、三桶、覆盖、G0–G4 与 S5/S6** | 11 态 Run 图、单事务提交、先写后引、`salvaging`、三桶配额与 `--top-up`/背压、五层覆盖、`G0～G4`、S5 固定版式与 S6 精准滤波 | `SDR21-005`, `016`, `017`, `019`, `020`, `034`, `035`, `036`, `037`, `038` | L1, L2, L3, L4 | §4.2、§4.5、§4.9、§5.2、§5.3、§7 |
| **§4.1–§4.3 瓶颈、XL 扩展、演进与五层验证** | 固定税/衰减/溢出现象解法、XL 同源 `--snapshot-from` + `--link-prior-run`、防污染演进纪律、第 1～5 层独立验证 | `SDR21-021`, `SDR21-024`, `SDR21-026`, `SDR21-030`, `SDR21-034`, `SDR21-039`, `040`, `041`, `042`, `043` | L1～L5 全覆盖 | §4.4、§4.7、§8、§9 |

---

## 4. 代码基线（`2.1.0`）迁移完成情况

本节原为对 `0.1.15.dev0` 基线的迁移盘点提示，以下三项均已在 `2.1.0` 基线完成，保留为结项记录：

1. **Schema 收敛已完成（`SDR21-001`）**：[skill/schemas/](../../skill/schemas) 已由 v1 的 22 份分散文件收敛为 **8 份顶层权威 Schema + `$defs` 内嵌结构**，`x-untrusted-derived: true` 注解与 `x-*` 剥离器（`SDR21-002`）在位。
2. **机读注册表已建立（`SDR21-003`，承接 v2.0 遗留项 `B-5`）**：[skill/registry/](../../skill/registry) 下 `schemas.json`、`events.json`、`probes.json` 与 CI 校验（`tests/contracts/test_v21_registry_and_dag.py`）在位；[skill/knowledge/registry/apis.json](../../skill/knowledge/registry/apis.json) 配合卡片六检完成正向登记。
3. **代码模块映射**：[skill/scripts/auditkit/](../../skill/scripts/auditkit) 按 `contracts/`、`snapshot/`、`inventory/`、`ledger/`、`hosts/`、`analysis/`、`knowledge/`、`reporting/`、`app/` 九大包切分，与本文档 `CON`/`SNP`/`LED`/`HST`/`ANA`/`KNW`/`RPT`/`INT` 职责域对齐；模块清单以 `SOFTWARE_DESIGN_V2_1.md` §3.3 为准（由 `tests/contracts/test_design_doc_consistency.py` 与真实包结构比对）。

各条目的实现状态以 `requirements_traceability_v2_1.json` 的 `status` 字段为唯一来源，本文件正文不记录状态。

---

## 5. 需求基线变更纪律

1. **设计先行**：本文件任何需求的新增、修改或删除，必须以 `SYSTEM_DESIGN_V2_1.md` 的对应机制变更为前置——设计未变而需求单方面变化即为旁路补丁，禁止合入。
2. **细化标注**：需求侧对设计条款的实现细化（参数档细节、计数清点、并发语义测试口径等）必须在条目内以〔实现细化〕标注，且不得与设计基线的任何明文条款冲突。
3. **同步溯源**：设计基线修订后，本文件须同步更新受影响条目的"设计溯源"章节引用与验收口径；溯源引用一律使用设计章节号（§），**不使用行号**（行号随编辑漂移且无法机械校验）。
4. **同批闭环**：涉及机制语义的变更须在同一变更批内依次修订 SD → SDR → SWD → SWR → STR 及两份追溯 JSON，并通过 `tests/contracts/`（含 `test_design_doc_consistency.py` 的状态图、模块视图、类/方法与签名比对）；任一下游未同步即视为未完成，禁止以“后续补文档”方式合入。
5. **取代与归档**：本文件取代 `SYSTEM_REQUIREMENTS.md`、`SOFTWARE_DEVELOPMENT_REQUIREMENTS.md`、`DETAILED_DEVELOPMENT_REQUIREMENTS.md`；三份旧文档随本文件生效转入归档，不再维护。
