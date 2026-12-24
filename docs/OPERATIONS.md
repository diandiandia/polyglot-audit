# polyglot-audit 操作手册（OPERATIONS）

对应需求：`SWR21-014`（doctor 能力探测）/ `SWR21-017`（CLI 双格式与冻结面）/ `SWR21-024`（报告发布）/ `SWR21-025`（发布证据汇总与门禁阻断）。设计依据：`docs/design/SOFTWARE_DESIGN_V2_1.md`（§4.1a 支撑模块契约）、`docs/design/SYSTEM_DESIGN_V2_1.md`（G0～G4 与状态机）、`docs/design/SOFTWARE_DESIGN_REVIEW.md`（GATE-01～07 历史来源，治理记录）。

> **状态声明**：本手册中所有"已支持版本""已验证能力"均为**候选**，实际支持范围由统一测试（`tools/run_all_tests.py` 与双宿主实测）结论决定；未实测能力一律保持 unknown，不标为受支持（设计原则 8：能观测的不靠声明）。发布前须完成 `docs/RELEASE-CHECKLIST.md` 中 GATE-01～07 证据。
>
> **v2.1 设计原则引用**：本手册原「设计原则 8：能观测的不靠声明」在 V2.1 基线下为系统设计原则（`SYSTEM_DESIGN_V2_1.md` §1 设计原则），未实测能力一律保持 unknown。

## 0. 日常测试与证据交付（分层编排）

- **日常迭代**：`python3 tools/run_all_tests.py --fast`——跳过网络/凭据绑定的 real_cli、model_eval 两类（无外网或未登录宿主 CLI 时，real_cli 探针会等待外部进程直至超时，RUN-LESSONS O-08）；`--categories deterministic,fault_injection,scale` 可进一步选取子集。**发布证据仍必须跑完整五类**（`--fast`/`--categories` 的跳过类别"不声明、不进分母"）。
- **发布证据**：`python3 tools/generate_release_evidence.py`（内部跑完整编排器；`--skip-tests` 仅用于重生成格式，跳过的类别如实 unknown——2026-11-19 曾发生无编排器输出的降级再生成，已回滚，勿再以半量运行覆盖完整证据）。
- **开源/第三方交付**：`python3 tools/anonymize_evidence.py --src docs/evidence --dst <portable-dir>`——对证据 JSON 中的 run/ev 标识符做**不可逆加盐哈希**（每次导出独立盐值、导出内一致、不写映射表、禁止源目录原地覆盖）；非 JSON 文件原样拷贝。
- **超大型仓库（XL，500 万行+）标准工作流**：不要追求单次 run 全量——按组件目录分区（`scope.include` 每分区一次 run），**每个分区内部仍然全量**（每个分区内部按 `coverage_strategy` 覆盖该分区全部单元）；分区覆盖在卷宗按组件报告，合并各分区卷宗即整体覆盖。

### 0b. v2.1 运营要点速览（2026-12 四连战役批次机制，详见 SD §4.1 机制要点）

- **三桶预算**：`bucket_1_hunt`/`bucket_2_verify`/`bucket_3_escalate` 隔离；`budget_exhausted` **不是完成**——`resume --top-up <bucket>=<N>` 补齐后重跑（`next` 的 `stop_reason` 区分 `queue_drained` 与欠额）；桶 2/桶 3 种子由 prepare 投影（`est_verify_demand = ⌈est_hunt_packets × 4.4⌉`、`est_escalate_demand = max(4, ⌈est × 0.5⌉)`），不足时回执 warnings 带精确 top-up 建议。
- **补洞轮**：`resume --patch-holes` 对计划单元 context 覆盖缺口定向入队 `patch:` 任务（incomplete run 的唯一合法消费路径；`run` 直接重激活会被拒）。
- **单项目约束（设计不变量）**：skill 按设计一次审计一个项目，并发 driver run 属设计外场景；多项目审计串行排队（2026-12-24 用户裁决：跨 run 配额协调设计排除，不再作为开发项）。
- **并发与超时**：`--concurrency auto` 阶梯探测 + 获胜档位持续负载浸泡（限频信号降档 `sustained_rate_limited`）；真实宿主实测并发 4 稳定（8 触发账号级 429）；`--task-timeout 1800` 为大包任务实测推荐值，缺省按 `max(600, min(3600, 120 + packet_max_chars//300))` 推导并在 run 回执披露。
- **prepare 原子性**：中断尸体（`.prepare_in_progress` 标记在）自动丢弃重试；`ready` 尸体保守拒绝并点名人工处置。
- **状态口径**：`status.provisional_findings` 为未校准投影（P0～P3 严重度仅 finalize 计算）；`complete-with-residual`（D3b）披露残差不阻断收敛。


---

## 1. 安装前置

| 项目 | 要求 | 说明 |
|---|---|---|
| Python | 3.10 或以上（v2.1 硬下限，`doctor` 静态核验，`VersionMismatchError` 快速失败） | 全部代码仅使用 Python 标准库 |
| 第三方依赖 | **零** | 不安装任何 pip 包；`sqlite3`、`argparse`、`json`、`pathlib` 等均为标准库 |
| 磁盘 | 建议预留目标仓库体积 1～2 倍 | 快照为内容寻址的私有冻结副本 |
| 操作系统 | Linux / macOS（**候选**；Windows 未测） | SQLite 文件系统约束见 §6.2 |

校验安装：

```bash
python3 -I skill/scripts/audit.py doctor          # 静态探测
python3 -I skill/scripts/audit.py doctor --probe  # 主动探测已安装的宿主 CLI
```

`doctor` 只读探测，不创建任何文件。

## 2. 安装与卸载

### 2.1 通用安装（两个宿主相同部分）

1. 将仓库放到任意目录（下称 `<repo>`），skill 载荷位于 `<repo>/skill/`。
2. 确认三根分离约束：目标仓库、skill 载荷（`<repo>/skill`）、输出 run 目录三者互不重叠、不含逃逸符号链接。
3. 运行 `doctor` 确认 Python 与宿主 CLI 可用。

### 2.2 Claude Code 安装（**候选——实际支持由统一测试决定**）

- 推荐方式：将 `<repo>` 作为 skill 目录安装到 Claude Code 的 skills 路径（如 `~/.claude/skills/polyglot-audit`，或项目级 `.claude/skills/polyglot-audit`），入口为 `skill/SKILL.md`。
- 配置要点：宿主需允许子进程调用 `python3`（`skill/scripts/audit.py`）；审计过程中模型按任务协议领取/提交（claim/submit），凭证只经 stdin 传递。
- 能力探测：`python3 -I skill/scripts/audit.py doctor --host claude --probe`。

### 2.3 Codex CLI 安装（**候选——实际支持由统一测试决定**）

- Codex CLI 以子进程驱动方式使用同一入口 `skill/scripts/audit.py`（`--host codex`）；MCP 候选服务器为 `audit.py mcp --run-dir <DIR>`。
- 配置要点：结构化输出、委派、只读/执行/网络与认证能力均须通过 `doctor --probe` 实测；未验证项保持 unknown，不静默降级。
- 能力探测：`python3 -I skill/scripts/audit.py doctor --host codex --probe`。

### 2.4 卸载

1. 停止正在运行的进程（`run` 驱动循环、`mcp` 服务器）；中断使用 Ctrl-C（退出码 130）。
2. 删除已发布的 run 卷宗（可选）：直接删除对应 `<run-dir>/`（含 `events.db`、`snapshot/`、`report/`）。
3. 从宿主 skills 路径移除 skill 目录（Claude：删除 `~/.claude/skills/polyglot-audit` 或项目级对应目录；Codex：移除 CLI 配置中的 skill/驱动条目）。
4. 删除 `<repo>` 本身。无全局包、无缓存目录、无注册表残留需要清理。

## 3. 两种模式

| 模式 | 入口 | 是否建卷宗 | 适用 |
|---|---|---|---|
| **guide** | `audit.py guide --query "<问题>" --language <lang>` | **否**——不创建 run 目录、events.db 或任何审计产物 | 即时安全问答、方法咨询 |
| **audit** | `audit.py prepare/run/...` | **是**——完整卷宗与门禁 | 正式的、有证据链的仓库审计 |

分流规则（`SWR21-017` guide 只读问答语义；v1 `DSR-032` 沿革）：

- guide 对**模糊请求**（空查询、少于 8 字符、不含请求动词如 问/查/审/分析/audit/how 等）返回 `status: "ambiguous"` 与澄清问题，不执行任何动作；动词白名单可在 `GuideService` 构造时配置。
- audit 模式缺 `--target` / `--run-dir` / `--config` 任一参数时 argparse 直接非零退出，不运行；齐备时由服务层继续验证（路径安全、配置 schema、G0）。

## 4. audit 使用流程

```bash
# 0. 预检
python3 -I skill/scripts/audit.py doctor [--host claude|codex] [--probe]

# 1. 准备：校验三根分离与配置，冻结快照，规划任务单元，评估 G0
python3 -I skill/scripts/audit.py prepare --target <目标目录> --run-dir <输出目录> --config <config.json>

# 2. 激活并驱动（SD §3.2）
#    --host session（默认）：激活 run 并由宿主会话循环执行 `next` -> 委派/分析 -> `submit`，
#      直至 `next` 返回 `stop_reason == "queue_drained"`（`remaining_pending == 0` 且 `in_flight == 0`）后才可执行 `finalize`；
#      若遇到 `stop_reason == "budget_exhausted"`，必须先 `resume --top-up <bucket>=<N>` 扩容再继续，切勿只跑第一批就停下
#    --host claude|codex：进入 driver 单写者循环，经 DriverAdapter + AIMD ConcurrencyController 自动跑完全部队列
python3 -I skill/scripts/audit.py run --run-dir <输出目录> [--host claude|codex|session] [--concurrency N]

# 3. 领取 / 提交（结果一律走 stdin 或隔离文件，凭证不经 argv；`next` 会先自动回收已过期租约）
python3 -I skill/scripts/audit.py next   --run-dir <输出目录> [--batch N]
python3 -I skill/scripts/audit.py submit --run-dir <输出目录> --attempt <attempt_id> <payload.json|-> [--dry-run]

# 3b. 宿主/worker 失败上报（在同一 short 锁事务记 attempt_failed；可重试重排，--no-retry 隔离并记诚实覆盖缺口）
python3 -I skill/scripts/audit.py submit --run-dir <输出目录> --attempt <attempt_id> --status failed [--reason TEXT] [--no-retry]

# 4. 观测与控制
python3 -I skill/scripts/audit.py status --run-dir <输出目录>
#    pause：透出暂停代次与在途统计（--reclaim 可在无长锁时立即释放失效的 in-session 租约）；
#    --reason 超过 256 字符时非零退出（InvalidInputError，退出码 2），不静默截断
python3 -I skill/scripts/audit.py pause  --run-dir <输出目录> [--reason TEXT] [--reclaim]
python3 -I skill/scripts/audit.py resume --run-dir <输出目录> [--salvage] [--top-up <bucket>=<N>] [--cede-verify N]

# 5. 收尾与报告：先确认 `status` 中 `pending == 0` 再执行 finalize（评 G1..G4 并发布 REPORT.md / SECURITY-ISSUES.md / lessons.md 等）
python3 -I skill/scripts/audit.py finalize --run-dir <输出目录> [--adjudicate <path>]
#    report：读取最新完好代次报告（支持 --export 与跨分区 --merge-runs 汇总输出）
python3 -I skill/scripts/audit.py report --run-dir <输出目录> [--export sarif|csv|portable|chains] [--merge-runs <dir2> [<dir3>...]] [--out-dir <dir>]

# 6. （候选）MCP stdio 服务器（标准 MCP 协议：initialize / notifications/initialized /
#    tools/list / tools/call；同时兼容旧式"method=工具名"直连；未知 method 返回 -32601）
python3 -I skill/scripts/audit.py mcp --run-dir <输出目录>
```

### 输出格式（`SWR21-017`：JSON / human 双格式）

全部子命令支持 `--format {json,human}`，**默认 `json`**——冻结的 JSON 信封契约与全部自动化消费者零影响。`--format human` 输出紧凑人读文本：

- `status`：对齐的键值块（run_id / snapshot_id / state / revision + 逐任务态计数 + 逐预算行）；
- `finalize`：终态（final_state / generation_id）+ 门禁逐行（G1..G4）+ incomplete_reasons + 缺口计数；
- `report`：generation_id 与行数/字符数等元信息 + `---` 分隔的报告正文原文；
- `pause` / `run`：首行单行摘要（如 `paused run-xxx at revision N (in_flight: 0 task(s))`）+ 关键字段行；
- 其余子命令通用回退：顶层标量键逐行 `key: value`，dict/list 值以缩进 JSON 展示；
- 错误统一渲染为 `ERROR <code>: <message>` + `retryable` 行 + 缩进 details（如有）。

退出码与格式无关。`mcp` 子命令线上格式由 JSON-RPC 2.0 固定，`--format` 仅接受 `json`。旧开关 `--json` 保留（历史默认）；显式给出 `--format` 时以 `--format` 为准。示例：

```bash
python3 -I skill/scripts/audit.py status   --run-dir <输出目录> --format human
python3 -I skill/scripts/audit.py finalize --run-dir <输出目录> --format human
```

`config.json` v2.1 示例（支持 path-aware `**` 与显式三桶预算）：

```json
{
  "schema_version": "2.1",
  "target": "/abs/path/target",
  "run_dir": "/abs/path/run",
  "report_language": "zh",
  "coverage_strategy": "tiered",
  "scope": {"include": ["src/**/*.py"], "exclude": ["tests/*"]},
  "budgets": {
    "bucket_1_hunt": 25,
    "bucket_2_verify": 25,
    "bucket_3_escalate": 5
  },
  "safety_acceptance": {"allow_unverified_execution": false, "allow_unverified_network": false, "allow_unverified_write": false, "user_approved": true}
}
```

OS 级隔离未经验证时 `safety_acceptance.user_approved` 必须为 `true` 才能启动（SKILL.md §2）。

**continuation 配置键（[DA-16]，可选）**：`packet_continuation_max_depth`（默认 8——溢出余量按估算字符预算装包后的环保护深度）与 `packet_continuation_budget_chars`（默认 13600，≈包容量 × 0.85——行宽取自冻结 manifest）。非法值回退安全默认。超长行内容（如压缩 JS）依赖此机制保证尾部全量续读而非深度帽截断。

## 5. 命令参考表（v2.1 冻结 12 子命令）

全部子命令输出统一 JSON 信封（默认，`--format json`）：成功 `{"schema_version":"2.1","ok":true,"value":{...}}`；失败 `{"schema_version":"2.1","ok":false,"error":{"code","message","retryable","details"}}`。`--format human` 输出紧凑人读文本；退出码与格式无关。诊断信息只写 stderr。

| 子命令 | 关键参数 | stdin | 作用 |
|---|---|---|---|
| `guide` | `--query`、`--language` | — | 轻量问答；模糊请求返回澄清问题；**不建卷宗** |
| `doctor` | `--host claude\|codex\|session`、`--probe` | — | 探测宿主环境、Python、CLI 与静态前端可用性（只读） |
| `prepare` | `--target`、`--run-dir`、`--config`（均必填）、`--snapshot-from`、`--link-prior-run`、`--enable-s4`、`--framework-pack` | — | 校验并冻结快照、规划单元与三桶预算、评 G0 |
| `run` | `--run-dir`、`--host`、`--concurrency`、`--task-timeout`、`--max-tasks`、`--max-verify-tasks`、`--enable-s4` | — | `--host claude\|codex`：进入驱动循环直至清零/暂停；`--host session`（默认）：激活并提示循环执行指引 |
| `next` | `--run-dir`、`--batch` | — | 先自动回收过期租约，再按桶领批并返回 `stop_reason` / `remaining_pending`（无明文 token） |
| `submit` | `--run-dir`、`--attempt`、`--status failed`、`--dry-run` | result JSON | 单事务提交结果或失败上报（严格校验 `kind == task_kind`；遥测仅由宿主/服务侧记录，禁 Worker 自报） |
| `status` | `--run-dir` | — | 输出 run 状态、revision、任务与三桶余额计数 |
| `pause` | `--run-dir`、`--reason`、`--reclaim` | — | 安全暂停调度（`--reclaim` 可立即失效释放 `in_session` 孤儿租约） |
| `resume` | `--run-dir`、`--salvage`、`--top-up`、`--cede-verify`、`--patch-holes` | — | 校验完整性后恢复，或从损坏账本重放、加额、让渡、定向补洞入队 |
| `finalize` | `--run-dir`、`--adjudicate` | — | 评 G1..G4 原子发布层 B1（含 `REPORT.md`、`SECURITY-ISSUES.md`、`lessons.md`）与层 B2 |
| `report` | `--run-dir`、`--export`、`--merge-runs`、`--out-dir` | — | 读取最新完整代次报告，支持跨分区合并汇总 `FINAL-SECURITY-ISSUES.md` / `FINAL-LESSONS.md` |
| `mcp` | `--run-dir` | JSON-RPC 行 | stdio MCP 服务器（`next` / `submit` / `status` / `read_artifact`）；线上固定 JSON-RPC 2.0 |

### 退出码语义（与 `auditkit/contracts/errors.py` 一致）

| 退出码 | 语义 | 典型错误码 |
|---|---|---|
| 0 | 成功 | — |
| 1 | 账本损坏 / 快照漂移 / 发布失败 | `LEDGER_CORRUPT`、`STORAGE_ERROR`、`SNAPSHOT_DRIFT` |
| 2 | 用法 / 配置 / 版本错配 / 超限 | `INVALID_INPUT`、`VERSION_MISMATCH`、`SCHEMA_LOAD_ERROR`、`LIMIT_EXCEEDED` |
| 3 | 状态 / 锁 / 冲突 / 租约 / 预算耗尽 | `STATE_ERROR`、`LOCK_HELD`、`STALE_ATTEMPT`、`CONTENT_CONFLICT`、`BUDGET_EXHAUSTED` |
| 4 | 契约校验或门禁失败 | `VALIDATION_REJECTED`、`GATE_FAILED` |
| 5 | 沙箱 / 路径 / FS / 探针 / 宿主失败 | `PATH_ESCAPE`、`FS_UNSUPPORTED`、`PROBE_REFUSED`、`SANDBOX_UNAVAILABLE`、`HOST_FAILURE`、`SAFETY_APPROVAL_REQUIRED` |
| 130 | 用户取消（SIGINT/Ctrl-C） | — |

未知子命令或非法参数一律非零退出。

## 6. 诊断与恢复

### 6.1 doctor

`doctor` 覆盖 Python 版本、标准库可用性、宿主 CLI 安装与版本、以及（`--probe` 时）结构化输出/委派/只读/执行/网络/认证等能力探测。探测结果如实记录 unknown；unknown 不等于可用，也不自动降级。

### 6.2 损坏 run（CORRUPT_RUN / STORAGE_ERROR）

- 现象：`resume`/`finalize` 报 `CORRUPT_RUN`（卷宗产物被移动或修改）或 `STORAGE_ERROR`（无法读写 events.db / 报告目录不可写）。
- 处置：先 `status` 确认状态；**不要手工改 events.db**。若为产物外移，可将其放回原路径后 `resume` 重新校验；若 events.db 本身损坏，该 run 视为不可恢复——保留现场，另起 `prepare` 新 run。SQLite 依赖文件系统原子性，网络文件系统上的 run 目录不受支持（适用范围以 GATE-02 证据为准，**候选**）。
- 损坏的 run 不产出报告：finalize 在校验失败时置状态 `corrupt` 并拒绝发布。

### 6.3 暂停与恢复

- `pause` 停止调度（状态 `paused`），已领取任务仍按原 attempt 有效期处理；`resume` 先做完整性校验（快照摘要、产物清单），通过后才回到可调度状态。
- 进程中断（130 / 崩溃）：重入用 `resume`；事件账本为 append-only，重启后由事件重放重建状态。迟到的提交按租约 generation 拒绝（`STALE_ATTEMPT`，退出码 3），不会污染已重排的 attempt。

### 6.4 事件重放

`events.db` 中 `events` 表为唯一事实来源；恢复/对账（`resume`、`finalize` 的对账段）通过顺序重放事件核对 revision、任务状态与产物引用。人工核查可直接只读查询：`sqlite3 <run-dir>/events.db "SELECT * FROM events ORDER BY seq"`。

## 7. 已支持版本（实测结论 + 未实测保持 unknown）

> 回填口径（2026-11-20）：实测结论来自统一测试取证（直接套件 1019 passed / 2 skipped，Python 3.14.4 / Linux aarch64 容器；real_cli 类别 7 passed / 1 skipped，2026-11-18）。**未实测的组合一律保持 unknown，不标受支持**（设计原则 8；GATE-01 关闭前本表不得定稿）。

| 项 | 状态 |
|---|---|
| Python 下限 | 声明下限 3.10（v2.1）；**实测矩阵仅覆盖 3.14.4**——其余版本为未实测，不标受支持 |
| Claude Code CLI 版本 | 结构化输出/探针在真实宿主通过（real_cli 7 passed）；隔离与预算能力 unknown（GATE-01-b），具体版本号未定——不标受支持 |
| Codex CLI 版本 | 本沙箱 headless 不可用（O-08）；真实环境实测后评估——保持 unknown |
| SQLite 文件系统适用范围 | GATE-02 故障注入结论：pass（`docs/evidence/gate02-summary.json`） |
| JSON Schema 子集 / CLI+MCP 接口版本 | `schema_version: "2.1"`；完整 JSON Schema 兼容性不声称（GATE-07 pass 仅覆盖声明子集） |

发布前必须先完成 `docs/RELEASE-CHECKLIST.md`。

## 8. 已知限制（需求规定的诚实降级与边界）

1. **无 OS 级沙箱**：MCP/提示封装只是传输隔离；执行/网络/写入隔离未验证时需用户显式批准（GATE-01）。
2. **无 token/费用硬预算声称**：并发任务实际花费不可预知，硬上限仅在预算维度可强制（任务数）时成立；其余为软预算（GATE-03）。**[O-T03] 采集增补**：claude 宿主经 `--output-format json` 信封提取逐次 usage 遥测（事后审计维度可用性提升）；codex 宿主未实现（headless 不可实测，保持 unknown）。硬上限声称状态不变。
3. **complete ≠ 安全**：`final_state: "complete"` 只表示流程与门禁完整，不证明无漏洞。
4. **guide 不写盘**：guide 模式的回答不构成审计结论，也不产生证据。
5. **目录名册是引导不是围栏**：语言卡片目录不构成完整漏洞类枚举。
6. **导出默认关闭**：跨运行/跨仓库导入导出须人工审核，失败关闭（GATE-06）。注意 V2.1 设计原则明文：任何检查都不可宣称自动证明零泄漏（泄漏归零扫描是 CI 阻断器，不是零泄漏证明）。
7. **性能/成本数字是目标假设**：15%、60%、1.3 等口径未完成规定测量前不得对外引用（GATE-05）。
8. **跨语言边界是启发式正则而非编译器前端**：复杂宏、`dlsym` 动态寻址、RPC 边界与代码混淆无法精确解析；系统如实产出 frontier/sink_probe 分析缺口而非伪造结论。不承诺达到商业静态分析工具的解析深度（验收以「缺口可追踪」为准：`SWR21-027` 溢出分类学与 G1 强信号分流 + `SWR21-024` 缺口披露）。
9. **E2 静态确认的语义核验依赖模型推理**：确定性代码只校验证据链结构、锚点与反证存在性；逐跳可达性与净化有效性的语义判断由独立验证任务的大模型完成。模型理解不足时可能产生"格式合规但语义错误"的裁决——这是留出集评测（GATE-04）要测量的对象，不是已证能力。
10. **提示注入防御是缓解不是免疫**：`<untrusted_code>` 包裹与任务角色隔离降低注入成功率，但只要不可信文本与指令同处一个注意力窗口，就不存在数学级免疫（REV-09/10）。OS 级强制隔离（第 1 条）才是兜底。
11. **150 张语言卡片为草案（pending_review）**：未通过逐语言专家人工评审前，名册保持草案状态；卡片数量不构成发现质量验收（GATE-04）。
12. **推荐默认预算模式：tasks（任务数）**——这是唯一经事务级原子预留与并发竞争测试验证的硬限制维度；token/费用维度仅作事后审计（advisory），不得配置为硬上限模式（GATE-03 关闭前）。

## 9. 故障排查速查

| 现象 / 错误码 | 退出码 | 排查 |
|---|---|---|
| `PATH_ESCAPE` | 5 | 三根目录重叠或存在逃逸 symlink；改为互不嵌套的绝对路径 |
| `SNAPSHOT_DRIFT` | 1 | 快照采集期间目标被修改或共享挂载漂移；确保目标静态后重试 `prepare`（共享漂移判 `corrupt`） |
| `BUDGET_EXHAUSTED` | 3 | 指定桶预算到达；按提示用 `resume --top-up <bucket>=<N>` 补充额度后再跑 |
| `LEDGER_CORRUPT` | 1 | 见 §6.2；事件页完整时可用 `resume --salvage` 重放重建（终局标 `incomplete`） |
| `STALE_ATTEMPT` | 3 | 提交晚于租约或已被回收；重新 `next` 领取新 attempt |
| `CONTENT_CONFLICT` | 3 | 同 attempt 用了不同 digest 重复提交；核对提交内容 |
| `GATE_FAILED` | 4 | 查看 `G0` 错误或 `finalize` 报告的 `incomplete_reasons` |
| `VALIDATION_REJECTED` | 4 | 提交未通过 Schema/语义校验（见 `tasks/<id>/validation.json`），确保 `kind` 与任务一致并补全字段（含 `cards_cited` 与 `fingerprint`） |
| guide 一直返回 ambiguous | 0 | 查询需 ≥8 字符并含请求动词；或调整 `GuideService` 动词白名单 |
| 命令退出 1 / `INTERNAL_ERROR` | 1 | 查看 stderr 诊断；多为路径不存在或环境问题，提 issue 附 `doctor` 输出 |


## 单项目设计约束（2026-12-24 用户裁决，取代 RUN-LESSONS 4run L10）

- **skill 按设计一次审计一个项目**：并发多个 driver run 属设计外场景，不在支持范围；多项目审计串行排队执行。
- 宿主 API 配额与并发探测按"单 run 独占"假设设计（driver 只感知本 run）；多项目同时跑共享宿主配额会互相触发限频（实测 429 熔断），属误用而非缺陷。
- 原"跨 run 配额协调机制"开发项**设计排除**（无产品需求，非证据阻塞）——后续评审不得再以"缺真实场景证据"名义重提。
- 批量战役按 ①→②→③ 串行排程；run 的 `resume --top-up` 控制收件箱可在 driver 运行中热补预算，无需停 driver。
- 若必须并发（如不同宿主账号/不同机器），以进程级隔离为前提，且不共享同一 API 凭据。