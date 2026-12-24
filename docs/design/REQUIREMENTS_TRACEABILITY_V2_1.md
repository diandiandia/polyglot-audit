# polyglot-audit 系统需求—软件需求追溯绑定文档（v2.1）

> **文档元信息**
> - **系统版本**：`v2.1`（上游基线：[SYSTEM_DESIGN_V2_1.md](SYSTEM_DESIGN_V2_1.md)；需求基线：[SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md](SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md) 与 [SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md](SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md)）。
> - **文档地位**：系统开发需求（`SDR21-001`～`SDR21-058`）与软件开发需求（`SWR21-001`～`SWR21-029`）之间的**唯一绑定基线**。回答一个问题并机械保证它：**每个系统需求是否都被拆解为至少一个软件需求，且每个软件需求都可回溯到系统需求**。
> - **机读同源**：本文件的矩阵内容以 [requirements_traceability_v2_1.json](requirements_traceability_v2_1.json) 为唯一权威数据源（"一处定义、同源派生"）；本文件正文不得手工复制状态列。CI 校验见 `tests/contracts/test_requirements_traceability.py`。
> - **效力与裁决**：本文件不含独立机制权力；`SDR`/`SWR` 条目冲突时以上游两份需求文档为准，需求与设计冲突时以 `SYSTEM_DESIGN_V2_1.md` 为准。

---

## 1. 绑定规则（拆解与覆盖纪律）

1. **全覆盖（无遗漏）**：`SDR21-001`～`SDR21-058` 共 58 条系统需求，每条 **必须** 映射到 **至少一个主拆解**（`primary_swr`，即承载其验收责任的软件需求条目）；允许零或多个 **支撑拆解**（`supporting_swr`，即分担其部分不变量的条目）。
2. **无孤儿（无凭空软件需求）**：`SWR21-001`～`SWR21-029` 共 29 条软件需求，每条 **必须** 被至少一条 `SDR` 的正向映射引用。仅存在于软件需求侧的实现细化不得脱离 `SDR` 溯源独立存在。
3. **双向可走**：正向（SDR→SWR）回答"这条系统需求由谁实现"；反向（SWR→SDR）回答"这个软件需求为哪些系统需求服务"。两向均由 CI 从 JSON 数据机械推导并断言。
4. **验证层标注**：每条映射标注其证据落点（`L1` 确定性单测/契约交叉、`L2` 故障注入与并发恢复、`L3` 安全对抗诱捕、`L4` 合成 150 格与留出评测、`L5` 双宿主 E2E 矩阵），与两份需求文档的"主要验证层"一致。
5. **状态单一来源**：实现状态（`IMPLEMENTED`/`PARTIAL`/`PENDING`）只存在于 JSON 的 `status` 字段，以**实测证据**为准（2026-11-29 六域逐条代码核验 + 同日 P0 接线修复批；file:line 证据在核验报告中）；`PARTIAL` 必须携带 `residual_gap`（残留缺口 + 优先级）。
6. **变更纪律**：新增/修改/删除任一 `SDR` 或 `SWR` 条目时，必须同步更新 JSON 矩阵与本文件章节引用；CI 校验失败的合并一律拒绝。禁止旁路补丁（与上游文档 §5 变更纪律同源）。

---

## 2. 正向拆解矩阵（SDR21 → SWR21，58 条全覆盖）

> 主 = 主拆解（承载验收责任）；支 = 支撑拆解。责任域包按软件设计 §3.3。

| 系统需求 | 设计溯源 | 主拆解 | 支撑拆解 | 责任域 / 目标模块 | 验证层 |
|---|---|---|---|---|---|
| `SDR21-001` | §3.2 五 | `SWR21-001` | `SWR21-003` | CON / `skill/schemas/`、`contracts.schema_validator` | L1 |
| `SDR21-002` | §3.2 五 | `SWR21-002` | — | CON / `contracts.schema_validator` | L1 |
| `SDR21-003` | §3.2 五 | `SWR21-003` | — | CON / `skill/registry/`、`contracts.registry` | L1 |
| `SDR21-004` | §3.3 三/3 | `SWR21-004` | — | CON / `contracts.semantic_validator`、`contracts.errors` | L1 |
| `SDR21-005` | §3.4 四 | `SWR21-005` | `SWR21-024` | CON / `contracts.gates`、`contracts.dag_guard` | L1, L2 |
| `SDR21-006` | §3.1 一 | `SWR21-006` | `SWR21-017` | SNP / `snapshot.paths`、`snapshot.collector` | L1, L3 |
| `SDR21-007` | §3.1 一/2 | `SWR21-018` | `SWR21-015`, `SWR21-001` | ANA+HST / `analysis.packets`、双适配器 | L1, L3 |
| `SDR21-008` | §3.1 三 | `SWR21-023` | `SWR21-012`, `SWR21-024` | RPT+LED / `reporting.secret_masker`、`ledger.task_queue` | L1, L3 |
| `SDR21-009` | §3.1 二 | `SWR21-014` | `SWR21-017`, `SWR21-024` | HST / `hosts.doctor`、`hosts.capabilities` | L1, L5 |
| `SDR21-010` | §1.1/§1.4 | `SWR21-017` | — | INT / `skill/SKILL.md`、`app.guide` | L1 |
| `SDR21-011` | §3.2 五 | `SWR21-017` | `SWR21-012` | INT / `audit.py`、`app.service` | L1 |
| `SDR21-012` | §3.2 一/四 | `SWR21-015` | — | HST / `hosts.claude_adapter`、`hosts.codex_adapter`、`hosts.concurrency` | L1, L2, L5 |
| `SDR21-013` | §3.2 四/2-3 | `SWR21-015` | — | HST / `hosts.retry`、`ledger.task_queue` | L1, L2 |
| `SDR21-014` | §3.2 一/二 | `SWR21-016` | `SWR21-012` | HST+LED / `hosts.session_adapter`、`ledger.task_queue` | L1, L2 |
| `SDR21-015` | §3.2 五 | `SWR21-016` | — | HST / `hosts.mcp_adapter` | L1, L3 |
| `SDR21-016` | §3.4 一/二 | `SWR21-010` | `SWR21-012` | LED / `ledger.db`、`ledger.event_store`、`registry/events.json` | L1, L2 |
| `SDR21-017` | §3.4 二/1-2 | `SWR21-012` | `SWR21-013`, `SWR21-024` | LED / `ledger.task_queue`、`ledger.artifacts`、`app.service` | L1, L2 |
| `SDR21-018` | §3.2 三 | `SWR21-011` | — | LED / `ledger.locks` | L1, L2 |
| `SDR21-019` | §3.4 三 | `SWR21-013` | `SWR21-012` | LED / `ledger.budget`、`ledger.task_queue` | L1, L2 |
| `SDR21-020` | §3.4 一/四 | `SWR21-013` | `SWR21-010`, `SWR21-017` | LED / `ledger.event_store`、`ledger.artifacts` | L1, L2 |
| `SDR21-021` | §3.3 一/1 | `SWR21-007` | `SWR21-006`, `SWR21-009` | SNP / `snapshot.collector`、`snapshot.manifest`、`inventory.reconcile` | L1, L2, L3 |
| `SDR21-022` | §3.3 一/2 | `SWR21-008` | `SWR21-014` | SNP+HST / `inventory.signals`、`hosts.probes` | L1, L3 |
| `SDR21-023` | §3.3 二 | `SWR21-009` | — | SNP / `inventory.languages` | L1 |
| `SDR21-024` | §3.3 一/3 | `SWR21-009` | — | SNP / `inventory.slicer` | L1 |
| `SDR21-025` | §3.3 三/1 | `SWR21-018` | — | ANA / `analysis.guards` | L1, L3 |
| `SDR21-026` | §3.3 三/2 | `SWR21-018` | — | ANA / `analysis.packets`、`app.service` | L1, L2 |
| `SDR21-027` | §3.3 三/2 | `SWR21-018` | — | ANA / `analysis.hunter`、`analysis.triage` | L1 |
| `SDR21-028` | §3.3 三/3 | `SWR21-019` | — | ANA / `analysis.connector`、`analysis.dedup` | L1 |
| `SDR21-029` | §3.3 三/3 | `SWR21-020` | `SWR21-018` | ANA / `analysis.verifier`、`analysis.packets` | L1, L2 |
| `SDR21-030` | §3.3 三/3 | `SWR21-020` | — | ANA / `analysis.rating`、`contracts.semantic_validator` | L1 |
| `SDR21-031` | §3.3 三/4 | `SWR21-021` | — | ANA / `analysis.prover` | L1, L3 |
| `SDR21-032` | §3.3 二 | `SWR21-022` | — | KNW / `knowledge.catalog` | L1, L4 |
| `SDR21-033` | §3.3 二 | `SWR21-022` | — | KNW / `knowledge.admission` | L1 |
| `SDR21-034` | §3.4 二/3 | `SWR21-022` | `SWR21-024` | KNW / `knowledge.admission`、`app.s6_metrics`、lessons 模板 | L1, L3 |
| `SDR21-035` | §3.4 四 | `SWR21-023` | — | RPT / `reporting.coverage`、`app.service` | L1, L4 |
| `SDR21-036` | §3.4 五/1 | `SWR21-024` | — | RPT / `reporting.generator`、`reporting.consolidate`、`app.s6_metrics`、`app.service` | L1, L2 |
| `SDR21-037` | §3.1 三 | `SWR21-023` | — | RPT / `reporting.secret_masker` | L1, L3 |
| `SDR21-038` | §1.4 二 | `SWR21-024` | — | RPT / `reporting.self_review`、`reporting.cost` | L1, L4 |
| `SDR21-039` | §4.3 二/1 | `SWR21-025` | — | QAV / `tests/contracts`、`tests/ledger`、`tests/cli`、`tests/swr` | L1 |
| `SDR21-040` | §4.3 二/2 | `SWR21-025` | — | QAV / `tests/fault_injection` | L2 |
| `SDR21-041` | §4.3 二/3 | `SWR21-025` | — | QAV / `tests/security`、`tests/hosts/test_probes.py` | L3 |
| `SDR21-042` | §4.3 二/4-5 | `SWR21-025` | — | QAV / `tests/holdout`、`tests/model_eval`、`tests/hosts` | L4, L5 |
| `SDR21-043` | §1.3/§4.3 | `SWR21-025` | — | INT+QAV / `app.release`、`tools/generate_release_evidence.py` | L1–L5 |
| `SDR21-044` | §1.4 三/1 | `SWR21-006` | `SWR21-010` | SNP+LED / `snapshot.collector`、`snapshot.manifest`、`ledger.db` | L1, L2 |
| `SDR21-045` | §1.4 三/2 | `SWR21-016` | `SWR21-017` | HST+INT / `hosts`、`app.service` | L1, L2 |
| `SDR21-046` | §1.4 三/3 | `SWR21-009` | `SWR21-014` | SNP / `inventory.slicer`、`inventory.languages`、`hosts.probes` | L1 |
| `SDR21-047` | §4.4/1 | `SWR21-017` | `SWR21-014` | INT+HST / `app.service`、`hosts.doctor` | L1, L5 |
| `SDR21-048` | §4.4/2 | `SWR21-020` | `SWR21-013` | ANA+LED / `analysis.verifier`、`ledger.budget` | L1, L2 |
| `SDR21-049` | §4.4/3 | `SWR21-021` | `SWR21-013` | ANA+LED / `analysis.prover`、`ledger.budget` | L1, L3 |
| `SDR21-050` | §4.4/4 | `SWR21-013` | — | LED / `ledger.budget` | L1, L2 |
| `SDR21-051` | §4.4/5 | `SWR21-021` | `SWR21-014` | ANA+HST / `analysis.prover`、`hosts.doctor` | L1, L3 |
| `SDR21-052` | §4.4/6 | `SWR21-012` | `SWR21-016` | LED+HST / `ledger.task_queue`、`hosts` | L1, L2 |
| `SDR21-053` | §4.4/7 | `SWR21-009` | — | SNP / `inventory.slicer` | L1 |
| `SDR21-054` | §4.4/8 | `SWR21-025` | `SWR21-015` | INT+QAV / `hosts`、`tools/generate_release_evidence.py` | L5 |
| `SDR21-055` | §3.2 四/4 | `SWR21-026` | `SWR21-015` | HOST / `hosts.concurrency_probe`、`app.service` | L1 |
| `SDR21-056` | §3.4 四、§3.3 三/2 | `SWR21-027` | `SWR21-005`, `SWR21-018` | GATE / `contracts.gates`、`app.service` | L1 |
| `SDR21-057` | §3.2 五、§3.4 一 | `SWR21-028` | `SWR21-013`, `SWR21-015` | GATE / `app.service`、`registry.events` | L1, L2 |
| `SDR21-058` | §3.4 二、§3.4 五/1 | `SWR21-029` | — | RPT / `reporting.clusters`、`reporting.generator` | L1, L2 |

---

## 3. 反向覆盖索引（SWR21 → SDR21，29 条无孤儿）

| 软件需求 | 责任域 / 目标模块 | 覆盖的系统需求（主） | 覆盖的系统需求（支撑） |
|---|---|---|---|
| `SWR21-001` | CON / `skill/schemas/` | `SDR21-001` | `SDR21-007`（x-untrusted-derived 注解承载） |
| `SWR21-002` | CON / `schema_validator.py` | `SDR21-002` | — |
| `SWR21-003` | CON / `skill/registry/` | `SDR21-003` | `SDR21-001` |
| `SWR21-004` | CON / `semantic_validator.py`、`errors.py` | `SDR21-004` | — |
| `SWR21-005` | CON / `gates.py`、`dag_guard.py` | `SDR21-005` | `SDR21-056` |
| `SWR21-006` | SNP / `paths.py`、`collector.py` | `SDR21-006`, `SDR21-044` | `SDR21-021`（快照复用挂载） |
| `SWR21-007` | SNP / `collector.py`、`manifest.py` | `SDR21-021` | — |
| `SWR21-008` | SNP / `signals.py`、`slicer.py` | `SDR21-022` | — |
| `SWR21-009` | SNP / `languages.py`、`slicer.py`、`reconcile.py` | `SDR21-023`, `SDR21-024`, `SDR21-046`, `SDR21-053` | `SDR21-021`（双分母对账） |
| `SWR21-010` | LED / `db.py`、`event_store.py` | `SDR21-016` | `SDR21-020`（salvage 重放）, `SDR21-044`（原子事务与哈希校验） |
| `SWR21-011` | LED / `locks.py` | `SDR21-018` | — |
| `SWR21-012` | LED / `task_queue.py` | `SDR21-017`, `SDR21-052` | `SDR21-008`（driver 不落盘 claim.json）, `SDR21-011`, `SDR21-014`, `SDR21-016`, `SDR21-019` |
| `SWR21-013` | LED / `budget.py`、`artifacts.py`、`usage.py` | `SDR21-019`, `SDR21-020`, `SDR21-050` | `SDR21-017`（工件原子发布）, `SDR21-048`（第二意见额度）, `SDR21-049`（S4 子额度）, `SDR21-057` |
| `SWR21-014` | HST / `doctor.py`、`probes.py` | `SDR21-009` | `SDR21-022`（探测档）, `SDR21-046`（三档保真外部工具）, `SDR21-047`（安全确认能力卡）, `SDR21-051`（S4 自探针） |
| `SWR21-015` | HST / 双适配器、`concurrency.py`、`retry.py` | `SDR21-012`, `SDR21-013` | `SDR21-007`（隔离 cwd）, `SDR21-054`（双宿主矩阵支撑）, `SDR21-055`, `SDR21-057` |
| `SWR21-016` | HST / `session_adapter.py`、`mcp_adapter.py` | `SDR21-014`, `SDR21-015`, `SDR21-045` | `SDR21-052`（claim_token 迟到拒收） |
| `SWR21-017` | INT / `SKILL.md`、`audit.py`、`app/service.py` | `SDR21-010`, `SDR21-011`, `SDR21-047` | `SDR21-006`, `SDR21-009`, `SDR21-020`, `SDR21-045`（非对称双引擎） |
| `SWR21-018` | ANA / `guards.py`、`packets.py`、`hunter.py`、`triage.py` | `SDR21-007`（双定界引擎）, `SDR21-025`, `SDR21-026`, `SDR21-027` | `SDR21-029`（Verify 包定界）, `SDR21-056` |
| `SWR21-019` | ANA / `connector.py`、`dedup.py` | `SDR21-028` | — |
| `SWR21-020` | ANA / `verifier.py`、`rating.py` | `SDR21-029`, `SDR21-030`, `SDR21-048` | — |
| `SWR21-021` | ANA / `prover.py` | `SDR21-031`, `SDR21-049`, `SDR21-051` | — |
| `SWR21-022` | KNW / `catalog.py`、`admission.py` | `SDR21-032`, `SDR21-033`, `SDR21-034` | — |
| `SWR21-023` | RPT / `coverage.py`、`secret_masker.py` | `SDR21-008`, `SDR21-035`, `SDR21-037` | — |
| `SWR21-024` | RPT / `generator.py`、`self_review.py`、`cost.py` | `SDR21-036`, `SDR21-038` | `SDR21-005`, `SDR21-008`, `SDR21-009`, `SDR21-017`, `SDR21-034` |
| `SWR21-025` | INT+QAV / `app/release.py`、`tools/`、`tests/<domain>/` | `SDR21-039`, `SDR21-040`, `SDR21-041`, `SDR21-042`, `SDR21-043`, `SDR21-054` | — |
| `SWR21-026` | HOST / `hosts.concurrency_probe`、`app.service` | `SDR21-055` | — |
| `SWR21-027` | GATE / `contracts.gates`、`app.service` | `SDR21-056` | — |
| `SWR21-028` | GATE / `app.service`、`registry.events` | `SDR21-057` | — |
| `SWR21-029` | RPT / `clusters.py`、`generator.py` | `SDR21-058` | — |

---

## 4. 覆盖性命题与机械证明

本文件保证以下三个命题，全部由 CI（`tests/contracts/test_requirements_traceability.py`）机械断言：

1. **命题 A（正向全覆盖）**：`{SDR21-001..058}` 中每一条都在 JSON 矩阵中出现，且 `primary_swr` 非空。
2. **命题 B（反向无孤儿）**：`{SWR21-001..029}` 中每一条都至少被一条映射的 `primary_swr` 或 `supporting_swr` 引用。
3. **命题 C（引用有效性）**：矩阵中出现的每个 `SDR21-*`/`SWR21-*` 标识都能在两份上游需求文档的条目表中找到（防止编号笔误造成幽灵引用）；同时文档条目集合与矩阵集合**完全相等**（防止"文档有、矩阵漏"）。

当前状态（2026-11-29 基线 + 设计审查修复批 + 残余缺口清理批复核 + 2026-12-09 并发探测批 + 2026-12-10 G1 分类学回写批、补洞机制批与九问追溯回写批，见 JSON `status` 字段，实测证据口径）：58/58 覆盖、29/29 回溯、无幽灵引用；`IMPLEMENTED` 51 条、`PARTIAL` 7 条、`PENDING` 0 条（2026-12-06 设计审计批：`SDR21-047`/`SDR21-048` 按本文 §4 约定改判 `IMPLEMENTED` + `residual_gap`——前者探针单向性是设计裁决、后者同模型缺口是已披露设计边界且缓解机制全部落地；2026-12-10 九问追溯回写批：`SDR21-011/013/019/026` 的 flag 面/超时推导/扇出公式/包预算优先级条款按代码现状回写，状态不变）。`PARTIAL` 残留缺口清单（P1/P2/P3 优先级）全部记录在 JSON `residual_gap`，是后续 P1 批次的直接输入；`IMPLEMENTED` 条目也可携带 `residual_gap`，仅用于记录不影响需求主体的加固项或已披露的设计边界。

> **与 STR 状态的口径差异**：当前 7 条 `PARTIAL`（`SDR21-039..043` 发布证据类 + `SDR21-051/054` §4.4 行级披露类；`SDR21-047/048` 已于 2026-12-06 改判 `IMPLEMENTED` + `residual_gap`）表示 **V2.1.18 统一出证尚未重跑**——`docs/evidence/release_gate_summary.json` 上次生成于 `2026-12-11`（`schema_version: "1.0"`、150 类口径，早于 D3b/Objective-C 批），需真宿主凭据与 `doctor --probe` 实测后由 `tools/generate_release_evidence.py` 重生成；而 [`swr_str_traceability_v2_1.json`](swr_str_traceability_v2_1.json) 中对应 STR 的 `EVIDENCED` 仅表示**测试资产已存在且可执行**。两者不矛盾：STR 状态证明“能出证”，SDR 状态记录“已出证”。

---

## 5. 维护操作

- **新增系统需求**：先在 `SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md` 登记 → 在 JSON `mappings` 增加条目（`primary_swr` 必须已存在或同批新增 `SWR`）→ 重跑 CI。
- **新增软件需求**：先在 `SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md` 登记 → 在 JSON 中至少被一条映射引用 → 重跑 CI。
- **状态翻转**：仅修改 JSON `status`/`residual_gap`，以新一次实测证据为依据；本文件正文不手工改状态。
- **归档关系**：本文件不取代任何上游文档；上游文档修订（§5 变更纪律）触发时，本文件与 JSON 是第一个必须同步的下游资产。
