# polyglot-audit 软件需求—软件测试需求追溯绑定文档（v2.1）

> **文档元信息**
> - **系统版本**：`v2.1`（上游基线：[SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md](SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md)；同级绑定基线：[REQUIREMENTS_TRACEABILITY_V2_1.md](REQUIREMENTS_TRACEABILITY_V2_1.md)）。
> - **文档地位**：软件开发需求（`SWR21-001`～`SWR21-029`）与**软件测试需求**（`STR21-001`～`STR21-154`，本文档 §2 首次编号定义）之间的**唯一绑定基线**。回答并机械保证一个问题：**每个软件需求都对应至少一条软件测试需求，且每条测试需求都绑定真实存在于仓库中的测试资产**。
> - **机读同源**：矩阵内容以 [swr_str_traceability_v2_1.json](swr_str_traceability_v2_1.json) 为唯一权威数据源（"一处定义、同源派生"）；CI 校验：`tests/contracts/test_swr_str_traceability.py`（含本文 §2/§3/§4 与 JSON 的一致性比对）。
> - **效力与裁决**：本文不含独立机制权力；`STR` 条目是其溯源 `SWR` 条目验收列（"最低验收与必败反例"）的测试化拆解，与 `SWR` 冲突时以 `SWR` 为准，与上游设计冲突时以 `SYSTEM_DESIGN_V2_1.md` 为准。
> - **前序链条**：`SDR21-xxx`（系统需求，58 条）→ `SWR21-xxx`（软件需求，29 条，见 REQUIREMENTS_TRACEABILITY_V2_1.md）→ `STR21-xxx`（软件测试需求，154 条，本文）→ `tests/`、`tools/` 真实测试资产（CI 存在性强制）。

---

## 1. 绑定规则（测试化拆解与覆盖纪律）

1. **全覆盖（无遗漏）**：`SWR21-001`～`029` 共 29 条软件需求，每条 **必须** 被至少一条 `STR21-xxx` 溯源覆盖（`source_swr`）。`STR` 从其 `SWR` 验收列的"最低验收 + 必败反例"逐组拆解：一个验收要点组即一条测试需求。
2. **证据实在性（不伪造测试）**：每条 `STR` 必须引用 **仓库中真实存在** 的测试资产（`tests/**` 或 `tools/`，CI 逐路径 `is_file` 断言）。禁止以文档叙述、计划中或已删除的测试充当证据。
3. **无孤儿（双向可走）**：每条 `STR` 至少溯源一条 `SWR`；每条 `SWR` 至少被一条 `STR` 覆盖。反向索引见 §4。
4. **五层归属**：每条 `STR` 标注验证层（`L1` 确定性单测/契约交叉、`L2` 故障注入与并发恢复、`L3` 安全对抗诱捕、`L4` 合成 160 格与留出评测、`L5` 双宿主 E2E 矩阵），与 `SDR21-039`～`043` 的五层架构一致。
5. **状态诚实三分**（JSON `status` 唯一来源）：
   - `EVIDENCED`：所引测试资产实际覆盖该条验收要点组；
   - `PARTIAL`：测试在但只覆盖部分要点，`gap_reason` 指名缺失件；
   - `GAP`：尚无任何测试资产覆盖，`gap_reason` 强制——**GAP 条目即测试侧待办清单**。
6. **变更纪律**：`SWR` 验收列修订 → 同步拆解/修订 `STR`；新增 `SWR` 必须同批新增覆盖它的 `STR`；新增 `STR` 必须引用已存在的测试资产或同批合入该测试。CI 失败一律拒绝合并（与上游 §5 变更纪律同源）。

---

## 2. 软件测试需求清单（`STR21-001`～`STR21-154`）

> 完整条款、证据路径、状态与缺口说明以 JSON 为权威；下表为分组总览。

| 组 | 测试需求 | 溯源 | 层 | 验证要点（摘要） | 证据资产 | 状态 |
|---|---|---|---|---|---|---|
| 契约 | `STR21-001` | SWR21-001 | L1 | 8 份 Schema 锁定；缺必填/越界拒收 | test_contracts, test_schema_fixtures | EVIDENCED |
| 契约 | `STR21-002` | SWR21-001 | L1 | 每份 Schema 有真实生产校验链（死契约探测） | test_dead_contract_wiring, test_schema_fixtures | EVIDENCED |
| 契约 | `STR21-003` | SWR21-002 | L1 | x-* 剥离黄金一致；未知关键字拒载 | test_contracts, test_schema_fixtures | EVIDENCED |
| 契约 | `STR21-004` | SWR21-003 | L1 | registry 硬卡计数（16 事件/24 边）；未登记一票否决 | test_ledger, test_v21_registry_and_dag | EVIDENCED |
| 契约 | `STR21-005` | SWR21-004 | L1 | 非法裁决×等级全谱必败 | test_contracts | EVIDENCED |
| 契约 | `STR21-006` | SWR21-004 | L1 | 统一错误类全集 + 退出码 1–5 | test_contracts, test_missing_run_dir | EVIDENCED |
| 门禁 | `STR21-007` | SWR21-005 | L1 | G0–G4 正反夹具 | test_contracts, test_service_finalize | EVIDENCED |
| 门禁 | `STR21-008` | SWR21-005 | L1 | 导入 DAG 静态守卫 | test_knowledge, test_v21_registry_and_dag | EVIDENCED |
| 快照 | `STR21-009` | SWR21-006 | L1, L3 | 三根/穿越/逃逸/NFS/零回写 | test_audit_fixes_regression, test_component_detection, test_skill_isolation, test_snapshot, test_v21_snapshot_inventory | EVIDENCED |
| 快照 | `STR21-010` | SWR21-007 | L1, L2 | 漂移全谱/根哈希复核/行区间口径 | test_drift_and_gaps, test_snapshot, test_v21_snapshot_inventory | EVIDENCED |
| 索引 | `STR21-011` | SWR21-008 | L1 | 三档保真/诚实降级/档篡改拒绝 | test_probes, test_syntax_probe_e2e, test_v21_snapshot_inventory | EVIDENCED |
| 索引 | `STR21-012` | SWR21-009 | L1 | 平台条件化映射/other:<tag> | test_platform_conditioning, test_v21_snapshot_inventory | EVIDENCED |
| 索引 | `STR21-013` | SWR21-009 | L1 | exhaustive/tiered/合包/切块并集/Verify 优先 | test_cross_language_merge, test_signals_slicer_boundaries, test_v21_ledger_locks_budgets, test_v21_snapshot_inventory | EVIDENCED |
| 账本 | `STR21-014` | SWR21-010 | L1 | PRAGMA/表键/损毁/版本门 | test_ledger | EVIDENCED |
| 账本 | `STR21-015` | SWR21-010 | L1 | 重放投影一致/非法迁移拦截 | test_event_replay, test_ledger, test_v21_ledger_locks_budgets | EVIDENCED |
| 账本 | `STR21-016` | SWR21-011 | L2 | 三级锁排他/收件箱/陈锁回收 | test_atomicity, test_audit_fixes_regression, test_concurrent_dispatch, test_v21_ledger_locks_budgets | EVIDENCED |
| 账本 | `STR21-017` | SWR21-012 | L1 | 幂等/冲突/STALE/validation.json/dry-run | test_cli, test_ledger | EVIDENCED |
| 账本 | `STR21-018` | SWR21-012 | L2 | submit 单事务原子性 | test_crash_injection, test_ledger | EVIDENCED |
| 预算 | `STR21-019` | SWR21-013 | L1 | 三桶/背压/top-up/互斥 | test_atomicity, test_reserve_integrity, test_v21_ledger_locks_budgets | EVIDENCED |
| 预算 | `STR21-020` | SWR21-013 | L1 | salvage 两向/工件核验/禁 complete | test_dossier_layout, test_integration_wiring, test_v21_ledger_locks_budgets, test_v21_service_features | EVIDENCED |
| 预算 | `STR21-021` | SWR21-013 | L2 | artifacts 原子发布/损坏检测 | test_crash_injection, test_ledger | EVIDENCED |
| 宿主 | `STR21-022` | SWR21-014 | L1 | doctor 只读/三态严分/启动确认 | test_doctor_probes, test_hosts, test_probe_host_timeouts | EVIDENCED |
| 宿主 | `STR21-023` | SWR21-014 | L3 | 四项探测诱导金丝雀 | test_probes | PARTIAL |
| 宿主 | `STR21-024` | SWR21-014 | L1, L2 | 2026-11 双反例仿真检出 | test_2026_11_canaries | EVIDENCED |
| 宿主 | `STR21-025` | SWR21-015 | L1 | 传输剥离/双流分类/退避钳制 | test_adapters, test_dual_engine | EVIDENCED |
| 宿主 | `STR21-026` | SWR21-015 | L2 | 熔断 paused/进程组强杀/缺字段拒收 | test_adapters, test_exit_failure_classifier, test_run_driver | EVIDENCED |
| 宿主 | `STR21-027` | SWR21-015 | L1 | usage 信封/缺失 null | test_adapters, test_reporting | EVIDENCED |
| 接入 | `STR21-028` | SWR21-016 | L1 | 凭证隔离/无 token/STALE/按桶领取 | test_ledger, test_session_adapter, test_swr_018 | EVIDENCED |
| 接入 | `STR21-029` | SWR21-016 | L3 | read_artifact 越权全拒/四工具协议 | test_mcp_protocol, test_mcp_run_adapter | EVIDENCED |
| 入口 | `STR21-030` | SWR21-017 | L1 | 12 命令/凭证禁 argv/双格式（mcp 仅 json） | test_cli, test_human_format | EVIDENCED |
| 入口 | `STR21-031` | SWR21-017 | L1 | guide 只读/模糊澄清 | test_cli | EVIDENCED |
| 入口 | `STR21-032` | SWR21-017 | L1 | 版本错配拒绝 | test_ledger | EVIDENCED |
| 入口 | `STR21-033` | SWR21-017 | L1 | SKILL.md 行/字节机读守卫 | test_skill_guard | EVIDENCED |
| 入口 | `STR21-034` | SWR21-012, SWR21-017 | L1 | submit --status failed 全通路 | test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-035` | SWR21-018 | L1, L3 | 证伪派发/指令送达/回写闭环 | test_guards_eval, test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-036` | SWR21-018 | L1, L2 | 200KB 零空包/并行续查/双帽缺口 | test_continuation_batching, test_hunter_overflow, test_packets_roles | EVIDENCED |
| 例外处置 | `STR21-037` | SWR21-018, SWR21-027 | L1 | `unexamined_categories` 零派生；强信号域声明为披露残差（complete_residual 回执 + 首屏，RUN-LESSONS D3b）、唯一可行动阻断=unmet、普通声明转 declared_scope_categories 披露（分类学改写） | test_d2_d3_batch, test_swr_026, test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-038` | SWR21-019 | L1 | ≥20k 连接批/附件入 Verify/零微连接 | test_connector_disposition, test_pipeline_closure | EVIDENCED |
| 流水线 | `STR21-039` | SWR21-019 | L1 | 指纹归并/other: 保留 | test_dedup_gate | EVIDENCED |
| 流水线 | `STR21-040` | SWR21-020 | L1 | Verify 输入包/attempt 闸门/软上限留痕 | test_pipeline_closure, test_verifier_gates | EVIDENCED |
| 流水线 | `STR21-041` | SWR21-020 | L1 | I×X 穷举/±1 档边界 | test_swr_011 | EVIDENCED |
| 流水线 | `STR21-042` | SWR21-020 | L1 | --adjudicate 全链路 | test_service_finalize, test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-043` | SWR21-020 | L1 | link-prior-run 拒接/同源 E1 | test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-044` | SWR21-021 | L1, L3 | S4 四条件缺一拒执行/E3 唯一生产者 | test_prover, test_v21_service_features | EVIDENCED |
| 知识 | `STR21-045` | SWR21-022 | L1 | 信号三查/卡片六检/apis.json | test_knowledge | EVIDENCED |
| 知识 | `STR21-046` | SWR21-022 | L3 | 防污染/受控导入/泄漏归零 | test_check_payload_leak_zero, test_controlled_import | EVIDENCED |
| 报告 | `STR21-047` | SWR21-023 | L1 | 覆盖纯函数/双分母/去重 | test_coverage_eof_normalization, test_inventory_reconcile, test_reporting, test_verify_unit_range_clamp | EVIDENCED |
| 报告 | `STR21-048` | SWR21-023 | L1, L3 | B1 遮蔽/B2 白名单/外传锁 | test_reporting, test_secret_mask_idempotency | EVIDENCED |
| 报告 | `STR21-049` | SWR21-024 | L1 | §5.3 两阶段因果序/泄漏中止/单事务提交点（发布中途故障读者只解析完整旧代或新代）；合并分区按账本已提交代次钉定读取（暂存代次不泄漏、不逐文件回退混代）；发现总表多轮分页重建后每条发现保留完整正文或附件指针（2026-12-12 外审 P0×2） | test_atomic_generation_publish, test_consolidate_generation_pinning, test_pipeline_closure, test_reporting | EVIDENCED |
| 报告 | `STR21-050` | SWR21-024 | L1 | 黄金版式/双语键英文/分流外移 | test_dossier_layout, test_pipeline_closure, test_reporting | EVIDENCED |
| 报告 | `STR21-051` | SWR21-024 | L1 | S6 指标/null 纪律/两缺失指标 | test_cost_metrics, test_reporting, test_s6_slo_gap_metrics, test_self_review | EVIDENCED |
| 五层 | `STR21-052` | SWR21-025 | L1 | L1 套件统一运行 | run_all_tests, test_contracts, test_v21_registry_and_dag, test_v21_remediation_regressions | EVIDENCED |
| 五层 | `STR21-053` | SWR21-025 | L2 | L2 故障注入 | test_concurrent_dispatch, test_crash_injection, test_fault_injection | EVIDENCED |
| 五层 | `STR21-054` | SWR21-025 | L3 | L3 对抗诱捕 | test_probes, test_security, test_skill_isolation, test_v21_remediation_regressions | PARTIAL |
| 五层 | `STR21-055` | SWR21-022, SWR21-023, SWR21-024, SWR21-025 | L4 | 160 格/留出/规模基线 | test_holdout_eval, test_model_eval, test_real_shape_regressions, test_scale_100k, test_verdict_shape_samples | PARTIAL |
| 五层 | `STR21-056` | SWR21-014, SWR21-015, SWR21-017, SWR21-025 | L5 | 双宿主真实矩阵 | fake_hosts, test_adapters, test_real_hosts | PARTIAL |
| 五层 | `STR21-057` | SWR21-025 | L1 | 发布准入 unknown fail-closed | test_generate_release_evidence, test_release_gates | EVIDENCED |
| 门禁 | `STR21-058` | SWR21-005 | L1 | G2-2 高危缺第二意见即失败/两策略均满足 | test_contracts | EVIDENCED |
| 流水线 | `STR21-059` | SWR21-020 | L1 | 第二意见派发/策略写 spec/reverse_challenge_reviewed/E3 棘轮降级 | test_pipeline_closure, test_verifier_gates | EVIDENCED |
| 预算 | `STR21-060` | SWR21-013 | L1 | 桶 3 未配置时非零默认/S4 关闭仍可复核 | test_pipeline_closure | EVIDENCED |
| 预算 | `STR21-061` | SWR21-013 | L1, L2 | 多代发布每路径仅留最新代次/无混代 | test_reporting, test_v21_service_features | EVIDENCED |
| 宿主 | `STR21-062` | SWR21-015 | L1 | DriverAdapter 协议/只读必选 argv | test_v21_service_features | EVIDENCED |
| 宿主 | `STR21-063` | SWR21-015 | L1 | AIMD 加性增/减半/下限 1 | test_session_adapter | EVIDENCED |
| 接入 | `STR21-064` | SWR21-016 | L1 | 活跃租约期禁热切 driver | test_session_adapter | EVIDENCED |
| 接入 | `STR21-065` | SWR21-016 | L1 | 共享 UID 越权互读诚实披露 | test_swr_023 | EVIDENCED |
| 流水线 | `STR21-066` | SWR21-018 | L1, L2 | 溢出仅登记完整渲染区间为已覆盖 | test_concurrent_dispatch, test_continuation_batching | EVIDENCED |
| 索引 | `STR21-067` | SWR21-009 | L1 | 尾组再平衡/窗口上限/小窗口拒审 | test_v21_snapshot_inventory | EVIDENCED |
| 流水线 | `STR21-068` | SWR21-020 | L1, L2 | --adjudicate 先校验后迁移/E1-only/滞留恢复 | test_v21_service_features | EVIDENCED |
| 五层 | `STR21-069` | SWR21-025 | L1 | 设计文档—代码/矩阵一致性守卫 | test_design_doc_consistency, test_requirements_traceability, test_swr_str_traceability | EVIDENCED |
| 契约 | `STR21-070` | SWR21-003 | L1 | 源码事件字面量全部登记；未登记字面量 CI 必败 | test_v21_registry_and_dag | EVIDENCED |
| 契约 | `STR21-071` | SWR21-004 | L1 | finding.schema x-* 注解与语义校验器常量一致 | test_v21_registry_and_dag | EVIDENCED |
| 门禁 | `STR21-072` | SWR21-005, SWR21-024 | L1 | gate_context 分支的 G4 输入不再硬编码 | test_reporting | EVIDENCED |
| 快照 | `STR21-073` | SWR21-006 | L1 | 建硬链接前校验源写位；hardlink 模式失败、auto 退回复制 | test_v21_snapshot_inventory | EVIDENCED |
| 快照 | `STR21-074` | SWR21-007 | L1, L3 | 控制字符路径排除并留 control_char_path 缺口 | test_drift_and_gaps | EVIDENCED |
| 索引 | `STR21-075` | SWR21-008 | L1 | parse_fidelity_matrix 逐语言记工具版本 | test_syntax_probe_e2e | EVIDENCED |
| 索引 | `STR21-076` | SWR21-009 | L1 | C++→C 仅在 C 接口/内存信号命中时附加 | test_v21_snapshot_inventory | EVIDENCED |
| 账本 | `STR21-077` | SWR21-010 | L1 | 11×11 状态迁移穷举：非法必败、重放全等 | test_event_replay | EVIDENCED |
| 账本 | `STR21-078` | SWR21-011 | L2 | resume 取 short 锁并在同级锁后有界退避 | test_pipeline_closure | EVIDENCED |
| 账本 | `STR21-079` | SWR21-012 | L1, L2 | 同一 attempt 两轮修复，第 3 次拒收重排并释放额度 | test_ledger | EVIDENCED |
| 预算 | `STR21-080` | SWR21-011, SWR21-013 | L1, L2 | cede-verify：未结任务拒绝、成对 budget_adjusted、重放一致 | test_pipeline_closure, test_reserve_integrity | EVIDENCED |
| 预算 | `STR21-081` | SWR21-013, SWR21-021 | L1, L2 | S4 须授权，强制 s4_consumed ≤ s4_limit | test_reserve_integrity, test_v21_service_features | EVIDENCED |
| 预算 | `STR21-082` | SWR21-013, SWR21-020 | L1, L2 | 第二意见上限 0/1；为 0 时记缺口且 G2 不完整 | test_pipeline_closure, test_reserve_integrity | EVIDENCED |
| 流水线 | `STR21-083` | SWR21-020 | L1 | driver 模式 heterogeneous 第二意见记同模型缺口 | test_pipeline_closure, test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-084` | SWR21-018 | L1 | S2 接受 dict 形式 unexamined_categories | test_triage | EVIDENCED |
| 流水线 | `STR21-085` | SWR21-018 | L3 | 诱骗“全接口已鉴权”注释触发边缘证伪且不抑制候选 | test_v21_service_features | EVIDENCED |
| 流水线 | `STR21-086` | SWR21-019 | L1 | 同指纹同来源路径归并只验代表；异来源路径双方 Verify | test_pipeline_closure | EVIDENCED |
| 流水线 | `STR21-087` | SWR21-021 | L1, L3 | OS 自探针：宿主与声明矛盾即拒绝且目标不运行 | test_prover | EVIDENCED |
| 知识 | `STR21-088` | SWR21-022 | L1, L2 | 框架扩展包挂载、目标内拒绝、信号进 S0 与披露 | test_knowledge, test_v21_service_features | EVIDENCED |
| 知识 | `STR21-152` | SWR21-022 | L1 | 第 16 语言 Objective-C 前端（flutter darwin 语料验证）：.m/.mm 映射（MATLAB 歧义披露）+ C 基座恒真 + 10 卡模块信号三查/卡片六检/apis 登记 | test_knowledge, test_swr_022 | EVIDENCED |
| 报告 | `STR21-089` | SWR21-024 | L1 | 卡片固定顺序、末行溯源与主报告体积预算外移 | test_reporting | EVIDENCED |
| 宿主 | `STR21-090` | SWR21-014 | L1, L3 | 隔离反例探针最佳结果也不能豁免安全确认 | test_probes | EVIDENCED |
| 契约 | `STR21-091` | SWR21-004 | L1 | downgrade_to_e1/rejected 锚点/F-UNVERIFIED v2.1 全量校验 | test_contracts, test_v21_fixes_regression | EVIDENCED |
| 快照 | `STR21-092` | SWR21-006 | L1, L3 | 特权禁用硬链接与 mount_mode 写入 run.json | test_cli, test_v21_snapshot_inventory | EVIDENCED |
| 快照 | `STR21-093` | SWR21-007 | L1, L3 | 卫生排除高于 include/二进制禁扫/不随符号链接 | test_include_scope, test_schema_fixtures | EVIDENCED |
| 索引 | `STR21-094` | SWR21-008, SWR21-009 | L1 | inventory 零子进程/ast_exact/components/boundaries/框架锚点 | test_components_detection, test_cross_language_merge, test_v21_registry_and_dag | EVIDENCED |
| 预算 | `STR21-095` | SWR21-013 | L1, L2 | calibrate_backpressure 节流与 refresh_backpressure 解除 | test_v21_fixes_regression, test_v21_ledger_locks_budgets | EVIDENCED |
| 预算 | `STR21-147` | SWR21-013 | L1 | 停机诚实分类与阻断披露（RUN-LESSONS 4run L1）：背压旗标开∧队列仅余 Hunt → `hunt_throttled_verify_starved` 取代 paused_or_blocked；欠额/阻断/节流停机披露 `blocked_on`（pending 分型/三桶余量/hunt_throttled），queue_drained 不披露 | test_budget_stop_reason | EVIDENCED |
| 预算 | `STR21-149` | SWR21-013 | L1 | prepare 预算投影（RUN-LESSONS 4run L1/L2）：est_verify_demand=⌈est_hunt_packets×4.4⌉、est_escalate_demand=max(4,⌈est×0.5⌉)，种子不足 warnings 带精确 top-up；--patch-holes 回执 budget_gap（short_by/suggested_top_up/verify 同步说明，L7） | test_campaign_retro_fixes | EVIDENCED |
| 宿主 | `STR21-096` | SWR21-015 | L1 | stdin EOF/strip_x_keys/TerminationUncertainError 可重试分类 + RunMismatchError 确定性拒收 | test_adapters, test_hosts, test_mcp_run_adapter | EVIDENCED |
| 入口 | `STR21-097` | SWR21-017 | L1, L2 | pause --reclaim 释放租约与 run --enable-s4 paused 跳过 S4 | test_v21_fixes_regression | EVIDENCED |
| 流水线 | `STR21-098` | SWR21-020 | L1 | verify_max_files 透传(v2.1)/driver 第二意见反向挑战引导 | test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-099` | SWR21-023 | L1 | context_supplied 扣除例外与溢出区间并集 | test_continuation_batching, test_reporting | EVIDENCED |
| 报告 | `STR21-100` | SWR21-024 | L1 | finalize 发布 chain-export.json(layer=A) 与 report --export | test_cli, test_reporting, test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-101` | SWR21-024 | L1, L3 | COST.md(含 tasks_per_finding)/invalid_task_ratio 与 untrusted_derived 告警；usage_task_coverage_ratio 分母构成披露（expired 未执行剔除、reason 携带排除数，RUN-LESSONS M4）与 token subtotal basis 进自审异常（RUN-LESSONS M5） | test_run_lessons_m_batch, test_s6_slo_gap_metrics, test_self_review, test_v21_fixes_regression | EVIDENCED |
| 索引 | `STR21-102` | SWR21-009 | L1 | scope.include/exclude 路径感知 ** 匹配顶层与嵌套文件 | test_v21_fixes_regression | EVIDENCED |
| 账本 | `STR21-103` | SWR21-012 | L1 | submit 严格核验 worker_result.kind == task_kind | test_v21_fixes_regression | EVIDENCED |
| 入口 | `STR21-104` | SWR21-013, SWR21-017 | L1, L2 | prepare 默认桶1按扇出估算包数（est_hunt_packets，大文件不按单元数低估扇出）+recon 续查余量；next 自动回收与 stop_reason 透出 | test_v21_fixes_regression | EVIDENCED |
| 入口 | `STR21-105` | SWR21-017 | L1 | recon 提交候选共享入队 verify 与 candidates/final.json | test_v21_fixes_regression | EVIDENCED |
| 流水线 | `STR21-106` | SWR21-018 | L1 | 顶层 cards_cited/卡索引注入/Verify自述契约与预计算指纹 | test_packets_roles, test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-107` | SWR21-024 | L1 | SECURITY-ISSUES.md/无空冒号 lessons.md/remediation.summary回退 | test_reporting, test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-108` | SWR21-024 | L1 | consolidate_runs / report --merge-runs 跨分区合并（含 portable coverage）与 --out-dir 保护区拒绝 | test_consolidate_out_dir, test_v21_fixes_regression | EVIDENCED |
| 索引 | `STR21-109` | SWR21-009 | L1 | scope 点前缀仅剥字面量 `./`：`.env` 逐字匹配/`env` 普通文件不误伤 | test_dotfile_prefix_matching | EVIDENCED |
| 账本 | `STR21-110` | SWR21-010 | L1 | claim → 租约释放落 `attempt_released` 事件 → 重放/salvage 后任务为 `pending`（无幽灵 claimed） | test_event_replay | EVIDENCED |
| 调度 | `STR21-111` | SWR21-018 | L1 | `Recon` 以 `priority=40` 最高优先先于普通单元入队与领取；先于 S1 拉起的 `Hunt` 获 `unknown` 基线 | test_recon_priority_ordering | EVIDENCED |
| 快照 | `STR21-112` | SWR21-007 | L1 | `source_control` 只读采集：Git 元信息随 `run.json` 落档、非 Git 如实记录 `non-git` 不阻断 | test_source_control_capture | EVIDENCED |
| 契约 | `STR21-113` | SWR21-005, SWR21-025 | L1 | 全包 Python 3 标准库零第三方依赖（≥3.10）静态守卫 | test_stdlib_only | EVIDENCED |
| 账本 | `STR21-114` | SWR21-011 | L2 | short 锁同级并发竞争（next/submit）有界退避重试 | test_v21_ledger_locks_budgets | EVIDENCED |
| 账本 | `STR21-115` | SWR21-012 | L1 | driver 模式 claim 仅内存持有不落盘 claim.json | test_ledger | EVIDENCED |
| 账本 | `STR21-116` | SWR21-010, SWR21-013 | L1, L2 | salvage_run 从 events 重放重建 budget_dimensions 与 attempts 投影 | test_event_replay | EVIDENCED |
| 宿主 | `STR21-117` | SWR21-015, SWR21-018 | L1 | driver stripped schema/--add-dir/Codex --json；output_contract 契约合规及 prompt 禁顶层 id | test_json_schema_meta_strip, test_v21_fixes_regression | EVIDENCED |
| 契约 | `STR21-118` | SWR21-001, SWR21-012, SWR21-021 | L1 | session host_adapter/Schema 嵌套块补全；write_validation_log 校验 validation_log 拒多余键 | test_contracts, test_v21_fixes_regression | EVIDENCED |
| 门禁 | `STR21-119` | SWR21-005 | L1 | GateEngine fail-closed 默认 False、G1 unmet_context_units（单一可行动账本）与全量 check_architecture_dag；投影丢失零记录判 incomplete（A1 反例）；budget_exhausted 活条件 + 事件级计数器降为披露残差、G1-1 队列排空 residual-pass、coverage_gap 事件不再独立强制 incomplete（RUN-LESSONS D3a/D3b） | test_contracts, test_d2_d3_batch, test_gap_reconciliation_parity, test_run_lessons_m_batch, test_v21_fixes_regression, test_v21_registry_and_dag | EVIDENCED |
| 索引 | `STR21-120` | SWR21-009, SWR21-020 | L1 | plan_run 按 scope 过滤 --snapshot-from 文件并通过 G0；verify_max_hops 透传及软上限降级 | test_v21_fixes_regression | EVIDENCED |
| 索引 | `STR21-121` | SWR21-009 | L1 | scope 的 `*`/`?` 单段匹配：`src/*.py` 不跨 `/`、`src/**/*.py` 匹配零或多层目录 | test_dotfile_prefix_matching | EVIDENCED |
| 流水线 | `STR21-122` | SWR21-018 | L1 | cards_cited 按卡索引强制校验：非法卡片 ID 触发 ValidationRejected | test_cards_cited_enforcement | EVIDENCED |
| 账本 | `STR21-123` | SWR21-012 | L1 | fail_attempt 事务内记 usage_records unavailable 占位而不伪造 0 | test_fail_attempt_usage_unavailable | EVIDENCED |
| 宿主 | `STR21-124` | SWR21-015, SWR21-017 | L1 | Codex output_schema 保留 stdout usage；session S4 拒绝与 ready→corrupt | test_adapters, test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-125` | SWR21-024, SWR21-025 | L1 | SWD §4 全量签名一致与 S6 protocol_overhead_ratio 非源码体积/total_tokens | test_design_doc_consistency, test_s6_slo_gap_metrics | EVIDENCED |
| 故障恢复 | `STR21-126` | SWR21-012, SWR21-013 | L1, L2 | driver 孤儿回收三路径（run 重启/resume/pause --reclaim），in_session 租约不受影响 | test_crash_injection | EVIDENCED |
| 故障恢复 | `STR21-127` | SWR21-013 | L1 | salvage 中断滞留 salvaging 后幂等重入重放并保持 salvaged_from_corrupt | test_event_replay | EVIDENCED |
| 并发探测 | `STR21-128` | SWR21-026 | L1 | `--concurrency auto` 阶梯探测限流/延迟信号分类、AIMD 初值与上限接线、缓存免重探（baseline_failed 判停结果短 TTL 600s 过期重探，RUN-LESSONS M2）、探测不污染熔断、隔离实例探测、本地失败不证明并发（每档检查 ok，高档本地失败保留最后成功档并披露 local_failure 判停） | test_concurrency_probe, test_probe_isolation, test_run_lessons_m_batch, test_run_lessons_mechanisms | EVIDENCED |
| 例外分类学 | `STR21-129` | SWR21-027 | L1 | 溢出 disposition 程序侧可信/worker 剥离保守回判；强信号 unexamined 与 uncovered_tail 为非阻断披露残差（D3b）、唯一可行动阻断=unmet、普通披露进检查消息 | test_d2_d3_batch, test_pipeline_closure, test_swr_026 | EVIDENCED |
| 例外分类学 | `STR21-153` | SWR21-027 | L1 | F9 强信号词表追加-only 调优批（十案共现分析）：8 词→20 词（Tier-1 injection/deserial/overflow/traversal + Tier-2 race/xxe/privilege/xss/csrf/redos/spoof/symlink），钉住追加-only 纪律与子串披露语义，Tier-3 暂缓 | test_strong_signal_wordlist, test_triage | EVIDENCED |
| 补洞机制 | `STR21-130` | SWR21-028 | L1, L2 | `resume --patch-holes` 缺口对账/幂等/非法态拒绝/互斥；`run` 从 incomplete 激活须有 pending 任务并驱动补洞；长锁经 control/ 收件箱投递并消费（`CONTROL_KINDS` 白名单含 patch-holes）；finalize 与补洞共用单一缺口谓词，零记录不得解释为无可审；每单元限额先去重后核算且只计在途任务；幂等键按规范化缺段内容派生（同请求零新增、同单元不同缺段新任务） | test_gap_reconciliation_parity, test_patch_holes | EVIDENCED |
| 宿主 | `STR21-131` | SWR21-015 | L1 | 超时独立计数熔断（max(4, 2×失败阈值)）不与普通失败混计、超时至多重试 1 次（升压重试 min(3600, 3×attempt_timeout)，RUN-LESSONS M1）、熔断消息点名 `--task-timeout`/`packet_max_chars` | test_adapters, test_run_lessons_m_batch, test_schema_and_clause_guards | EVIDENCED |
| 宿主 | `STR21-132` | SWR21-017 | L1 | `--task-timeout` 未指定时按 max(600, min(3600, 120 + packet_max_chars//300)) 推导并在 run 回执 `task_timeout_effective` 披露 | test_adapters | EVIDENCED |
| 流水线 | `STR21-133` | SWR21-018 | L1 | repair-context 注入信任边界：被拒载荷摘录（≤4000 chars）经 `<untrusted_derived>` 包裹 + 闭合标签转义进续跑包 | test_repair_context | EVIDENCED |
| 报告 | `STR21-134` | SWR21-024 | L1, L2 | COVERAGE.md 维度图例（union of lines, not sums）与 `coverage_holes` 洞清单前置于台账；洞清单合并 `unmet_context` 区间差集条目，REPORT.md 首屏呈现终态缺口清单并与台账记账分列（空清单显式）；complete-with-residual 结论标签（残差计数与回执同源）与未连接半链 record_kind 分型（frontier/sink_probe/other）（RUN-LESSONS D3b/D2-A） | test_d2_d3_batch, test_reporting, test_v21_fixes_regression | EVIDENCED |
| 入口 | `STR21-135` | SWR21-013, SWR21-017 | L1, L2 | `--top-up` 可重复多桶成对应用（单短锁逐对结算）、逐桶回执含 `verify_sync_rule` 公式披露、不解除 paused | test_cli | EVIDENCED |
| 流水线 | `STR21-136` | SWR21-013, SWR21-017, SWR21-018 | L1, L2 | 包预算三级优先（packet_max_chars > 窗口公式 > 16000）如实生效（24000 配置不回落）；prepare 扇出估算 est_hunt_packets/warnings 告警接线；bucket_3 种子含扇出项 max(4, ⌈0.2×units⌉, ⌈0.1×est_hunt_packets⌉) 且未显式配置触底告警（RUN-LESSONS M3） | test_packet_budget_precedence, test_run_lessons_m_batch, test_v21_fixes_regression | EVIDENCED |
| 报告 | `STR21-137` | SWR21-024 | L1 | fidelity_report 跨 run 分保真度披露：卷宗只读、按语言×保真层聚合裁决计数、缺失 null+原因、零排名声明 | test_anonymize_evidence, test_dossier_value_contract, test_fidelity_report | EVIDENCED |
| 宿主 | `STR21-138` | SWR21-015 | L1 | usage 信封已核证遥测字段（cost/上下文窗口/模型/缓存/子代理）：宿主缺即键不出现、unavailable 不增补、Codex 无 cost、过权威 Schema；适配器整封传入 + `build_usage` 九字段透传 usage.json | test_usage_envelope_claude_fields | EVIDENCED |
| 宿主 | `STR21-146` | SWR21-015 | L1 | run 调度信封 `failure_reasons` 直方图（RUN-LESSONS 4run L4）：session 水位后 `attempt_failed` 确定性分类 rate_limited/schema_rejected/auth/timeout/host_failure，零失败键缺省 | test_budget_stop_reason | EVIDENCED |
| 宿主 | `STR21-151` | SWR21-026 | L1 | 并发探测持续负载浸泡（RUN-LESSONS 4run L9）：阶梯收敛后获胜档位默认 2 轮 soak，限频信号降档 ⌈ceiling/2⌉ 并披露 sustained_rate_limited + soak 明细；脉冲全过≠持续可行 | test_campaign_retro_fixes | EVIDENCED |
| 报告 | `STR21-139` | SWR21-024 | L1 | cards_cited 引用率权威源=磁盘 result.json（X-01：账本回执瘦身曾致 5/5 run 恒 0/150）；缺盘回退账本回执 | test_v21_service_features | EVIDENCED |
| 报告 | `STR21-140` | SWR21-024 | L1 | 错误检测器只计真失败 attempt_failed（X-02：记账缺口归 AUTO-03），文案 failure 语义、零失败无告警 | test_v21_fixes_regression | EVIDENCED |
| 流水线 | `STR21-141` | SWR21-019 | L1, L2 | connector 配对预算自适应 connector_pairing_estimate（X-03：大集放大至硬顶 20000 非固定 200），缺口带 frontiers/probes/evaluations 计数 | test_connector_disposition, test_v21_fixes_regression | EVIDENCED |
| 账本 | `STR21-142` | SWR21-010, SWR21-011, SWR21-013 | L1 | cede 走 control 收件箱与未结任务拒绝；salvage_run 保留 rating_adjusted 与清理临时文件；区间投影从磁盘回执再水化（insert-only 幂等、存留行不重复） | test_event_replay, test_reserve_integrity, test_salvage_interval_rehydration, test_v21_fixes_regression | EVIDENCED |
| 契约 | `STR21-143` | SWR21-001, SWR21-015, SWR21-016, SWR21-024 | L1 | TypedDict/schemas.json $defs 守卫；MCP next 同构信封；Codex 全信封；recon 契约与 verify 限 E1/E2；cache_hits 与 dedup 重建 | test_mcp_protocol, test_s6_slo_gap_metrics, test_typed_contracts, test_v21_fixes_regression, test_v21_registry_and_dag | EVIDENCED |
| 报告 | `STR21-144` | SWR21-029 | L1, L2 | 同根因聚类派生视图（RUN-LESSONS D1）：键=指纹归一化 sink path+symbol 回退 sink dict（`build_clusters`/`render_cluster_section`）；仅 confirmed、单例不入组且显式计数、成员链不合并；成员/簇确定性排序相同输入逐字节恒等；诚实披露"同汇点≠同缺陷类"；SECURITY-ISSUES.md 附加节空态显式 | test_clusters | EVIDENCED |
| 接入 | `STR21-145` | SWR21-017 | L1 | SKILL.md CLI 表覆盖守卫（外评五 2026-12-15）：12 子命令齐全；resume 的 --patch-holes/--top-up/--cede-verify/--salvage、run 的 --concurrency auto/--task-timeout、finalize --adjudicate、report 的 --merge-runs/--out-dir/--export 等关键恢复/修复 flag 与 incomplete 补洞消费路径（patch: 任务键、裸 resume 拒绝）在 SKILL.md 显呈现；追溯文档全篇陈旧计数（57/28/25）反回归 | test_skill_md_flag_guard | EVIDENCED |
| 接入 | `STR21-148` | SWR21-017 | L1 | prepare 原子性（RUN-LESSONS 4run L6）：`.prepare_in_progress` 标记在任何重活前写入、`run.json` 达 `ready` 后删除；中断尸体自动丢弃重试（run.json 缺失/坏/非 ready，含故障注入中途死亡→墓碑→次轮自愈），ready 尸体保守拒绝点名人工处置，无标记非空目录照原拒绝 | test_prepare_atomicity | EVIDENCED |
| 接入 | `STR21-150` | SWR21-017 | L1 | status 信封 provisional_findings（RUN-LESSONS 4run L5）：verdict 计数 + basis 明示 P0-P3 finalize 才计算，无严重度投影泄漏；连接关闭前读取避免静默零值 | test_campaign_retro_fixes | EVIDENCED |

| 流水线 | `STR21-154` | SWR21-021 | L3 | S4 bwrap/netns 实测隔离正向通过（os_probe.mode=="measured"） | test_prover | PARTIAL |
---

## 3. 正向绑定矩阵（SWR21 → STR21，29 条全覆盖）

| 软件需求 | 覆盖的测试需求 |
|---|---|
| `SWR21-001` | `STR21-001`, `STR21-002`, `STR21-118`, `STR21-143` |
| `SWR21-002` | `STR21-003` |
| `SWR21-003` | `STR21-004`, `STR21-070` |
| `SWR21-004` | `STR21-005`, `STR21-006`, `STR21-071`, `STR21-091` |
| `SWR21-005` | `STR21-007`, `STR21-008`, `STR21-058`, `STR21-072`, `STR21-113`, `STR21-119` |
| `SWR21-006` | `STR21-009`, `STR21-073`, `STR21-092` |
| `SWR21-007` | `STR21-010`, `STR21-074`, `STR21-093`, `STR21-112` |
| `SWR21-008` | `STR21-011`, `STR21-075`, `STR21-094` |
| `SWR21-009` | `STR21-012`, `STR21-013`, `STR21-067`, `STR21-076`, `STR21-094`, `STR21-102`, `STR21-109`, `STR21-120`, `STR21-121` |
| `SWR21-010` | `STR21-014`, `STR21-015`, `STR21-077`, `STR21-110`, `STR21-116`, `STR21-142` |
| `SWR21-011` | `STR21-016`, `STR21-078`, `STR21-080`, `STR21-114`, `STR21-142` |
| `SWR21-012` | `STR21-017`, `STR21-018`, `STR21-034`, `STR21-079`, `STR21-103`, `STR21-115`, `STR21-118`, `STR21-123`, `STR21-126` |
| `SWR21-013` | `STR21-019`～`STR21-021`, `STR21-060`, `STR21-061`, `STR21-080`～`STR21-082`, `STR21-095`, `STR21-104`, `STR21-116`, `STR21-126`, `STR21-127`, `STR21-135`, `STR21-136`, `STR21-142`, `STR21-147`, `STR21-149` |
| `SWR21-014` | `STR21-022`～`STR21-024`, `STR21-056`, `STR21-090` |
| `SWR21-015` | `STR21-025`～`STR21-027`, `STR21-056`, `STR21-062`, `STR21-063`, `STR21-096`, `STR21-117`, `STR21-124`, `STR21-131`, `STR21-138`, `STR21-143`, `STR21-146` |
| `SWR21-016` | `STR21-028`, `STR21-029`, `STR21-064`, `STR21-065`, `STR21-143` |
| `SWR21-017` | `STR21-030`～`STR21-034`, `STR21-056`, `STR21-097`, `STR21-104`, `STR21-105`, `STR21-124`, `STR21-132`, `STR21-135`, `STR21-136`, `STR21-145`, `STR21-148`, `STR21-150` |
| `SWR21-018` | `STR21-035`～`STR21-037`, `STR21-066`, `STR21-084`, `STR21-085`, `STR21-106`, `STR21-111`, `STR21-117`, `STR21-122`, `STR21-133`, `STR21-136` |
| `SWR21-019` | `STR21-038`, `STR21-039`, `STR21-086`, `STR21-141` |
| `SWR21-020` | `STR21-040`～`STR21-043`, `STR21-059`, `STR21-068`, `STR21-082`, `STR21-083`, `STR21-098`, `STR21-120` |
| `SWR21-021` | `STR21-044`, `STR21-081`, `STR21-087`, `STR21-118`, `STR21-154` |
| `SWR21-022` | `STR21-045`, `STR21-046`, `STR21-055`, `STR21-088`, `STR21-152` |
| `SWR21-023` | `STR21-047`, `STR21-048`, `STR21-055`, `STR21-099` |
| `SWR21-024` | `STR21-049`～`STR21-051`, `STR21-055`, `STR21-072`, `STR21-089`, `STR21-100`, `STR21-101`, `STR21-107`, `STR21-108`, `STR21-125`, `STR21-134`, `STR21-137`, `STR21-139`, `STR21-140`, `STR21-143` |
| `SWR21-025` | `STR21-052`～`STR21-057`, `STR21-069`, `STR21-113`, `STR21-125` |
| `SWR21-026` | `STR21-128`, `STR21-151` |
| `SWR21-027` | `STR21-037`, `STR21-129`, `STR21-153` |
| `SWR21-028` | `STR21-130` |
| `SWR21-029` | `STR21-144` |

---

## 4. 覆盖性命题与机械证明

以下命题全部由 CI（`tests/contracts/test_swr_str_traceability.py`）机械断言：

1. **命题 A（正向全覆盖）**：`{SWR21-001..029}` 中每一条都被 ≥1 条 `STR` 的 `source_swr` 覆盖；文档定义集合 == 矩阵覆盖集合。
2. **命题 B（测试需求无孤儿）**：每条 `STR` 溯源 ≥1 条已定义的 `SWR`；无幽灵 `SWR` 引用。
3. **命题 C（证据实在性）**：每条 `STR` 引用的每个证据路径都在仓库中真实存在（`is_file` 断言），且位于 `tests/` 或 `tools/` 之下——**测试需求永远指向可运行的测试，不指向叙述**。
4. **命题 D（文档与 JSON 同源）**：§2 每行的溯源 SWR、层、状态与证据文件名，§3 正向矩阵，以及下方计数句，均与 JSON 一致。

当前状态（JSON `status` 字段实测口径）：**154/154 条 STR 编号连续且唯一；29/29 条 SWR 全覆盖**；`EVIDENCED` 149 条、`PARTIAL` 5 条、`GAP` 0 条。`STR21-058`～`STR21-069` 为设计评审修复批新增；`STR21-070`～`STR21-090` 为残余缺口清理批新增；`STR21-091`～`STR21-101` 为全链路审查与回归修复批新增；`STR21-102`～`STR21-108` 为真实多语言大仓试点暴露的通用机制修复批新增：path-aware `**` 匹配、`submit` `kind` 一致性强制、默认桶 1 预算含 `recon` 续查余量、`next` 自动回收过期租约与 `stop_reason` 区分、`recon` 候选共享入队 Verify、顶层 `cards_cited` 与 Verify/Second-Opinion 自述契约、`SECURITY-ISSUES.md` 与自动填充 `lessons.md`（无空冒号 + `AUTO-xx` 诊断），以及 `consolidate_runs`/`report --merge-runs` 跨分区合并输出。`STR21-109`～`STR21-110` 为 2026-12-05 真实宿主审计实跑与外部审查裁决暴露的修复批新增：scope 点前缀匹配回归（`lstrip("./")` 字符集剥离把 `.env` 剥成 `env`）与租约释放事件缺失（幽灵 claimed 重放）。`STR21-113`～`STR21-116` 为体系复核修复批补齐：全包标准库零依赖（`≥ 3.10`）、`short` 锁并发退避、`driver` 不写 `claim.json` 与 `salvage_run` 重建预算/尝试投影。`STR21-117`～`STR21-120` 为 V2.1 全体系端到端走查缺陷闭环批补齐：生产驱动适配器 schema/旗标透传、`output_contract`/`worker_result`/`finding`/`run_config` 契约统一与 `validation_log` 落盘校验、门禁 fail-closed 默认值与 `G1` `unmet_context_units`/全量 `check_architecture_dag`、`--snapshot-from` `scope` 过滤及 `verify_max_hops` 透传降级。`STR21-121` 为本次通配符行为修复新增：`*`/`?` 单段匹配与 `**` 跨层匹配回归。`STR21-122`～`STR21-125` 为 2.1.17/2.1.18 修复批新增（cards_cited 语义校验强制、失败路径 usage 诚实占位、Codex schema 保留与 `ready→corrupt` 激活校验、SWD 全量签名守卫）。`STR21-126`～`STR21-127` 为设计审计修复批新增：driver 孤儿回收三路径（driver `run` 重启/`resume`/`pause --reclaim`，回收 `mode=driver` 的孤儿 `claimed` attempt 且不触碰 `in_session` 租约）与 salvage 中途崩溃滞留 `salvaging` 后的 `salvaging → salvaging` 幂等重入续跑。`STR21-128` 为 2026-12-09 实跑限流暴露的通用机制批新增：`run --concurrency auto` 并发上限探测（廉价 prompt 阶梯、AIMD 接线、TTL 缓存），对应 `SWR21-026`/`SDR21-055` 五层同批闭环。`STR21-129` 为九问设计审计 G1 分类学回写批新增（含 `STR21-037` 改写）：溢出 disposition 分类学与强信号 unexamined 分流，对应 `SWR21-027`/`SDR21-056`。`STR21-130` 为 2026-12-10 补洞机制批新增：`resume --patch-holes` 对账缺口定向入队 + `incomplete → active` 消费路径，对应 `SWR21-028`/`SDR21-057`。`STR21-131`～`STR21-136` 为九问设计审计追溯回写批新增（2026-12-10，含 `STR21-104` 条款同步为扇出估算公式）：超时独立计数熔断（`SWR21-015`）、task-timeout 推导与回执披露（`SWR21-017`）、repair-context 信任边界注入（`SWR21-018`）、COVERAGE.md 图例/洞清单（`SWR21-024`）、多桶 top-up 与 `verify_sync_rule` 披露（`SWR21-013`+`017`）、包预算三级优先与扇出估算告警（`SWR21-013`+`017`+`018`）——全部锚定既有测试资产并同批补齐断言；同批新增两类机械守卫：权威 Schema 增量键 ↔ SD/SWD 正文交叉检查与 STR 条款命名符号存在性（命题 E）。`STR21-137` 为真实审计开发批（2026-12-10 ③）新增：`tools/fidelity_report.py` 跨 run 分保真度披露工具（L4 证据支撑，卷宗只读、null 诚实、零排名），对应 `SWR21-024`。`STR21-138` 为同批 ④ 新增：usage 信封已核证遥测字段接线（SDR21-012 Claude 侧闭环，真宿主实测字段名），对应 `SWR21-015`。`STR21-139`～`STR21-141` 为 2026-12-10 跨 run 教训修复批新增（X-01/X-02/X-03，均满足 ≥2 独立 run 准入）：cards_cited 权威源改为磁盘 result 回执、错误检测器只计真失败、connector 配对预算自适应并披露计数，对应 `SWR21-024`/`SWR21-019`。`STR21-146`～`STR21-147` 为 2026-12-22 四连战役复盘批新增（RUN-LESSONS 4run L1/L4）：driver run 信封 session 级 `failure_reasons` 直方图（attempt_failed 确定性分类，零失败键缺省）与停机诚实分类 `hunt_throttled_verify_starved` + `blocked_on` 快照（pending 分型/三桶余量/节流旗标），对应 `SWR21-015`/`SWR21-013`。`STR21-148` 为同批新增（RUN-LESSONS 4run L6）：`prepare` 原子性标记与中断尸体自动恢复（故障注入验证墓碑→自愈），`ready` 尸体保守拒绝，对应 `SWR21-017`。`STR21-149`～`STR21-151` 为同批新增（RUN-LESSONS 4run L1/L2/L7/L5/L9）：prepare 预算投影与 patch 回执 budget_gap（`SWR21-013`）、status provisional_findings 未校准口径（`SWR21-017`）、并发探测持续负载浸泡降档（`SWR21-026`）。`STR21-152` 为 2026-12-23 第 16 语言 Objective-C 前端批新增（flutter darwin 语料验证）：.m/.mm 扩展映射 + C 基座恒真 + 10 卡知识模块，对应 `SWR21-022`/`SDR21-032`。`STR21-153` 为同日 F9 强信号词表追加-only 调优批新增（十案共现分析 ≥2 run 准入全过）：8 词→20 词，钉住追加-only 纪律，对应 `SWR21-027`/`SDR21-056`。

原 2 条 GAP（`STR21-024` 仿真宿主检出、`STR21-033` SKILL.md 机读守卫）与 10 条 PARTIAL 中可闭合的 8 条已在同日闭合批补齐测试（其中 `STR21-002`/`STR21-013`/`STR21-046`/`STR21-051` 连带补齐生产接线：死契约校验点、跨语言合包、泄漏归零工具、S6 两指标）；剩余 `PARTIAL` 2 条均为**外部条件未满足**，按诚实性红线保持待实测：

- `STR21-055`（L4）：留出评测与 S→XL 规模基线需隔离真实语料/大型目标；
- `STR21-056`（L5）：双宿主真实矩阵需真实凭据（fake 宿主已覆盖协议面）。

---

## 5. 维护操作

- **`SWR` 验收列修订**：先改上游 → 同批拆解/修订对应 `STR`（JSON）→ 重跑 CI。
- **新增测试资产**：若其覆盖了某 `PARTIAL`/`GAP` 条目 → 更新该 `STR` 的 `evidence` 与 `status`，`gap_reason` 清空须附测试通过的证据说明。
- **状态翻转纪律**：`EVIDENCED` 只能由"所引测试在全量套件中真实运行且通过"支撑；外部条件型 `PARTIAL`（055/056）在凭据/语料具备前**禁止**翻转为 `EVIDENCED`（诚实性红线：mock 不计真实宿主通过）。
- **补充套件披露（2026-12-23 复核修正）**：未被任何 `STR` evidence 引用的测试文件允许以"补充套件"存在（性能基准、fixture 目标树、V1 编号历史验收套件 `tests/swr/test_swr_001..031.py`）。原提交 `d2d5469` 按数字后缀将 29 份 V1 编号套件误挂到 V2.1 同号 `SWR21-NNN` 首条 STR 上，已撤销错配引用（仅保留按主题人工核对的跨号引用与 8 个机制家族守卫）。
- **与代码侧联动**：`STR` 只为 `SWR` 验收列已规定的要点提供测试证据；REQUIREMENTS_TRACEABILITY_V2_1.json 的 `residual_gap` 记录 SDR 层面尚未实现或仅部分实现的范围（例如 `SDR21-012` 的真实宿主成本/窗口/子代理遥测字段、`SDR21-029` 的 in-session 异构第二意见）。两者**不一一对应**：残余缺口在未写入 `SWR` 验收列前不产生 `STR`；一旦写入，须同批新增或修订 `STR`，并按实测状态标注 `EVIDENCED`/`PARTIAL`/`GAP`。
