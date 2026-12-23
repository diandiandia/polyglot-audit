# `docs/design/` 基线导航与文档归档规则

> **单源基线声明**：V2.1 当前有效开发、验收与机械一致性的唯一权威基线为下表「一、V2.1 现行权威基线」所列 8 份文档；其余历史 V1/V2 文档仅作溯源参考，**不得作为 V2.1 需求或行为判定依据**。

## 一、V2.1 现行权威基线（Active V2.1 Baseline）

| 类别 | 文件 | 作用 | 机械守卫 |
|---|---|---|---|
| 系统设计 | [SYSTEM_DESIGN_V2_1.md](SYSTEM_DESIGN_V2_1.md) | 架构、状态机、门禁与机制唯一系统设计源 | `test_design_doc_consistency.py`、`test_schema_and_clause_guards.py` |
| 系统需求 | [SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md](SYSTEM_DEVELOPMENT_REQUIREMENTS_V2_1.md) | 58 条系统需求（`SDR21-001`～`SDR21-058`） | `test_requirements_traceability.py` |
| 软件设计 | [SOFTWARE_DESIGN_V2_1.md](SOFTWARE_DESIGN_V2_1.md) | 包职责、DAG、接口签名与模块设计 | `test_design_doc_consistency.py` |
| 软件需求 | [SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md](SOFTWARE_DEVELOPMENT_REQUIREMENTS_V2_1.md) | 29 条软件需求（`SWR21-001`～`SWR21-029`） | `test_requirements_traceability.py`、`test_swr_str_traceability.py` |
| SDR↔SWR 追溯 | [REQUIREMENTS_TRACEABILITY_V2_1.md](REQUIREMENTS_TRACEABILITY_V2_1.md) / [requirements_traceability_v2_1.json](requirements_traceability_v2_1.json) | 58 SDR ↔ 29 SWR 机读绑定与实现状态 | `test_requirements_traceability.py` |
| SWR↔STR 追溯 | [SWR_STR_TRACEABILITY_V2_1.md](SWR_STR_TRACEABILITY_V2_1.md) / [swr_str_traceability_v2_1.json](swr_str_traceability_v2_1.json) | 29 SWR ↔ 152 STR 测试证据映射与层覆盖 | `test_swr_str_traceability.py`、`test_schema_and_clause_guards.py` |

## 二、治理决策与勘误记录（Governance & Errata）

- [DECISIONS.md](DECISIONS.md)：架构决策记录（ADR）。
- [DESIGN_ALIGNMENT_NOTES.md](DESIGN_ALIGNMENT_NOTES.md)：只追加的设计对齐勘误记录（`DA-01`～`DA-08`）。
- [SOFTWARE_DESIGN_REVIEW.md](SOFTWARE_DESIGN_REVIEW.md)：历史发布门禁评审记录（`GATE-01`～`GATE-07` 来源）。

## 三、历史 V1 / V2 归档（`docs/design/archive/` — 非 V2.1 权威基线）

以下 10 份早期 V1/V2 文档已归档至 `docs/design/archive/`，仅供历史溯源，禁止用于推导 V2.1 行为：

- V1 基线：`archive/SYSTEM_REQUIREMENTS.md`、`archive/SYSTEM_DESIGN.md`、`archive/DETAILED_DEVELOPMENT_REQUIREMENTS.md`、`archive/SOFTWARE_DESIGN.md`、`archive/DETAILED_SOFTWARE_DESIGN.md`、`archive/SOFTWARE_DEVELOPMENT_REQUIREMENTS.md`、`archive/INTERFACE_CONTRACTS.md`、`archive/LANGUAGE_CATALOG_DRAFT.md`、`archive/PREDECESSOR_RETROSPECTIVE.md`
- V2 过渡基线：`archive/SYSTEM_DESIGN_V2.md`

## 四、后续归档与结构收敛规则

1. **文档归档**：`docs/design/` 根目录仅保留 V2.1 现行权威基线、治理/勘误记录与本导航；后续如需进一步归档治理文档，须同步更新 `tests/contracts/` 与代码头注释中的路径引用，并确保 `test_design_doc_consistency.py`、`test_requirements_traceability.py`、`test_swr_str_traceability.py` 全绿。
2. **大文件拆分边界**：拆分 `skill/scripts/auditkit/app/service.py`、`reporting/generator.py` 等核心模块时，须保持 `AuditService` 门面签名与 `SOFTWARE_DESIGN_V2_1.md` §3.3 模块视图、§4.1 签名及 `dag_guard` 包间 DAG 同步更新。
