# 接口与数据契约规格（SPEC）

## 1. 权限分级与产线范围模型

- **保密等级序**：`L1_PUBLIC(1) < L2_LINE(2) < L3_PROCESS_CONFIDENTIAL(3) < L4_CUSTOMER_RESTRICTED(4)`。
- **权限业务主键**：`(engineer_id, fab_line)`，携带 `allowed_stations`（如 `WB`, `DA`, `MD`, `RF`, `BGA`, `FT`）、审批人、审批时间及单调乐观锁整数 `version`。
- **冲突裁决策略**（`least_privilege_latest_approval`）：同批或跨批出现重复业务键且密级/工段取值冲突时，按最小密级优先、工段最小暴露面优先、最新审批时间优先保留胜出项，并将冲突双方与裁决理由落入 `clearance_conflicts` 表。

## 2. ECN 与 SOP 版本台账模型

- **文档标识**：`doc_ref = "{doc_id}#{rev}"`（例如 `SOP-WB-204#R2`），每份文档归属一个生效 ECN（如 `ECN-2026-0412`）与状态（`DRAFT | ACTIVE | SUPERSEDED | REVOKED`）。
- **切片条目**：每个 `ClauseRecord` 绑定 `step_phase`（`prepare_check | parameter_limit | abnormal_action | retest_release`）、`station`、`fab_lines`、`clearance_level`、`historical_rank`、`exposure_count`。
- **依赖环门禁**：登记或激活 ECN 时合并校验既有图与待写入图的 `depends_on_ecn_ids` 和 `references_doc_refs`，一旦发现自引用或环路即抛出 `DependencyCycleError` 并返回 `cycle_path`。
- **ECN 世代摘要**：`ecn_epoch_digest` 为全体 ECN 与 SOP 状态的确定性 SHA-256 截断摘要，随任意 ECN 激活或文档作废立即变化。

## 3. 检索、缓存与校准策略配置

- `configs/retrieval_policy.json`：定义 `code_version`, `fusion_mode`, `rrf_k`, `bm25_k1`, `bm25_b`, `channel_weights`, `ips_position_gamma`, `ips_min_propensity`, `top_k`, `min_authorized_score`, `conflict_resolution_policy`, `cache_max_entries`, `cache_ttl_seconds`。
- `configs/calibration_policy.json`：定义 `temperature`, `min_calibrated_confidence`, `ood_energy_threshold`, `min_domain_token_ratio`, `ece_num_bins`, `max_steps_per_answer`, `domain_keywords`。

## 3A. 成套策略版本化模型（M8 `policy_release_registry`）

- **成套不可变版本**：一次发布同时包含完整 `retrieval_config` 与 `calibration_config`，分配单调 `policy_version`，并计算确定性 `policy_digest`（SHA-256 截断 20 位）。发布后配置不可原地修改，切换只移动生效指针。
- **生命周期状态**：`DRAFT | ACTIVE | ROLLED_BACK | REJECTED`；事件链 `PUBLISHED | ACTIVATED | ROLLBACK | ACTIVATION_REJECTED` 全部落 `policy_release_events` 表。
- **前置校验**：必填字段、类型、正数与 `[0,1]` 区间、通道权重为正等在任何写库前校验；失败抛 `PolicyValidationError`（HTTP 400），不产生新版本且生效指针保持上一版。
- **查询入口绑定（版本裁定）**：每个查询在入口读取一次生效版本，固化 `PolicyExecutionBinding` 并装配该版本专属 `SopChunkSearcherService / EcnInvalidationGateService / StepCitationComposerService` 实例；在途查询持有该绑定直到答复发档，换版不影响已接查询。
- **跨版本缓存**：进程级 `SharedPolicyCacheBackend` 按 `(engineer, fab_line, query_fingerprint)` 共享槽位，槽内保存含 `code_version + config_hash + clearance_epoch + ecn_epoch_digest + ...` 的复合键；换版后同槽命中旧键返回 `INVALIDATED_STALE` 并给出具体差异原因，而非冷 `MISS`。
- **审计同版对账**：每条审计落 `policy_version`、`policy_digest`、`policy_config_hash`，与当轮答复的召回配置、校准温度和缓存键可逐字段对齐。
- **撤回语义**：撤回仅把生效指针移回 `previous_policy_version`，新接查询回到上一版；撤回前的审计行原样保留且可按版本检索。
- **重启恢复**：生效指针与全部版本存于 SQLite（`policy_release_registry.sqlite3`），进程重启后自动恢复生效版本并照常接单；首启时以配置文件生成 `POL-BASELINE-0001` 基线版本。

## 4. HTTP API 契约（默认端口 `18339 -> 8000`）

| 方法 | 路径 | 输入要点 | 成功响应要点 | 常见业务状态码 |
|---|---|---|---|---|
| `GET` | `/healthz` | 无 | `status`, `code_version`, `active_policy_version`, `active_policy_digest`, `ecn_epoch_digest`, 各类计数 | `200` |
| `GET` | `/routes` | 无 | 公开路由目录 `routes[]` | `200` |
| `GET` | `/api/v1/clearances` | 无 | `clearance_epoch`, `grants[]`, `conflicts[]` | `200` |
| `POST` | `/api/v1/clearances/import` | `batch_id`, `records[]`, `stale_updates[]` | `applied_count`, `conflict_count`, `rejected_stale_count`, `conflicts[]` | `200`, `400` |
| `PUT` | `/api/v1/clearances/update` | `engineer_id`, `fab_line`, `clearance_level`, `allowed_stations`, `expected_version` | 更新后的 `grant` 与新 `clearance_epoch` | `200`, `409`（陈旧版本） |
| `GET` | `/api/v1/ecn/snapshot` | 无 | `snapshot`（现行/作废文档与 `ecn_epoch_digest`）与 `ecns[]` | `200` |
| `POST` | `/api/v1/ecn/activate` | `ecn`, `replacement_documents[]` | `superseded_doc_refs`, `activated_doc_refs`, 新 `ecn_epoch_digest` | `200`, `422`（依赖环） |
| `POST` | `/api/v1/query` | `engineer_id`, `fab_line`, `session_id`, `utterance`, `history[]` | `audit_id`, `policy_binding`, `clearance`, `invalidation`, `cache`, `rewrite`, `retrieval`, `answer` | `200`, `400` |
| `GET` | `/api/v1/invalidation/check` | Query 参数 `session_id` | `status`, `requires_re_retrieval`, `invalidated_items[]` | `200`, `400` |
| `GET` | `/api/v1/audit/records` | 可选 Query 参数 `session_id` | `count`, `records[]`（每条含 `policy_version/policy_digest/policy_config_hash`） | `200` |
| `POST` | `/api/v1/audit/export` | `filename`, 可选 `session_id` | `output_path`, `record_count`, `sha256`, `exported_at` | `200` |
| `GET` | `/api/v1/policy/releases` | 无 | `active_policy_version`, `active_policy_digest`, `releases[]`, `events[]` | `200` |
| `POST` | `/api/v1/policy/publish` | `retrieval_config`, `calibration_config`, 可选 `policy_version/release_note/created_by/activate` | `published_release`, `activation`, `active_policy_version` | `200`, `400`（校验拒绝，保留上一版） |
| `POST` | `/api/v1/policy/activate` | `policy_version` | `activated_policy_version`, `previous_policy_version`, `rolled_back_versions[]` | `200`, `404` |
| `POST` | `/api/v1/policy/rollback` | 可选 `reason` | 回到上一版的 `activated_policy_version` 与回退清单 | `200`, `409`（无上一版） |

## 5. 问答状态码与拒识约定

- `ANSWERED`：通过前置权限裁剪、现行 ECN 核验与温度校准门限，输出按工序排序且每步带 `[DOC#REV | ECN-ID | clause_id]` 锚点的依据单。
- `ABSTAIN_UNAUTHORIZED`：用户无目标产线/工段/密级权限，或请求指向已被权限层阻断的客户专享机密条款。
- `ABSTAIN_OOD`：问题明显偏离芯片封装工艺领域、自由能分数超出门限或无有效语料命中。
- `ABSTAIN_LOW_CONFIDENCE`：检索命中经温度缩放后置信度低于配置阈值，触发安全拒答。
