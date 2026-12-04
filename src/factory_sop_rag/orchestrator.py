from __future__ import annotations

import copy
import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from factory_sop_rag.config import (
    CalibrationPolicyConfig,
    RetrievalPolicyConfig,
    RuntimeSettings,
    load_runtime_settings,
)
from factory_sop_rag.ecn_document_ledger import (
    EcnActivationResult,
    EcnDocumentLedgerService,
)
from factory_sop_rag.ecn_invalidation_gate import (
    EcnInvalidationGateService,
    InvalidationCheckResult,
    SharedPolicyCacheBackend,
)
from factory_sop_rag.fab_clearance_matrix import (
    ClearanceBatchImportReport,
    ClearanceUpdateRequest,
    FabClearanceMatrixService,
)
from factory_sop_rag.fab_qa_audit_store import (
    AuditExportReceipt,
    FabQaAuditStoreService,
)
from factory_sop_rag.policy_release_registry import (
    PolicyActivationResult,
    PolicyExecutionBinding,
    PolicyRelease,
    PolicyReleaseRegistryService,
    PolicyValidationError,
    RollbackTargetError,
)
from factory_sop_rag.shift_dialog_rewriter import (
    DialogTurn,
    ShiftDialogRewriterService,
)
from factory_sop_rag.sop_chunk_searcher import SopChunkSearcherService
from factory_sop_rag.step_citation_composer import StepCitationComposerService

BASELINE_POLICY_VERSION = "POL-BASELINE-0001"


@dataclass(frozen=True)
class _PolicyComponentSet:
    """Fully wired retrieval/calibration components for one immutable release."""

    policy_version: str
    policy_digest: str
    code_version: str
    searcher: SopChunkSearcherService
    invalidation_gate: EcnInvalidationGateService
    composer: StepCitationComposerService
    retrieval_config: dict[str, Any]
    calibration_config: dict[str, Any]

    def config_payload(self) -> dict[str, Any]:
        return {
            "retrieval": copy.deepcopy(self.retrieval_config),
            "calibration": copy.deepcopy(self.calibration_config),
        }


def _config_to_jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _config_to_jsonable(val) for key, val in value.items()}
    if isinstance(value, (list, tuple)):
        return [_config_to_jsonable(item) for item in value]
    return value


class FactorySopRagOrchestrator:
    """End-to-end coordinator wiring M1..M8 for chip packaging SOP dialog RAG.

    M8 (policy_release_registry) makes retrieval + calibration a jointly
    versioned, swappable bundle. Each query captures an immutable
    :class:`PolicyExecutionBinding` (and its wired component set) at entry, so
    concurrent release switches cannot mix two policy versions inside one
    answer, and retrieval/calibration/audit always resolve to the same version.
    """

    def __init__(self, settings: RuntimeSettings | None = None) -> None:
        self.settings = settings or load_runtime_settings()
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        ret_cfg = self.settings.retrieval_policy
        cal_cfg = self.settings.calibration_policy

        self.clearance_service = FabClearanceMatrixService(
            db_path=self.settings.clearance_db_path,
            conflict_policy=ret_cfg.conflict_resolution_policy,
        )
        self.ledger_service = EcnDocumentLedgerService(
            db_path=self.settings.ecn_ledger_db_path,
        )
        self.rewriter_service = ShiftDialogRewriterService()
        self.audit_store = FabQaAuditStoreService(db_path=self.settings.audit_db_path)
        self.policy_registry = PolicyReleaseRegistryService(
            db_path=self.settings.policy_registry_db_path
        )

        self._component_lock = threading.RLock()
        self._component_cache: dict[str, _PolicyComponentSet] = {}
        # One process-wide LRU cache: slots survive a policy switch so the new
        # release observes the old composite key and reports INVALIDATED_STALE
        # (with the version diff) rather than a cold MISS.
        self._shared_cache_backend = SharedPolicyCacheBackend(
            max_entries=max(512, int(ret_cfg.cache_max_entries) * 2)
        )

        baseline = self.policy_registry.get_active_release()
        if baseline is None:
            # First boot: turn the on-disk config files into the durable
            # baseline release so restarts always have an active version.
            baseline = self._seed_baseline_release(ret_cfg, cal_cfg)
        self._active_components = self._load_component_set(baseline)

    # ------------------------------------------------------------- policy build
    def _seed_baseline_release(
        self,
        ret_cfg: RetrievalPolicyConfig,
        cal_cfg: CalibrationPolicyConfig,
    ) -> PolicyRelease:
        retrieval_config = _config_to_jsonable(
            {
                "code_version": ret_cfg.code_version,
                "fusion_mode": ret_cfg.fusion_mode,
                "rrf_k": ret_cfg.rrf_k,
                "bm25_k1": ret_cfg.bm25_k1,
                "bm25_b": ret_cfg.bm25_b,
                "channel_weights": dict(ret_cfg.channel_weights),
                "ips_position_gamma": ret_cfg.ips_position_gamma,
                "ips_min_propensity": ret_cfg.ips_min_propensity,
                "top_k": ret_cfg.top_k,
                "min_authorized_score": ret_cfg.min_authorized_score,
                "conflict_resolution_policy": ret_cfg.conflict_resolution_policy,
                "cache_max_entries": ret_cfg.cache_max_entries,
                "cache_ttl_seconds": ret_cfg.cache_ttl_seconds,
            }
        )
        calibration_config = _config_to_jsonable(
            {
                "temperature": cal_cfg.temperature,
                "min_calibrated_confidence": cal_cfg.min_calibrated_confidence,
                "ood_energy_threshold": cal_cfg.ood_energy_threshold,
                "min_domain_token_ratio": cal_cfg.min_domain_token_ratio,
                "ece_num_bins": cal_cfg.ece_num_bins,
                "max_steps_per_answer": cal_cfg.max_steps_per_answer,
                "require_active_ecn_anchor": cal_cfg.require_active_ecn_anchor,
                "abstain_on_empty_evidence": cal_cfg.abstain_on_empty_evidence,
                "domain_keywords": list(cal_cfg.domain_keywords),
            }
        )
        return self.policy_registry.publish_release(
            retrieval_config=retrieval_config,
            calibration_config=calibration_config,
            policy_version=BASELINE_POLICY_VERSION,
            release_note="随配置文件初始化的基线策略包（首启自动入库）",
            created_by="SYSTEM-BOOTSTRAP",
            activate=True,
        )

    def _build_component_set(self, release: PolicyRelease) -> _PolicyComponentSet:
        ret = release.retrieval_config
        cal = release.calibration_config
        searcher = SopChunkSearcherService(
            rrf_k=int(ret["rrf_k"]),
            bm25_k1=float(ret["bm25_k1"]),
            bm25_b=float(ret["bm25_b"]),
            channel_weights={str(k): float(v) for k, v in ret["channel_weights"].items()},
            ips_position_gamma=float(ret["ips_position_gamma"]),
            ips_min_propensity=float(ret["ips_min_propensity"]),
            min_authorized_score=float(ret["min_authorized_score"]),
        )
        invalidation_gate = EcnInvalidationGateService(
            code_version=str(release.code_version),
            max_entries=int(ret["cache_max_entries"]),
            ttl_seconds=int(ret["cache_ttl_seconds"]),
            cache_backend=self._shared_cache_backend,
        )
        composer = StepCitationComposerService(
            temperature=float(cal["temperature"]),
            min_calibrated_confidence=float(cal["min_calibrated_confidence"]),
            ood_energy_threshold=float(cal["ood_energy_threshold"]),
            min_domain_token_ratio=float(cal["min_domain_token_ratio"]),
            max_steps_per_answer=int(cal["max_steps_per_answer"]),
            domain_keywords=tuple(str(item) for item in cal["domain_keywords"]),
        )
        return _PolicyComponentSet(
            policy_version=release.policy_version,
            policy_digest=release.policy_digest,
            code_version=release.code_version,
            searcher=searcher,
            invalidation_gate=invalidation_gate,
            composer=composer,
            retrieval_config=copy.deepcopy(ret),
            calibration_config=copy.deepcopy(cal),
        )

    def _load_component_set(self, release: PolicyRelease) -> _PolicyComponentSet:
        with self._component_lock:
            cached = self._component_cache.get(release.policy_version)
            if cached is None:
                cached = self._build_component_set(release)
                self._component_cache[release.policy_version] = cached
            return cached

    def _bind_active_policy(self) -> tuple[PolicyExecutionBinding, _PolicyComponentSet]:
        """Capture the active release exactly once per query (version ruling)."""
        with self._component_lock:
            release = self.policy_registry.get_active_release()
            if release is None:
                # Defensive: registry always seeds a baseline, but never serve
                # without an explicit policy version.
                raise RollbackTargetError("", "无生效策略版本，拒绝接单")
            components = self._load_component_set(release)
            binding = PolicyExecutionBinding(
                policy_version=release.policy_version,
                policy_digest=release.policy_digest,
                code_version=release.code_version,
                retrieval_config=copy.deepcopy(release.retrieval_config),
                calibration_config=copy.deepcopy(release.calibration_config),
                bound_at=threading.current_thread().name,
            )
            return binding, components

    # ------------------------------------------------------------- policy admin
    def publish_policy_release(
        self,
        retrieval_config: dict[str, Any],
        calibration_config: dict[str, Any],
        policy_version: str | None = None,
        release_note: str = "",
        created_by: str = "SHIFT-LEAD",
        activate: bool = True,
    ) -> dict[str, Any]:
        """Validate then atomically activate a new joint policy bundle.

        Validation and component construction happen before the active pointer
        moves; any failure leaves the previous release serving traffic. On
        success, newly accepted queries bind the new version immediately, while
        in-flight queries keep their already-bound components until they answer.
        """
        # Up-front strict validation (raises PolicyValidationError, no writes).
        release = self.policy_registry.publish_release(
            retrieval_config=retrieval_config,
            calibration_config=calibration_config,
            policy_version=policy_version,
            release_note=release_note,
            created_by=created_by,
            activate=False,
        )
        # Build the component set while the new release is still DRAFT, so a
        # construction error cannot expose a half-active version.
        components = self._build_component_set(release)
        with self._component_lock:
            self._component_cache[release.policy_version] = components
            if activate:
                result = self.policy_registry.activate_release(release.policy_version)
                self._active_components = self._load_component_set(
                    result.activated_release
                )
            else:
                result = None
        active = self.policy_registry.get_active_release()
        return {
            "published_release": release.to_dict(),
            "activation": result.to_dict() if result is not None else None,
            "active_policy_version": active.policy_version if active else "",
        }

    def activate_policy_release(self, policy_version: str) -> PolicyActivationResult:
        with self._component_lock:
            release = self.policy_registry.require_release(policy_version)
            self._load_component_set(release)
            result = self.policy_registry.activate_release(policy_version)
            self._active_components = self._load_component_set(result.activated_release)
        return result

    def rollback_policy_release(self, reason: str = "") -> PolicyActivationResult:
        """Withdraw the active release; new queries return to the previous one."""
        with self._component_lock:
            result = self.policy_registry.rollback_active_release(reason=reason)
            self._active_components = self._load_component_set(result.activated_release)
        return result

    def list_policy_releases(self) -> dict[str, Any]:
        return self.policy_registry.snapshot().to_dict()

    def update_runtime_policy_override(self, overrides: dict[str, Any]) -> dict[str, Any]:
        """Backward-compatible knob override, re-implemented as a full release.

        Publishing a complete, validated bundle (rather than mutating live
        service attributes) guarantees that retrieval, calibration and audit
        stay on one consistent version and the change survives a restart.
        """
        active = self.policy_registry.get_active_release()
        if active is None:
            raise RollbackTargetError("", "无生效策略版本，无法应用覆盖项")
        retrieval_config = copy.deepcopy(active.retrieval_config)
        calibration_config = copy.deepcopy(active.calibration_config)
        retrieval_knobs = {
            "rrf_k",
            "ips_position_gamma",
            "ips_min_propensity",
            "bm25_k1",
            "bm25_b",
            "top_k",
            "min_authorized_score",
        }
        calibration_knobs = {"temperature", "min_calibrated_confidence"}
        for key, value in overrides.items():
            if key in retrieval_knobs:
                retrieval_config[key] = value
            elif key in calibration_knobs:
                calibration_config[key] = value
            else:
                raise PolicyValidationError(
                    f"不支持的运行时覆盖项: {key}", f"overrides.{key}"
                )
        outcome = self.publish_policy_release(
            retrieval_config=retrieval_config,
            calibration_config=calibration_config,
            release_note=f"运行时覆盖发布: {json.dumps(overrides, ensure_ascii=False, sort_keys=True)}",
            created_by="RUNTIME-OVERRIDE",
        )
        return self._effective_policy_payload()

    def _effective_policy_payload(self) -> dict[str, Any]:
        release = self.policy_registry.get_active_release()
        if release is None:
            return self.settings.combined_policy_payload()
        return {
            "retrieval": copy.deepcopy(release.retrieval_config),
            "calibration": copy.deepcopy(release.calibration_config),
            "policy_version": release.policy_version,
            "policy_digest": release.policy_digest,
        }

    # ------------------------------------------------------------- sample / data
    def bootstrap_sample_workspace(self, sample_dir: str | Path | None = None) -> dict[str, Any]:
        base = Path(sample_dir) if sample_dir else (self.settings.project_root / "sample_data")
        clean_clearances = json.loads(
            (base / "fab_clearances_clean.json").read_text(encoding="utf-8")
        )
        corpus_payload = json.loads(
            (base / "ecn_sop_corpus.json").read_text(encoding="utf-8")
        )
        clearance_report = self.clearance_service.import_batch(
            batch_id=str(clean_clearances["batch_id"]),
            raw_records=clean_clearances["records"],
        )
        ecns = self.ledger_service.register_ecns(corpus_payload["ecns"])
        docs = self.ledger_service.register_documents(corpus_payload["documents"])
        return {
            "clearance_import": clearance_report.to_dict(),
            "registered_ecn_count": len(ecns),
            "registered_doc_count": len(docs),
            "ecn_epoch_digest": self.ledger_service.compute_ecn_epoch_digest(),
            "clearance_epoch": self.clearance_service.compute_clearance_epoch(),
            "active_policy_version": self.policy_registry.get_active_release().policy_version,
        }

    def import_clearance_payload(self, payload: dict[str, Any]) -> ClearanceBatchImportReport:
        return self.clearance_service.import_batch(
            batch_id=str(payload.get("batch_id", "MANUAL-BATCH")),
            raw_records=payload.get("records", ()),
            stale_updates=payload.get("stale_updates", ()),
        )

    def update_clearance_grant(self, request: ClearanceUpdateRequest) -> dict[str, Any]:
        updated = self.clearance_service.update_grant_with_lock(request)
        return {
            "grant": updated.to_dict(),
            "clearance_epoch": self.clearance_service.compute_clearance_epoch(),
        }

    def apply_ecn_change(
        self,
        ecn_payload: dict[str, Any],
        replacement_documents: Sequence[dict[str, Any]] = (),
    ) -> EcnActivationResult:
        return self.ledger_service.activate_ecn(
            ecn_payload=ecn_payload,
            replacement_documents=replacement_documents,
        )

    def check_session_invalidation(
        self,
        session_id: str,
        gate: EcnInvalidationGateService | None = None,
    ) -> InvalidationCheckResult:
        prior_refs = self.audit_store.get_latest_session_citations(session_id)
        all_clauses = self.ledger_service.list_clauses(only_active=False)
        epoch_digest = self.ledger_service.compute_ecn_epoch_digest()
        return (gate or self._active_components.invalidation_gate).inspect_session_citations(
            prior_citations=prior_refs,
            all_clauses=all_clauses,
            ecn_epoch_digest=epoch_digest,
        )

    # ------------------------------------------------------------------- query
    def answer_shift_query(
        self,
        engineer_id: str,
        fab_line: str,
        session_id: str,
        utterance: str,
        history: Sequence[DialogTurn | dict[str, str]] = (),
        top_k: int | None = None,
    ) -> dict[str, Any]:
        # Version ruling: bind the active release once, before any stage runs.
        binding, components = self._bind_active_policy()
        gate = components.invalidation_gate
        searcher = components.searcher
        composer = components.composer

        rewritten = self.rewriter_service.rewrite(
            current_utterance=utterance,
            history=history,
            fallback_fab_line=fab_line,
        )
        clearance = self.clearance_service.evaluate_access(
            engineer_id=engineer_id,
            fab_line=fab_line,
            required_clearance="L1_PUBLIC",
        )
        all_clauses = self.ledger_service.list_clauses(only_active=False)
        ecn_epoch = self.ledger_service.compute_ecn_epoch_digest()
        clearance_epoch = self.clearance_service.compute_clearance_epoch()

        invalidation = self.check_session_invalidation(session_id, gate=gate)
        cache_key = gate.build_cache_key(
            config_payload=binding.config_payload(),
            clearance_epoch=clearance_epoch,
            ecn_epoch_digest=ecn_epoch,
            query_fingerprint=rewritten.query_fingerprint,
        )
        cache_lookup = gate.lookup_cache(
            engineer_id=engineer_id,
            fab_line=fab_line,
            cache_key=cache_key,
        )

        if cache_lookup.cached_result is not None and not invalidation.requires_re_retrieval:
            search_result = cache_lookup.cached_result
        else:
            search_result = searcher.search(
                rewritten=rewritten,
                all_clauses=all_clauses,
                clearance=clearance,
                top_k=top_k or int(components.retrieval_config.get("top_k", 5)),
            )
            gate.store_cache(
                engineer_id=engineer_id,
                fab_line=fab_line,
                cache_key=cache_key,
                result=search_result,
            )

        composed = composer.compose(
            rewritten=rewritten,
            search_result=search_result,
            invalidation=invalidation,
        )
        audit_record = self.audit_store.record_turn(
            session_id=session_id,
            clearance=clearance,
            ecn_epoch_digest=ecn_epoch,
            cache_lookup=cache_lookup,
            original_utterance=utterance,
            rewritten_query=rewritten.rewritten_query,
            answer=composed,
            invalidation=invalidation,
            policy_version=binding.policy_version,
            policy_digest=binding.policy_digest,
            policy_config_hash=cache_key.config_hash,
        )
        return {
            "audit_id": audit_record.audit_id,
            "session_id": session_id,
            "policy_binding": binding.to_dict(),
            "clearance": clearance.to_dict(),
            "ecn_epoch_digest": ecn_epoch,
            "invalidation": invalidation.to_dict(),
            "cache": cache_lookup.to_dict(),
            "rewrite": rewritten.to_dict(),
            "retrieval": search_result.to_dict(),
            "answer": composed.to_dict(),
        }

    def export_audit_snapshot(
        self,
        output_path: str | Path,
        session_id: str | None = None,
    ) -> AuditExportReceipt:
        return self.audit_store.export_atomic_json(
            output_path=output_path,
            session_id=session_id,
        )

    def health_summary(self) -> dict[str, Any]:
        snapshot = self.ledger_service.snapshot()
        active = self.policy_registry.get_active_release()
        return {
            "status": "ok",
            "service": "factory_sop_rag",
            "code_version": active.code_version if active else self.settings.retrieval_policy.code_version,
            "active_policy_version": active.policy_version if active else "",
            "active_policy_digest": active.policy_digest if active else "",
            "policy_release_count": len(self.policy_registry.list_releases()),
            "clearance_grants": len(self.clearance_service.list_grants()),
            "clearance_conflicts": len(self.clearance_service.list_conflicts()),
            "ecn_epoch_digest": snapshot.ecn_epoch_digest,
            "active_ecns": len(snapshot.active_ecn_ids),
            "active_docs": len(snapshot.active_doc_refs),
            "audit_records": len(self.audit_store.list_records()),
        }
