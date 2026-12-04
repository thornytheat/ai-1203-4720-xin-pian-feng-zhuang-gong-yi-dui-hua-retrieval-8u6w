from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from factory_sop_rag.policy_release_registry.contracts import (
    POLICY_STATES,
    PolicyActivationResult,
    PolicyRelease,
    PolicyReleaseEvent,
    PolicyReleaseNotFoundError,
    PolicyRegistrySnapshot,
    PolicyValidationError,
    RollbackTargetError,
    canonical_policy_payload,
    compute_policy_digest,
)

# Retrieval fields that define recall behaviour. Cache/reporting-only fields may
# be absent, but the scoring knobs must always be present and well-typed so a
# half-written release can never reach the query path.
REQUIRED_RETRIEVAL_FIELDS: dict[str, type] = {
    "code_version": str,
    "fusion_mode": str,
    "rrf_k": int,
    "bm25_k1": (int, float),
    "bm25_b": (int, float),
    "channel_weights": dict,
    "ips_position_gamma": (int, float),
    "ips_min_propensity": (int, float),
    "top_k": int,
    "min_authorized_score": (int, float),
    "conflict_resolution_policy": str,
    "cache_max_entries": int,
    "cache_ttl_seconds": int,
}

REQUIRED_CALIBRATION_FIELDS: dict[str, type] = {
    "temperature": (int, float),
    "min_calibrated_confidence": (int, float),
    "ood_energy_threshold": (int, float),
    "min_domain_token_ratio": (int, float),
    "ece_num_bins": int,
    "max_steps_per_answer": int,
    "domain_keywords": list,
}

POSITIVE_NUMERIC_FIELDS = (
    ("retrieval", "rrf_k"),
    ("retrieval", "top_k"),
    ("retrieval", "cache_max_entries"),
    ("retrieval", "cache_ttl_seconds"),
    ("calibration", "temperature"),
    ("calibration", "ece_num_bins"),
    ("calibration", "max_steps_per_answer"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_policy_bundle(
    retrieval_config: dict[str, Any],
    calibration_config: dict[str, Any],
) -> None:
    """Strict up-front validation: any failure rejects the release before activation."""
    if not isinstance(retrieval_config, dict) or not retrieval_config:
        raise PolicyValidationError("retrieval_config 必须是非空对象", "retrieval_config")
    if not isinstance(calibration_config, dict) or not calibration_config:
        raise PolicyValidationError("calibration_config 必须是非空对象", "calibration_config")

    for field_name, expected_type in REQUIRED_RETRIEVAL_FIELDS.items():
        value = retrieval_config.get(field_name)
        if not isinstance(value, expected_type) or isinstance(value, bool):
            raise PolicyValidationError(
                f"检索字段 {field_name} 缺失或类型错误（期望 {expected_type}）",
                f"retrieval_config.{field_name}",
            )
    for field_name, expected_type in REQUIRED_CALIBRATION_FIELDS.items():
        value = calibration_config.get(field_name)
        if not isinstance(value, expected_type) or isinstance(value, bool):
            raise PolicyValidationError(
                f"校准字段 {field_name} 缺失或类型错误（期望 {expected_type}）",
                f"calibration_config.{field_name}",
            )

    weights = retrieval_config["channel_weights"]
    if not weights or not all(
        isinstance(key, str) and isinstance(val, (int, float)) and not isinstance(val, bool)
        for key, val in weights.items()
    ):
        raise PolicyValidationError(
            "channel_weights 必须为非空的通道名->数值映射",
            "retrieval_config.channel_weights",
        )
    if not all(float(val) > 0.0 for val in weights.values()):
        raise PolicyValidationError(
            "channel_weights 权重必须全部为正数", "retrieval_config.channel_weights"
        )
    if not all(isinstance(item, str) for item in calibration_config["domain_keywords"]):
        raise PolicyValidationError(
            "domain_keywords 必须为字符串列表", "calibration_config.domain_keywords"
        )

    for section, field_name in POSITIVE_NUMERIC_FIELDS:
        bucket = retrieval_config if section == "retrieval" else calibration_config
        if float(bucket[field_name]) <= 0.0:
            raise PolicyValidationError(
                f"{field_name} 必须为正数", f"{section}_config.{field_name}"
            )
    for ratio_field in (
        "ips_min_propensity",
        "min_authorized_score",
        "min_calibrated_confidence",
        "min_domain_token_ratio",
    ):
        bucket = retrieval_config if ratio_field in retrieval_config else calibration_config
        value = float(bucket[ratio_field])
        if not 0.0 <= value <= 1.0:
            raise PolicyValidationError(
                f"{ratio_field} 必须落在 [0, 1] 区间", f"{section_of(ratio_field)}.{ratio_field}"
            )
    code_version = str(retrieval_config["code_version"]).strip()
    if not code_version:
        raise PolicyValidationError("code_version 不能为空", "retrieval_config.code_version")


def section_of(field_name: str) -> str:
    return "calibration_config" if field_name in {
        "min_calibrated_confidence",
        "min_domain_token_ratio",
    } else "retrieval_config"


class PolicyReleaseRegistryService:
    """SQLite-backed store of immutable, jointly-versioned retrieval/calibration bundles."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS policy_releases (
                    policy_version TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    retrieval_config_json TEXT NOT NULL,
                    calibration_config_json TEXT NOT NULL,
                    policy_digest TEXT NOT NULL,
                    code_version TEXT NOT NULL,
                    release_note TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    activated_at TEXT NOT NULL DEFAULT '',
                    rolled_back_at TEXT NOT NULL DEFAULT '',
                    previous_policy_version TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS policy_release_events (
                    event_id TEXT PRIMARY KEY,
                    policy_version TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    previous_policy_version TEXT NOT NULL DEFAULT '',
                    detail TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_registry_state (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    active_policy_version TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL DEFAULT ''
                );

                CREATE INDEX IF NOT EXISTS idx_policy_events_version
                ON policy_release_events (policy_version, recorded_at);
                """
            )
            row = conn.execute(
                "SELECT singleton_id FROM policy_registry_state WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO policy_registry_state (singleton_id, active_policy_version, updated_at)"
                    " VALUES (1, '', ?)",
                    (_utc_now_iso(),),
                )

    # ------------------------------------------------------------------ publish
    def publish_release(
        self,
        retrieval_config: dict[str, Any],
        calibration_config: dict[str, Any],
        policy_version: str | None = None,
        release_note: str = "",
        created_by: str = "SHIFT-LEAD",
        activate: bool = True,
    ) -> PolicyRelease:
        """Validate and persist a new release.

        The row is written first as DRAFT; only after the durable commit do we
        flip the active pointer. A validation failure raises before any write,
        leaving the previous active release untouched.
        """
        validate_policy_bundle(retrieval_config, calibration_config)
        version = (policy_version or f"POL-{_utc_now_iso().replace('-', '').replace(':', '')}-{uuid.uuid4().hex[:6].upper()}").strip()
        if not version:
            raise PolicyValidationError("policy_version 不能为空", "policy_version")
        digest = compute_policy_digest(retrieval_config, calibration_config)
        now_iso = _utc_now_iso()

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT policy_version FROM policy_releases WHERE policy_version = ?",
                (version,),
            ).fetchone()
            if existing is not None:
                raise PolicyValidationError(
                    f"策略版本号已存在: {version}", "policy_version"
                )
            current_active = self._read_active_version(conn)
            previous_version = current_active
            conn.execute(
                """
                INSERT INTO policy_releases (
                    policy_version, state, retrieval_config_json, calibration_config_json,
                    policy_digest, code_version, release_note, created_by, created_at,
                    activated_at, rolled_back_at, previous_policy_version
                ) VALUES (?, 'DRAFT', ?, ?, ?, ?, ?, ?, ?, '', '', ?)
                """,
                (
                    version,
                    json.dumps(retrieval_config, ensure_ascii=False, sort_keys=True),
                    json.dumps(calibration_config, ensure_ascii=False, sort_keys=True),
                    digest,
                    str(retrieval_config["code_version"]),
                    release_note.strip(),
                    created_by.strip() or "SHIFT-LEAD",
                    now_iso,
                    previous_version,
                ),
            )
            self._insert_event(
                conn,
                policy_version=version,
                event_type="PUBLISHED",
                previous_policy_version=previous_version,
                detail=f"策略包 {version} 已入库待生效（digest={digest}）",
            )
            if activate:
                self._activate_locked(conn, version, now_iso)
        release = self.get_release(version)
        assert release is not None
        return release

    def activate_release(self, policy_version: str) -> PolicyActivationResult:
        """Make a previously published release the active one (new queries bind it)."""
        with self._connect() as conn:
            target = self._require_release_row(conn, policy_version)
            previous_version = self._read_active_version(conn)
            if previous_version == policy_version:
                return PolicyActivationResult(
                    activated_release=self._row_to_release(target),
                    previous_policy_version=previous_version,
                    rolled_back_versions=(),
                )
            rolled_back = self._activate_locked(conn, policy_version, _utc_now_iso())
        activated = self.get_release(policy_version)
        assert activated is not None
        return PolicyActivationResult(
            activated_release=activated,
            previous_policy_version=previous_version,
            rolled_back_versions=tuple(rolled_back),
        )

    def _activate_locked(
        self,
        conn: sqlite3.Connection,
        policy_version: str,
        now_iso: str,
    ) -> list[str]:
        target = self._require_release_row(conn, policy_version)
        if str(target["state"]) not in ("DRAFT", "ACTIVE", "ROLLED_BACK"):
            raise RollbackTargetError(
                policy_version, f"状态 {target['state']} 不允许激活"
            )
        previous_version = self._read_active_version(conn)
        rolled_back: list[str] = []
        if previous_version and previous_version != policy_version:
            conn.execute(
                """
                UPDATE policy_releases
                SET state = 'ROLLED_BACK', rolled_back_at = ?
                WHERE policy_version = ? AND state = 'ACTIVE'
                """,
                (now_iso, previous_version),
            )
            rolled_back.append(previous_version)
        conn.execute(
            """
            UPDATE policy_releases
            SET state = 'ACTIVE', activated_at = ?
            WHERE policy_version = ?
            """,
            (now_iso, policy_version),
        )
        conn.execute(
            "UPDATE policy_registry_state SET active_policy_version = ?, updated_at = ?"
            " WHERE singleton_id = 1",
            (policy_version, now_iso),
        )
        self._insert_event(
            conn,
            policy_version=policy_version,
            event_type="ACTIVATED",
            previous_policy_version=previous_version,
            detail=(
                f"策略包 {policy_version} 已生效；新接查询即刻绑定，"
                f"在途查询继续使用 {previous_version or '无'} 直至答复发档"
            ),
        )
        return rolled_back

    # ------------------------------------------------------------------ rollback
    def rollback_active_release(self, reason: str = "") -> PolicyActivationResult:
        """Withdraw the current release: new queries return to the previous one.

        Audit rows produced under the withdrawn release remain untouched and are
        still queryable; only the active pointer moves.
        """
        with self._connect() as conn:
            current_version = self._read_active_version(conn)
            if not current_version:
                raise RollbackTargetError("", "当前没有生效中的策略版本，无法撤回")
            current = self._require_release_row(conn, current_version)
            target_version = str(current["previous_policy_version"]).strip()
            if not target_version:
                raise RollbackTargetError(
                    current_version, "该版本没有可回退的上一版策略"
                )
            target = self._require_release_row(conn, target_version)
            if str(target["state"]) not in ("ROLLED_BACK", "ACTIVE", "DRAFT"):
                raise RollbackTargetError(
                    target_version, f"上一版状态 {target['state']} 不可恢复"
                )
            now_iso = _utc_now_iso()
            conn.execute(
                """
                UPDATE policy_releases
                SET state = 'ROLLED_BACK', rolled_back_at = ?
                WHERE policy_version = ?
                """,
                (now_iso, current_version),
            )
            self._insert_event(
                conn,
                policy_version=current_version,
                event_type="ROLLBACK",
                previous_policy_version=target_version,
                detail=f"撤回当前策略 {current_version}，新接查询回退至 {target_version}。{reason}".strip(),
            )
            rolled_back = self._activate_locked(conn, target_version, now_iso)
        activated = self.get_release(target_version)
        assert activated is not None
        return PolicyActivationResult(
            activated_release=activated,
            previous_policy_version=current_version,
            rolled_back_versions=tuple(dict.fromkeys([current_version, *rolled_back])),
        )

    # -------------------------------------------------------------------- reads
    def get_release(self, policy_version: str) -> PolicyRelease | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM policy_releases WHERE policy_version = ?",
                (policy_version,),
            ).fetchone()
        return self._row_to_release(row) if row is not None else None

    def require_release(self, policy_version: str) -> PolicyRelease:
        release = self.get_release(policy_version)
        if release is None:
            raise PolicyReleaseNotFoundError(policy_version)
        return release

    def get_active_release(self) -> PolicyRelease | None:
        with self._connect() as conn:
            version = self._read_active_version(conn)
            if not version:
                return None
            row = conn.execute(
                "SELECT * FROM policy_releases WHERE policy_version = ?", (version,)
            ).fetchone()
        return self._row_to_release(row) if row is not None else None

    def list_releases(self) -> list[PolicyRelease]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM policy_releases ORDER BY created_at ASC, policy_version ASC"
            ).fetchall()
        return [self._row_to_release(row) for row in rows]

    def list_events(self, policy_version: str | None = None) -> list[PolicyReleaseEvent]:
        with self._connect() as conn:
            if policy_version:
                rows = conn.execute(
                    "SELECT * FROM policy_release_events WHERE policy_version = ?"
                    " ORDER BY rowid ASC",
                    (policy_version,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM policy_release_events ORDER BY rowid ASC"
                ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def snapshot(self) -> PolicyRegistrySnapshot:
        active = self.get_active_release()
        return PolicyRegistrySnapshot(
            active_policy_version=active.policy_version if active else "",
            active_digest=active.policy_digest if active else "",
            active_code_version=active.code_version if active else "",
            releases=tuple(self.list_releases()),
            events=tuple(self.list_events()),
        )

    def mark_rejected_activation(self, policy_version: str, reason: str) -> None:
        """Record an activation rejection without changing the active pointer."""
        with self._connect() as conn:
            self._require_release_row(conn, policy_version)
            conn.execute(
                "UPDATE policy_releases SET state = 'REJECTED' WHERE policy_version = ?",
                (policy_version,),
            )
            self._insert_event(
                conn,
                policy_version=policy_version,
                event_type="ACTIVATION_REJECTED",
                previous_policy_version=self._read_active_version(conn),
                detail=reason,
            )

    # ------------------------------------------------------------------ helpers
    def _insert_event(
        self,
        conn: sqlite3.Connection,
        policy_version: str,
        event_type: str,
        previous_policy_version: str,
        detail: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO policy_release_events (
                event_id, policy_version, event_type, previous_policy_version, detail, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                f"PEV-{uuid.uuid4().hex[:12].upper()}",
                policy_version,
                event_type,
                previous_policy_version,
                detail,
                _utc_now_iso(),
            ),
        )

    def _read_active_version(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT active_policy_version FROM policy_registry_state WHERE singleton_id = 1"
        ).fetchone()
        return str(row["active_policy_version"]) if row is not None else ""

    def _require_release_row(
        self, conn: sqlite3.Connection, policy_version: str
    ) -> sqlite3.Row:
        row = conn.execute(
            "SELECT * FROM policy_releases WHERE policy_version = ?",
            (policy_version,),
        ).fetchone()
        if row is None:
            raise PolicyReleaseNotFoundError(policy_version)
        return row

    def _row_to_release(self, row: sqlite3.Row) -> PolicyRelease:
        state = str(row["state"])
        if state not in POLICY_STATES:
            state = "DRAFT"
        return PolicyRelease(
            policy_version=str(row["policy_version"]),
            state=state,
            retrieval_config=json.loads(str(row["retrieval_config_json"])),
            calibration_config=json.loads(str(row["calibration_config_json"])),
            policy_digest=str(row["policy_digest"]),
            code_version=str(row["code_version"]),
            release_note=str(row["release_note"]),
            created_by=str(row["created_by"]),
            created_at=str(row["created_at"]),
            activated_at=str(row["activated_at"]),
            rolled_back_at=str(row["rolled_back_at"]),
            previous_policy_version=str(row["previous_policy_version"]),
        )

    def _row_to_event(self, row: sqlite3.Row) -> PolicyReleaseEvent:
        return PolicyReleaseEvent(
            event_id=str(row["event_id"]),
            policy_version=str(row["policy_version"]),
            event_type=str(row["event_type"]),
            previous_policy_version=str(row["previous_policy_version"]),
            detail=str(row["detail"]),
            recorded_at=str(row["recorded_at"]),
        )
