from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# Policy bundle lifecycle states. A release is immutable once published; only the
# registry pointer marking the active release changes during activation/rollback.
POLICY_STATES = ("DRAFT", "ACTIVE", "ROLLED_BACK", "REJECTED")
POLICY_EVENTS = ("PUBLISHED", "ACTIVATED", "ROLLBACK", "ACTIVATION_REJECTED")


def canonical_policy_payload(
    retrieval_config: dict[str, Any],
    calibration_config: dict[str, Any],
) -> dict[str, Any]:
    """Deterministic serialization basis shared by digest, cache key and audit."""
    return {
        "retrieval": json.loads(
            json.dumps(retrieval_config, sort_keys=True, ensure_ascii=False)
        ),
        "calibration": json.loads(
            json.dumps(calibration_config, sort_keys=True, ensure_ascii=False)
        ),
    }


def compute_policy_digest(
    retrieval_config: dict[str, Any],
    calibration_config: dict[str, Any],
) -> str:
    serialized = json.dumps(
        canonical_policy_payload(retrieval_config, calibration_config),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:20]


class PolicyValidationError(ValueError):
    """Raised when an inbound policy bundle fails structural validation.

    A rejected publish must never mutate the currently active release, so the
    caller can keep serving traffic with the previous version.
    """

    def __init__(self, reason: str, field_path: str = "") -> None:
        self.reason = reason
        self.field_path = field_path
        label = f"{field_path}: {reason}" if field_path else reason
        super().__init__(f"Invalid policy release payload: {label}")


class PolicyReleaseNotFoundError(KeyError):
    def __init__(self, policy_version: str) -> None:
        self.policy_version = policy_version
        super().__init__(f"Policy release not found: {policy_version}")


class RollbackTargetError(RuntimeError):
    def __init__(self, policy_version: str, reason: str) -> None:
        self.policy_version = policy_version
        self.reason = reason
        super().__init__(f"Cannot roll back to {policy_version}: {reason}")


@dataclass(frozen=True)
class PolicyRelease:
    """An immutable, jointly-versioned retrieval + calibration policy bundle."""

    policy_version: str
    state: str
    retrieval_config: dict[str, Any]
    calibration_config: dict[str, Any]
    policy_digest: str
    code_version: str
    release_note: str
    created_by: str
    created_at: str
    activated_at: str = ""
    rolled_back_at: str = ""
    previous_policy_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "state": self.state,
            "retrieval_config": self.retrieval_config,
            "calibration_config": self.calibration_config,
            "policy_digest": self.policy_digest,
            "code_version": self.code_version,
            "release_note": self.release_note,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "activated_at": self.activated_at,
            "rolled_back_at": self.rolled_back_at,
            "previous_policy_version": self.previous_policy_version,
        }


@dataclass(frozen=True)
class PolicyReleaseEvent:
    event_id: str
    policy_version: str
    event_type: str
    previous_policy_version: str
    detail: str
    recorded_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "policy_version": self.policy_version,
            "event_type": self.event_type,
            "previous_policy_version": self.previous_policy_version,
            "detail": self.detail,
            "recorded_at": self.recorded_at,
        }


@dataclass(frozen=True)
class PolicyActivationResult:
    activated_release: PolicyRelease
    previous_policy_version: str
    rolled_back_versions: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "activated_policy_version": self.activated_release.policy_version,
            "policy_digest": self.activated_release.policy_digest,
            "code_version": self.activated_release.code_version,
            "state": self.activated_release.state,
            "previous_policy_version": self.previous_policy_version,
            "rolled_back_versions": list(self.rolled_back_versions),
            "activated_at": self.activated_release.activated_at,
        }


@dataclass(frozen=True)
class PolicyExecutionBinding:
    """Immutable, per-query handle captured at query entry.

    A query carries this single object through retrieval, calibration and audit,
    so every stage (and the persisted audit row) resolves to the same policy
    version even if a release switch happens mid-flight.
    """

    policy_version: str
    policy_digest: str
    code_version: str
    retrieval_config: dict[str, Any]
    calibration_config: dict[str, Any]
    bound_at: str

    def config_payload(self) -> dict[str, Any]:
        return canonical_policy_payload(self.retrieval_config, self.calibration_config)

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "code_version": self.code_version,
            "bound_at": self.bound_at,
            "retrieval_config": self.retrieval_config,
            "calibration_config": self.calibration_config,
        }


@dataclass(frozen=True)
class PolicyRegistrySnapshot:
    active_policy_version: str
    active_digest: str
    active_code_version: str
    releases: tuple[PolicyRelease, ...]
    events: tuple[PolicyReleaseEvent, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "active_policy_version": self.active_policy_version,
            "active_policy_digest": self.active_digest,
            "active_code_version": self.active_code_version,
            "releases": [item.to_dict() for item in self.releases],
            "events": [item.to_dict() for item in self.events],
        }
