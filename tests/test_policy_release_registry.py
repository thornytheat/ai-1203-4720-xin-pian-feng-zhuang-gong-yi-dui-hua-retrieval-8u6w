from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from factory_sop_rag.policy_release_registry import (
    PolicyReleaseRegistryService,
    PolicyReleaseNotFoundError,
    PolicyValidationError,
    RollbackTargetError,
    compute_policy_digest,
)


def _retrieval(**overrides) -> dict:
    base = {
        "code_version": "0.1.0",
        "fusion_mode": "rrf_quantile",
        "rrf_k": 45,
        "bm25_k1": 1.35,
        "bm25_b": 0.72,
        "channel_weights": {"bm25": 0.4, "tfidf_cosine": 0.35, "entity_exact": 0.25},
        "ips_position_gamma": 0.65,
        "ips_min_propensity": 0.12,
        "top_k": 5,
        "min_authorized_score": 0.08,
        "conflict_resolution_policy": "least_privilege_latest_approval",
        "cache_max_entries": 256,
        "cache_ttl_seconds": 3600,
    }
    base.update(overrides)
    return base


def _calibration(**overrides) -> dict:
    base = {
        "temperature": 1.85,
        "min_calibrated_confidence": 0.52,
        "ood_energy_threshold": -0.35,
        "min_domain_token_ratio": 0.18,
        "ece_num_bins": 10,
        "max_steps_per_answer": 4,
        "require_active_ecn_anchor": True,
        "abstain_on_empty_evidence": True,
        "domain_keywords": ["金丝", "球焊", "wb"],
    }
    base.update(overrides)
    return base


class TestPolicyReleaseRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.registry = PolicyReleaseRegistryService(
            Path(self.temp_dir.name) / "policy.sqlite3"
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_first_publish_becomes_active_and_is_persisted(self) -> None:
        release = self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-V1"
        )
        self.assertEqual(release.state, "ACTIVE")
        self.assertEqual(release.policy_version, "POL-V1")
        self.assertEqual(
            release.policy_digest, compute_policy_digest(_retrieval(), _calibration())
        )
        # Re-open the registry: the active pointer and immutable row survive.
        reopened = PolicyReleaseRegistryService(
            Path(self.temp_dir.name) / "policy.sqlite3"
        )
        active = reopened.get_active_release()
        self.assertIsNotNone(active)
        assert active is not None
        self.assertEqual(active.policy_version, "POL-V1")
        self.assertEqual(active.retrieval_config["rrf_k"], 45)

    def test_invalid_bundle_rejected_before_any_write_keeps_active(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-GOOD"
        )
        bad_retrieval = _retrieval()
        bad_retrieval["rrf_k"] = -3
        with self.assertRaises(PolicyValidationError):
            self.registry.publish_release(
                bad_retrieval, _calibration(), policy_version="POL-BAD"
            )
        # The bad version was never written and the good one stays active.
        self.assertIsNone(self.registry.get_release("POL-BAD"))
        self.assertEqual(
            self.registry.get_active_release().policy_version, "POL-GOOD"
        )

    def test_missing_field_rejected(self) -> None:
        broken = _retrieval()
        del broken["rrf_k"]
        with self.assertRaises(PolicyValidationError) as ctx:
            self.registry.publish_release(broken, _calibration())
        self.assertIn("rrf_k", ctx.exception.field_path)

    def test_out_of_range_ratio_rejected(self) -> None:
        with self.assertRaises(PolicyValidationError):
            self.registry.publish_release(
                _retrieval(ips_min_propensity=1.7), _calibration()
            )
        with self.assertRaises(PolicyValidationError):
            self.registry.publish_release(
                _retrieval(), _calibration(min_calibrated_confidence=-0.2)
            )

    def test_duplicate_version_rejected(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-DUP"
        )
        with self.assertRaises(PolicyValidationError):
            self.registry.publish_release(
                _retrieval(rrf_k=60), _calibration(), policy_version="POL-DUP"
            )

    def test_second_release_supersedes_first_and_links_previous(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-V1"
        )
        second = self.registry.publish_release(
            _retrieval(rrf_k=75), _calibration(), policy_version="POL-V2"
        )
        self.assertEqual(second.state, "ACTIVE")
        self.assertEqual(second.previous_policy_version, "POL-V1")
        self.assertEqual(
            self.registry.get_release("POL-V1").state, "ROLLED_BACK"
        )
        events = [item.event_type for item in self.registry.list_events()]
        self.assertEqual(events.count("ACTIVATED"), 2)

    def test_rollback_returns_new_queries_to_previous_version(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-V1"
        )
        self.registry.publish_release(
            _retrieval(rrf_k=75), _calibration(), policy_version="POL-V2"
        )
        result = self.registry.rollback_active_release(reason="线上召回抖动")
        self.assertEqual(result.activated_release.policy_version, "POL-V1")
        self.assertEqual(
            self.registry.get_active_release().policy_version, "POL-V1"
        )
        self.assertEqual(self.registry.get_release("POL-V2").state, "ROLLED_BACK")
        rollback_events = [
            item for item in self.registry.list_events() if item.event_type == "ROLLBACK"
        ]
        self.assertTrue(rollback_events)
        self.assertIn("线上召回抖动", rollback_events[0].detail)

    def test_rollback_without_previous_version_raises(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-ONLY"
        )
        with self.assertRaises(RollbackTargetError):
            self.registry.rollback_active_release()

    def test_activate_unknown_version_raises_not_found(self) -> None:
        with self.assertRaises(PolicyReleaseNotFoundError):
            self.registry.activate_release("POL-NOPE")

    def test_re_activating_rolled_back_release_restores_pointer(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-V1"
        )
        self.registry.publish_release(
            _retrieval(rrf_k=75), _calibration(), policy_version="POL-V2"
        )
        self.registry.rollback_active_release()
        self.registry.activate_release("POL-V2")
        self.assertEqual(
            self.registry.get_active_release().policy_version, "POL-V2"
        )

    def test_snapshot_reports_releases_and_events(self) -> None:
        self.registry.publish_release(
            _retrieval(), _calibration(), policy_version="POL-V1"
        )
        snapshot = self.registry.snapshot()
        self.assertEqual(snapshot.active_policy_version, "POL-V1")
        self.assertEqual(snapshot.active_digest, snapshot.releases[0].policy_digest)
        self.assertTrue(snapshot.events)


if __name__ == "__main__":
    unittest.main()
