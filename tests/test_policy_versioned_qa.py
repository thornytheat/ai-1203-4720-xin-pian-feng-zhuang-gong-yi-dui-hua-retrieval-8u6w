from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from factory_sop_rag.config import load_runtime_settings
from factory_sop_rag.http_api import create_http_server
from factory_sop_rag.orchestrator import (
    BASELINE_POLICY_VERSION,
    FactorySopRagOrchestrator,
)
from factory_sop_rag.policy_release_registry import PolicyValidationError

HISTORY = [
    {
        "role": "user",
        "text": "夜班发现ＷＢ０２机台金丝球焊连续报NSOP虚焊⚠️，刚查过SOP-WB-204。",
    }
]
UTTERANCE = "那它最新的超声功率上限和温度补偿是多少℃？"


def _retrieval(**overrides) -> dict:
    settings = load_runtime_settings()
    ret = settings.retrieval_policy
    base = {
        "code_version": ret.code_version,
        "fusion_mode": ret.fusion_mode,
        "rrf_k": ret.rrf_k,
        "bm25_k1": ret.bm25_k1,
        "bm25_b": ret.bm25_b,
        "channel_weights": dict(ret.channel_weights),
        "ips_position_gamma": ret.ips_position_gamma,
        "ips_min_propensity": ret.ips_min_propensity,
        "top_k": ret.top_k,
        "min_authorized_score": ret.min_authorized_score,
        "conflict_resolution_policy": ret.conflict_resolution_policy,
        "cache_max_entries": ret.cache_max_entries,
        "cache_ttl_seconds": ret.cache_ttl_seconds,
    }
    base.update(overrides)
    return base


def _calibration(**overrides) -> dict:
    settings = load_runtime_settings()
    cal = settings.calibration_policy
    base = {
        "temperature": cal.temperature,
        "min_calibrated_confidence": cal.min_calibrated_confidence,
        "ood_energy_threshold": cal.ood_energy_threshold,
        "min_domain_token_ratio": cal.min_domain_token_ratio,
        "ece_num_bins": cal.ece_num_bins,
        "max_steps_per_answer": cal.max_steps_per_answer,
        "require_active_ecn_anchor": cal.require_active_ecn_anchor,
        "abstain_on_empty_evidence": cal.abstain_on_empty_evidence,
        "domain_keywords": list(cal.domain_keywords),
    }
    base.update(overrides)
    return base


class TestPolicyVersionedQueryLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.temp_dir.name) / "runtime"
        self.settings = load_runtime_settings(data_dir=self.data_dir)
        self.orch = FactorySopRagOrchestrator(settings=self.settings)
        self.orch.bootstrap_sample_workspace()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _ask(self, session_id: str = "POL-SHIFT-01") -> dict:
        return self.orch.answer_shift_query(
            engineer_id="ENG-WB-101",
            fab_line="LINE-WB02",
            session_id=session_id,
            utterance=UTTERANCE,
            history=HISTORY,
        )

    def test_baseline_seeded_and_query_binding_matches_audit(self) -> None:
        active = self.orch.policy_registry.get_active_release()
        self.assertEqual(active.policy_version, BASELINE_POLICY_VERSION)
        outcome = self._ask()
        self.assertEqual(outcome["answer"]["status"], "ANSWERED")
        binding = outcome["policy_binding"]
        self.assertEqual(binding["policy_version"], BASELINE_POLICY_VERSION)
        # Audit row must resolve to the exact same version/digest/config hash.
        record = self.orch.audit_store.get_record(outcome["audit_id"])
        self.assertEqual(record.policy_version, binding["policy_version"])
        self.assertEqual(record.policy_digest, binding["policy_digest"])
        self.assertEqual(
            record.policy_config_hash, outcome["cache"]["cache_key"]["config_hash"]
        )

    def test_publish_new_version_takes_effect_for_new_queries(self) -> None:
        first = self._ask()
        self.assertEqual(
            first["policy_binding"]["policy_version"], BASELINE_POLICY_VERSION
        )
        publish = self.orch.publish_policy_release(
            retrieval_config=_retrieval(rrf_k=90),
            calibration_config=_calibration(temperature=2.4),
            policy_version="POL-V2",
            release_note="交班换版：增强RRF与温度",
        )
        self.assertEqual(publish["active_policy_version"], "POL-V2")
        second = self._ask(session_id="POL-SHIFT-02")
        binding = second["policy_binding"]
        self.assertEqual(binding["policy_version"], "POL-V2")
        self.assertEqual(binding["retrieval_config"]["rrf_k"], 90)
        self.assertEqual(binding["calibration_config"]["temperature"], 2.4)
        self.assertEqual(
            second["answer"]["calibration"]["temperature"], 2.4
        )
        # First query's audit remains on the baseline version (immutable history).
        first_record = self.orch.audit_store.get_record(first["audit_id"])
        self.assertEqual(first_record.policy_version, BASELINE_POLICY_VERSION)
        second_record = self.orch.audit_store.get_record(second["audit_id"])
        self.assertEqual(second_record.policy_version, "POL-V2")

    def test_cache_reports_stale_on_version_switch_not_cold_miss(self) -> None:
        self._ask()
        self.orch.publish_policy_release(
            retrieval_config=_retrieval(rrf_k=90),
            calibration_config=_calibration(),
            policy_version="POL-CACHE-V2",
        )
        after = self._ask()
        self.assertEqual(after["cache"]["cache_status"], "INVALIDATED_STALE")
        reasons = after["cache"]["invalidation_reasons"]
        self.assertTrue(any("config_hash" in item for item in reasons))

    def test_failed_publish_keeps_previous_version_serving(self) -> None:
        before = self.orch.policy_registry.get_active_release().policy_version
        bad = _retrieval()
        bad["rrf_k"] = 0
        with self.assertRaises(PolicyValidationError):
            self.orch.publish_policy_release(
                retrieval_config=bad,
                calibration_config=_calibration(),
                policy_version="POL-BROKEN",
            )
        self.assertEqual(
            self.orch.policy_registry.get_active_release().policy_version, before
        )
        # Service keeps answering on the previous, intact version.
        outcome = self._ask(session_id="POL-KEEP")
        self.assertEqual(outcome["answer"]["status"], "ANSWERED")
        self.assertEqual(outcome["policy_binding"]["policy_version"], before)

    def test_rollback_reverts_new_queries_but_keeps_audit_history(self) -> None:
        v2_outcome_session = "POL-ROLLBACK"
        baseline_turn = self._ask(session_id=v2_outcome_session)
        self.orch.publish_policy_release(
            retrieval_config=_retrieval(rrf_k=110),
            calibration_config=_calibration(),
            policy_version="POL-RB-V2",
        )
        v2_turn = self._ask(session_id=v2_outcome_session)
        self.assertEqual(v2_turn["policy_binding"]["policy_version"], "POL-RB-V2")
        self.orch.rollback_policy_release(reason="新版召回异常，撤回")
        rolled_back_turn = self._ask(session_id="POL-AFTER-ROLLBACK")
        self.assertEqual(
            rolled_back_turn["policy_binding"]["policy_version"],
            BASELINE_POLICY_VERSION,
        )
        # The audit produced under V2 is still retrievable and stays on V2.
        v2_record = self.orch.audit_store.get_record(v2_turn["audit_id"])
        self.assertEqual(v2_record.policy_version, "POL-RB-V2")
        baseline_record = self.orch.audit_store.get_record(baseline_turn["audit_id"])
        self.assertEqual(baseline_record.policy_version, BASELINE_POLICY_VERSION)

    def test_inflight_query_keeps_bound_version_during_concurrent_switch(self) -> None:
        captured: dict[str, object] = {}
        barrier = threading.Event()
        proceed = threading.Event()

        original_search = self.orch._active_components.searcher.search

        def blocking_search(*args, **kwargs):  # type: ignore[no-untyped-def]
            barrier.set()
            proceed.wait(timeout=5)
            return original_search(*args, **kwargs)

        self.orch._active_components.searcher.search = blocking_search  # type: ignore[method-assign]

        def worker() -> None:
            try:
                captured["outcome"] = self._ask(session_id="POL-CONCURRENT")
            except Exception as err:  # pragma: no cover - failure surfaced below
                captured["error"] = err

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(barrier.wait(timeout=5))
        # While the query is parked mid-retrieval, publish a new release.
        self.orch.publish_policy_release(
            retrieval_config=_retrieval(rrf_k=130),
            calibration_config=_calibration(),
            policy_version="POL-MIDFLIGHT",
        )
        proceed.set()
        thread.join(timeout=5)
        self.assertNotIn("error", captured)
        outcome = captured["outcome"]
        # The in-flight query was bound before the switch and stays on baseline.
        self.assertEqual(
            outcome["policy_binding"]["policy_version"], BASELINE_POLICY_VERSION
        )
        record = self.orch.audit_store.get_record(outcome["audit_id"])
        self.assertEqual(record.policy_version, BASELINE_POLICY_VERSION)
        # The very next query binds the newly published version.
        next_outcome = self._ask(session_id="POL-CONCURRENT-NEXT")
        self.assertEqual(
            next_outcome["policy_binding"]["policy_version"], "POL-MIDFLIGHT"
        )

    def test_restart_restores_active_policy_and_keeps_audits_queryable(self) -> None:
        turn_before = self._ask(session_id="POL-RESTART")
        self.orch.publish_policy_release(
            retrieval_config=_retrieval(rrf_k=140),
            calibration_config=_calibration(),
            policy_version="POL-PERSIST-V2",
        )
        turn_v2 = self._ask(session_id="POL-RESTART-V2")

        revived_settings = load_runtime_settings(data_dir=self.data_dir)
        revived = FactorySopRagOrchestrator(settings=revived_settings)
        active = revived.policy_registry.get_active_release()
        self.assertEqual(active.policy_version, "POL-PERSIST-V2")
        # Service takes orders immediately after restart.
        after_restart = revived.answer_shift_query(
            engineer_id="ENG-WB-101",
            fab_line="LINE-WB02",
            session_id="POL-RESTART-V3",
            utterance=UTTERANCE,
            history=HISTORY,
        )
        self.assertEqual(after_restart["answer"]["status"], "ANSWERED")
        self.assertEqual(
            after_restart["policy_binding"]["policy_version"], "POL-PERSIST-V2"
        )
        # Historical audits (both versions) remain queryable after restart.
        prior = revived.audit_store.get_record(turn_before["audit_id"])
        self.assertEqual(prior.policy_version, BASELINE_POLICY_VERSION)
        prior_v2 = revived.audit_store.get_record(turn_v2["audit_id"])
        self.assertEqual(prior_v2.policy_version, "POL-PERSIST-V2")


class TestPolicyHttpEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.settings = load_runtime_settings(
            data_dir=Path(self.temp_dir.name) / "runtime"
        )
        self.orch = FactorySopRagOrchestrator(settings=self.settings)
        self.orch.bootstrap_sample_workspace()
        self.server = create_http_server(self.orch, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.temp_dir.cleanup()

    def _request(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=raw,
            method=method,
            headers={"Content-Type": "application/json"} if raw is not None else {},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_policy_publish_rollback_and_query_acceptance_over_http(self) -> None:
        code_list, listing = self._request("GET", "/api/v1/policy/releases")
        self.assertEqual(code_list, 200)
        self.assertEqual(listing["active_policy_version"], BASELINE_POLICY_VERSION)

        query_body = {
            "engineer_id": "ENG-WB-101",
            "fab_line": "LINE-WB02",
            "session_id": "HTTP-POLICY-01",
            "utterance": UTTERANCE,
            "history": HISTORY,
        }
        code_q1, answer_v1 = self._request("POST", "/api/v1/query", query_body)
        self.assertEqual(code_q1, 200)
        self.assertEqual(answer_v1["answer"]["status"], "ANSWERED")
        self.assertEqual(
            answer_v1["policy_binding"]["policy_version"], BASELINE_POLICY_VERSION
        )

        publish_body = {
            "policy_version": "POL-HTTP-V2",
            "release_note": "HTTP 成套换版",
            "retrieval_config": _retrieval(rrf_k=95),
            "calibration_config": _calibration(temperature=2.2),
        }
        code_pub, published = self._request(
            "POST", "/api/v1/policy/publish", publish_body
        )
        self.assertEqual(code_pub, 200)
        self.assertEqual(published["active_policy_version"], "POL-HTTP-V2")

        code_q2, answer_v2 = self._request("POST", "/api/v1/query", query_body)
        self.assertEqual(code_q2, 200)
        self.assertEqual(
            answer_v2["policy_binding"]["policy_version"], "POL-HTTP-V2"
        )
        self.assertEqual(answer_v2["answer"]["calibration"]["temperature"], 2.2)

        code_bad, bad_resp = self._request(
            "POST",
            "/api/v1/policy/publish",
            {
                "policy_version": "POL-HTTP-BAD",
                "retrieval_config": _retrieval(cache_ttl_seconds=-1),
                "calibration_config": _calibration(),
            },
        )
        self.assertEqual(code_bad, 400)
        self.assertEqual(bad_resp["error"], "policy_validation_rejected")

        code_roll, rolled = self._request(
            "POST", "/api/v1/policy/rollback", {"reason": "验收撤回"}
        )
        self.assertEqual(code_roll, 200)
        self.assertEqual(
            rolled["activated_policy_version"], BASELINE_POLICY_VERSION
        )
        code_q3, answer_v3 = self._request("POST", "/api/v1/query", query_body)
        self.assertEqual(code_q3, 200)
        self.assertEqual(
            answer_v3["policy_binding"]["policy_version"], BASELINE_POLICY_VERSION
        )

        # Audits under both versions remain retrievable.
        code_audits, audits = self._request(
            "GET", "/api/v1/audit/records?session_id=HTTP-POLICY-01"
        )
        self.assertEqual(code_audits, 200)
        versions = {row["policy_version"] for row in audits["records"]}
        self.assertIn(BASELINE_POLICY_VERSION, versions)
        self.assertIn("POL-HTTP-V2", versions)


if __name__ == "__main__":
    unittest.main()
