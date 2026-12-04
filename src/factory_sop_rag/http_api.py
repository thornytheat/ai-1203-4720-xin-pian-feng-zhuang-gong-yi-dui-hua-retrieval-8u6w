from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from factory_sop_rag.ecn_document_ledger import DependencyCycleError
from factory_sop_rag.ecn_invalidation_gate import PipelineCycleError
from factory_sop_rag.fab_clearance_matrix import (
    ClearanceUpdateRequest,
    StaleClearanceVersionError,
)
from factory_sop_rag.fab_qa_audit_store import StaleAuditRevisionError
from factory_sop_rag.orchestrator import FactorySopRagOrchestrator
from factory_sop_rag.policy_release_registry import (
    PolicyReleaseNotFoundError,
    PolicyValidationError,
    RollbackTargetError,
)

ROUTE_CATALOG: list[dict[str, str]] = [
    {"method": "GET", "path": "/healthz", "summary": "服务健康检查与当前 ECN/权限/策略世代摘要"},
    {"method": "GET", "path": "/routes", "summary": "返回全部公开 HTTP 路由目录"},
    {"method": "GET", "path": "/api/v1/clearances", "summary": "查询当前产线保密权限与冲突记录"},
    {"method": "POST", "path": "/api/v1/clearances/import", "summary": "批量导入权限矩阵并归因重复键冲突"},
    {"method": "PUT", "path": "/api/v1/clearances/update", "summary": "带版本号乐观锁更新单条工程师产线权限"},
    {"method": "GET", "path": "/api/v1/ecn/snapshot", "summary": "查询现行与作废 ECN/SOP 台账快照"},
    {"method": "POST", "path": "/api/v1/ecn/activate", "summary": "激活新 ECN、检测依赖环并作废旧版 SOP"},
    {"method": "POST", "path": "/api/v1/query", "summary": "执行多轮封装工艺对话检索与 ECN 失效重检"},
    {"method": "GET", "path": "/api/v1/invalidation/check", "summary": "按 session_id 检查历史会话引用是否受 ECN 失效"},
    {"method": "GET", "path": "/api/v1/audit/records", "summary": "查询已落盘的 SQLite WAL 问答审计记录（含策略版本）"},
    {"method": "POST", "path": "/api/v1/audit/export", "summary": "原子导出问答审计台账 JSON 快照"},
    {"method": "GET", "path": "/api/v1/policy/releases", "summary": "查询成套召回/校准策略版本清单、生效指针与发布事件"},
    {"method": "POST", "path": "/api/v1/policy/publish", "summary": "校验并成套发布新召回+校准策略，失败保留上一版"},
    {"method": "POST", "path": "/api/v1/policy/activate", "summary": "激活指定策略版本（新接查询即刻绑定）"},
    {"method": "POST", "path": "/api/v1/policy/rollback", "summary": "撤回当前策略，新接查询回退上一版且审计可追溯"},
]


class FactorySopRagHttpServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        orchestrator: FactorySopRagOrchestrator,
    ) -> None:
        self.orchestrator = orchestrator
        super().__init__(server_address, FactorySopRagRequestHandler)


class FactorySopRagRequestHandler(BaseHTTPRequestHandler):
    server: FactorySopRagHttpServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = int(self.headers.get("Content-Length", "0"))
        if raw_len <= 0:
            return {}
        raw_bytes = self.rfile.read(raw_len)
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("Request JSON body must be an object")
        return parsed

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        orch = self.server.orchestrator

        try:
            if path == "/healthz":
                self._send_json(HTTPStatus.OK, orch.health_summary())
            elif path == "/routes":
                self._send_json(HTTPStatus.OK, {"routes": ROUTE_CATALOG})
            elif path == "/api/v1/clearances":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "clearance_epoch": orch.clearance_service.compute_clearance_epoch(),
                        "grants": [item.to_dict() for item in orch.clearance_service.list_grants()],
                        "conflicts": [
                            item.to_dict() for item in orch.clearance_service.list_conflicts()
                        ],
                    },
                )
            elif path == "/api/v1/ecn/snapshot":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "snapshot": orch.ledger_service.snapshot().to_dict(),
                        "ecns": [item.to_dict() for item in orch.ledger_service.list_ecns()],
                    },
                )
            elif path == "/api/v1/policy/releases":
                self._send_json(HTTPStatus.OK, orch.list_policy_releases())
            elif path == "/api/v1/invalidation/check":
                session_id = (query.get("session_id") or [""])[0].strip()
                if not session_id:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "missing_parameter", "detail": "session_id is required"},
                    )
                    return
                result = orch.check_session_invalidation(session_id)
                self._send_json(HTTPStatus.OK, result.to_dict())
            elif path == "/api/v1/audit/records":
                session_id = (query.get("session_id") or [None])[0]
                records = orch.audit_store.list_records(session_id=session_id)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "count": len(records),
                        "records": [item.to_dict() for item in records],
                    },
                )
            else:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "path": path},
                )
        except Exception as err:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "detail": str(err)},
            )

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        orch = self.server.orchestrator
        try:
            payload = self._read_json_body()
            if path == "/api/v1/clearances/import":
                report = orch.import_clearance_payload(payload)
                self._send_json(HTTPStatus.OK, report.to_dict())
            elif path == "/api/v1/ecn/activate":
                ecn_data = payload.get("ecn") or payload
                replacements = payload.get("replacement_documents") or []
                activation = orch.apply_ecn_change(ecn_data, replacements)
                self._send_json(HTTPStatus.OK, activation.to_dict())
            elif path == "/api/v1/query":
                response = orch.answer_shift_query(
                    engineer_id=str(payload["engineer_id"]),
                    fab_line=str(payload["fab_line"]),
                    session_id=str(payload.get("session_id", "HTTP-SESSION")),
                    utterance=str(payload["utterance"]),
                    history=payload.get("history") or [],
                    top_k=payload.get("top_k"),
                )
                self._send_json(HTTPStatus.OK, response)
            elif path == "/api/v1/audit/export":
                filename = str(payload.get("filename", "audit_snapshot.json")).strip()
                safe_name = Path(filename).name or "audit_snapshot.json"
                target = orch.settings.data_dir / "exports" / safe_name
                receipt = orch.export_audit_snapshot(
                    output_path=target,
                    session_id=payload.get("session_id"),
                )
                self._send_json(HTTPStatus.OK, receipt.to_dict())
            elif path == "/api/v1/policy/publish":
                retrieval_config = payload.get("retrieval_config")
                calibration_config = payload.get("calibration_config")
                if not isinstance(retrieval_config, dict) or not isinstance(
                    calibration_config, dict
                ):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": "bad_request",
                            "detail": "retrieval_config 与 calibration_config 必须同时提供为对象",
                        },
                    )
                    return
                outcome = orch.publish_policy_release(
                    retrieval_config=retrieval_config,
                    calibration_config=calibration_config,
                    policy_version=payload.get("policy_version"),
                    release_note=str(payload.get("release_note", "")),
                    created_by=str(payload.get("created_by", "SHIFT-LEAD")),
                    activate=bool(payload.get("activate", True)),
                )
                self._send_json(HTTPStatus.OK, outcome)
            elif path == "/api/v1/policy/activate":
                policy_version = str(payload.get("policy_version", "")).strip()
                if not policy_version:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "bad_request", "detail": "policy_version is required"},
                    )
                    return
                result = orch.activate_policy_release(policy_version)
                self._send_json(HTTPStatus.OK, result.to_dict())
            elif path == "/api/v1/policy/rollback":
                result = orch.rollback_policy_release(
                    reason=str(payload.get("reason", ""))
                )
                self._send_json(HTTPStatus.OK, result.to_dict())
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
        except (DependencyCycleError, PipelineCycleError) as err:
            self._send_json(
                HTTPStatus.UNPROCESSABLE_ENTITY,
                {"error": "dependency_cycle", "detail": str(err), "cycle_path": err.cycle_path},
            )
        except (StaleClearanceVersionError, StaleAuditRevisionError) as err:
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "stale_version_conflict", "detail": str(err)},
            )
        except PolicyValidationError as err:
            # A rejected publish must leave the previous active version intact.
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": "policy_validation_rejected",
                    "detail": err.reason,
                    "field_path": err.field_path,
                },
            )
        except PolicyReleaseNotFoundError as err:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "policy_release_not_found", "detail": str(err)},
            )
        except RollbackTargetError as err:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "error": "policy_rollback_conflict",
                    "detail": err.reason,
                    "policy_version": err.policy_version,
                },
            )
        except (KeyError, ValueError, json.JSONDecodeError) as err:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "bad_request", "detail": str(err)},
            )
        except Exception as err:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal_error", "detail": str(err)},
            )

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        orch = self.server.orchestrator
        try:
            payload = self._read_json_body()
            if path == "/api/v1/clearances/update":
                request = ClearanceUpdateRequest(
                    engineer_id=str(payload["engineer_id"]),
                    fab_line=str(payload["fab_line"]),
                    clearance_level=str(payload["clearance_level"]),
                    allowed_stations=tuple(payload.get("allowed_stations", ())),
                    approved_by=str(payload.get("approved_by", "API-ADMIN")),
                    approved_at=str(payload.get("approved_at", "2026-12-03T00:00:00Z")),
                    expected_version=int(payload["expected_version"]),
                    role=payload.get("role"),
                    engineer_name=payload.get("engineer_name"),
                )
                result = orch.update_clearance_grant(request)
                self._send_json(HTTPStatus.OK, result)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
        except StaleClearanceVersionError as err:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "error": "stale_version_conflict",
                    "detail": str(err),
                    "expected_version": err.expected_version,
                    "current_version": err.current_version,
                },
            )
        except (KeyError, ValueError, json.JSONDecodeError) as err:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "bad_request", "detail": str(err)},
            )


def create_http_server(
    orchestrator: FactorySopRagOrchestrator,
    host: str = "127.0.0.1",
    port: int = 8000,
) -> FactorySopRagHttpServer:
    return FactorySopRagHttpServer((host, port), orchestrator)
