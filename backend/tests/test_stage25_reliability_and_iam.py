"""
Stage 2.5 Reliability, Checkpoint Reconciliation, Collector Health & IAM Detection Tests
========================================================================================
"""

from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from opensearchpy.exceptions import ConnectionError as OSConnectionError, RequestError
import pytest

from app.config import Settings
from app.correlation.rules import gcp_rules
from app.kafka.consumer import KafkaConsumerService
from app.kafka.producer import KafkaProducerService
from app.normalizer.gcp import gcp_normalizer
from app.services.gcp_logging_service import GCPLoggingCollectorService
from app.services.log_processor import LogProcessor
from app.storage.event_repository import EventRepository
from app.storage.gcp_checkpoint_repository import GCPCheckpointRepository
from app.storage.incident_repository import IncidentRepository
from app.storage.persistence_reliability import (
    DurableQuarantineWriter,
    PermanentPersistenceError,
    TransientPersistenceError,
)


def _make_settings(**overrides):
    kwargs = {
        "_env_file": None,
        "KAFKA_BOOTSTRAP_SERVERS": "localhost:9092",
        "KAFKA_TOPIC": "cloud_logs",
        "OPENSEARCH_HOST": "localhost",
        "OPENSEARCH_USERNAME": "admin",
        "OPENSEARCH_PASSWORD": "TestPassword123!",
        "JWT_SECRET_KEY": "x" * 40,
    }
    kwargs.update(overrides)
    return Settings(**kwargs)


# ----------------------------------------------------------------------
# 1. Event Persistence Error Classification, Bounded Retries & Quarantine
# ----------------------------------------------------------------------


def test_event_repository_distinguishes_transient_and_permanent_errors():
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True

    repo = EventRepository(opensearch_client=mock_os)

    mock_os.index.side_effect = OSConnectionError("N/A", "timed out", Exception("timeout"))
    with pytest.raises(TransientPersistenceError):
        repo.save_event({"event_id": "evt-t1", "provider": "GCP", "event_name": "Test"})
    assert "evt-t1" not in repo._local_cache

    mock_os.index.side_effect = RequestError(400, "mapper_parsing_exception", {})
    with pytest.raises(PermanentPersistenceError):
        repo.save_event({"event_id": "evt-p1", "provider": "GCP", "event_name": "Test"})
    assert "evt-p1" not in repo._local_cache


def test_log_processor_retries_transient_failure_then_succeeds_and_recovers_missing_event():
    mock_event_os = MagicMock()
    mock_event_os.indices.exists.return_value = True
    # Transient failure twice, then succeeds on 3rd attempt!
    mock_event_os.index.side_effect = [
        OSConnectionError("N/A", "conn reset", Exception("reset")),
        OSConnectionError("N/A", "conn reset", Exception("reset")),
        {"result": "created"},
    ]

    mock_inc_os = MagicMock()
    mock_inc_os.indices.exists.return_value = True
    # Simulate incident ALREADY saved earlier during partial write (INC-20261205-aaeb11f4 pattern)
    existing_inc = {
        "incident_id": "INC-20261205-TESTRECOVER",
        "provider": "GCP",
        "status": "OPEN",
        "risk_score": 70,
        "risk_level": "HIGH",
    }
    mock_inc_os.get.return_value = {"found": True, "_source": existing_inc}

    evt_repo = EventRepository(opensearch_client=mock_event_os)
    inc_repo = IncidentRepository(opensearch_client=mock_inc_os)
    sleep_calls = []
    processor = LogProcessor(max_persistence_retries=3, base_backoff_seconds=0.25, sleep_fn=sleep_calls.append)

    gcp_priv_log = {
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "recover-1",
        "timestamp": "2026-12-05T05:28:36Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "authenticationInfo": {"principalEmail": "actor@example.com"},
            "request": {"policy": {"bindings": [{"role": "roles/owner", "members": ["user:actor@example.com"]}]}},
        },
    }

    with patch("app.services.log_processor.event_repository", evt_repo), \
         patch("app.services.log_processor.incident_repository", inc_repo), \
         patch("app.services.log_processor.ws_manager.broadcast_sync") as mock_ws:
        result = processor.process_log(gcp_priv_log)

    # Event retried with exponential backoff (0.25, 0.5) and persisted!
    assert mock_event_os.index.call_count == 3
    assert sleep_calls == [0.25, 0.5]
    # Existing incident was NOT duplicated and NOT re-broadcast!
    mock_inc_os.index.assert_not_called()
    mock_ws.assert_not_called()
    assert result["incident_id"] == "INC-20261205-TESTRECOVER"


def test_partial_incident_save_failure_retried_cleanly_without_duplicating_event():
    mock_event_os = MagicMock()
    mock_event_os.indices.exists.return_value = True

    mock_inc_os = MagicMock()
    mock_inc_os.indices.exists.return_value = True
    mock_inc_os.get.return_value = None
    # Incident save fails transiently once, then succeeds on retry!
    mock_inc_os.index.side_effect = [
        OSConnectionError("N/A", "os busy", Exception("busy")),
        {"result": "created"},
    ]

    evt_repo = EventRepository(opensearch_client=mock_event_os)
    inc_repo = IncidentRepository(opensearch_client=mock_inc_os)
    processor = LogProcessor(max_persistence_retries=2, base_backoff_seconds=0.0, sleep_fn=lambda _d: None)

    gcp_priv_log = {
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "partial-inc-1",
        "timestamp": "2026-12-05T05:28:36Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "authenticationInfo": {"principalEmail": "actor@example.com"},
            "request": {"policy": {"bindings": [{"role": "roles/owner", "members": ["user:actor@example.com"]}]}},
        },
    }

    with patch("app.services.log_processor.event_repository", evt_repo), \
         patch("app.services.log_processor.incident_repository", inc_repo), \
         patch("app.services.log_processor.ws_manager.broadcast_sync"):
        inc = processor.process_log(gcp_priv_log)

    assert mock_event_os.index.call_count == 1
    assert mock_inc_os.index.call_count == 2
    assert inc["is_incident"] is True


def test_kafka_consumer_rewinds_failed_partition_offset_and_quarantines_permanent_errors(tmp_path):
    q_file = tmp_path / "quarantine.jsonl"
    qw = DurableQuarantineWriter(quarantine_file=q_file)

    # Case A: Transient persistence failure -> NO commit, seeks partition back to failed offset!
    svc_t = KafkaConsumerService(quarantine_service=qw, retry_backoff_seconds=0.0)
    msg_failed = MagicMock()
    msg_failed.error.return_value = None
    msg_failed.topic.return_value = "cloud_logs"
    msg_failed.partition.return_value = 0
    msg_failed.offset.return_value = 42
    msg_failed.value.return_value = json.dumps({"provider": "GCP", "event_id": "gcp-t42"}).encode("utf-8")

    mock_consumer_t = MagicMock()
    mock_consumer_t.poll.side_effect = [msg_failed, KeyboardInterrupt()]
    svc_t.consumer = mock_consumer_t

    with patch("app.kafka.consumer.log_processor") as mock_lp:
        mock_lp.process_log.side_effect = TransientPersistenceError("OpenSearch cluster down")
        svc_t.consume_logs()

    mock_consumer_t.commit.assert_not_called()
    mock_consumer_t.seek.assert_called_once()
    seek_tp = mock_consumer_t.seek.call_args[0][0]
    assert seek_tp.topic == "cloud_logs"
    assert seek_tp.partition == 0
    assert seek_tp.offset == 42

    # Case B: Permanent malformed-document failure -> durably written to quarantine BEFORE commit
    svc_p = KafkaConsumerService(quarantine_service=qw, retry_backoff_seconds=0.0)
    msg_perm = MagicMock()
    msg_perm.error.return_value = None
    msg_perm.topic.return_value = "cloud_logs"
    msg_perm.partition.return_value = 0
    msg_perm.offset.return_value = 43
    msg_perm.value.return_value = json.dumps(
        {"provider": "GCP", "event_id": "gcp-perm43", "access_token": "ya29.secret"}
    ).encode("utf-8")

    mock_consumer_p = MagicMock()
    mock_consumer_p.poll.side_effect = [msg_perm, KeyboardInterrupt()]
    svc_p.consumer = mock_consumer_p

    with patch("app.kafka.consumer.log_processor") as mock_lp:
        mock_lp.process_log.side_effect = PermanentPersistenceError("400 mapper_parsing_exception")
        svc_p.consume_logs()

    mock_consumer_p.commit.assert_called_once_with(msg_perm)
    lines = q_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    q_rec = json.loads(lines[0])
    assert q_rec["event_id"] == "gcp-perm43"
    assert q_rec["offset"] == 43
    assert q_rec["record"]["access_token"] == "[REDACTED]"


# ----------------------------------------------------------------------
# 2. Checkpoint Reconciliation, Fallback & Restart Collector Health
# ----------------------------------------------------------------------


def test_checkpoint_reconciliation_monotonic_idempotent_and_verifies_events(tmp_path):
    disk_file = tmp_path / "gcp_checkpoints.json"
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    # Simulate newer remote checkpoint timestamp vs older local (must NOT overwrite newer!)
    mock_os.get.return_value = {
        "_source": {
            "project_id": "example-gcp-project-001",
            "last_event_timestamp": "2026-12-05T08:00:00Z",
            "last_insert_id": "ins-newer",
            "events_processed": 10,
        }
    }

    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=disk_file)
    repo.update_project_checkpoint(
        project_id="example-gcp-project-001",
        last_event_timestamp="2026-12-05T05:28:36Z",
        last_insert_id="ins-older",
        events_delta=5,
    )
    repo.mark_event_processed("gcp-verified-1", "example-gcp-project-001", flush_disk=True)
    repo.mark_event_processed("gcp-missing-2", "example-gcp-project-001", flush_disk=True)

    summary = repo.reconcile_to_opensearch(verify_event_exists_fn=lambda eid: eid == "gcp-verified-1")
    assert summary["projects_reconciled"] == 1
    assert summary["events_reconciled"] == 1
    assert summary["events_skipped_unverified"] == 1

    # Preserved newer remote timestamp on merged checkpoint
    merged = repo.get_project_checkpoint("example-gcp-project-001")
    assert merged["last_event_timestamp"] == "2026-12-05T08:00:00Z"
    assert merged["events_processed"] == 10
    assert repo.get_storage_status()["mode"] == "opensearch"


def test_collector_restores_watermark_and_reports_fallback_and_kafka_probe(tmp_path):
    disk_file = tmp_path / "gcp_ckpt.json"
    mock_os = MagicMock()
    mock_os.indices.exists.side_effect = Exception("403 Forbidden")
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=disk_file)
    repo._local_project_cache["example-gcp-project-001"] = {
        "project_id": "example-gcp-project-001",
        "last_event_timestamp": "2026-12-05T05:28:36.974697Z",
        "last_poll_at": "2026-12-05T06:41:21.832554+00:00",
        "events_processed": 5,
    }
    repo._flush_to_disk()

    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001")
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        collector = GCPLoggingCollectorService(checkpoint_repo=repo)
        stats = collector.get_stats()

    assert stats["last_event_timestamp"] == "2026-12-05T05:28:36.974697Z"
    assert stats["last_successful_poll_time"] == "2026-12-05T06:41:21.832554+00:00"
    assert stats["last_successful_publish_time"] is None
    assert stats["checkpoint_storage"]["mode"] == "disk_fallback"
    assert stats["checkpoint_storage"]["disk_fallback_active"] is True

    # Active Kafka connectivity probe
    kp = KafkaProducerService.__new__(KafkaProducerService)
    kp.producer = MagicMock()
    kp.producer.list_topics.return_value = SimpleNamespace(brokers={1: object()})
    assert kp.is_connected() is True
    kp.producer.list_topics.side_effect = RuntimeError("Broker transport failure")
    assert kp.is_connected() is False


# ----------------------------------------------------------------------
# 3. GCP IAM SetIAMPolicy Context-Aware Accuracy (Positive & Negative)
# ----------------------------------------------------------------------


def test_gcp_iam_rules_distinguish_routine_self_delegation_removal_and_escalation():
    # A. Pre-existing roles/owner in request.policy.bindings, but bindingDeltas ONLY ADDs roles/viewer!
    routine_delta_ev = gcp_normalizer.normalize({
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "iam-routine-delta",
        "timestamp": "2026-12-05T05:28:00Z",
        "protoPayload": {
            "serviceName": "cloudresourcemanager.googleapis.com",
            "methodName": "SetIamPolicy",
            "resourceName": "projects/example-gcp-project-001",
            "authenticationInfo": {"principalEmail": "admin@example.com"},
            "request": {
                "policy": {
                    "bindings": [
                        {"role": "roles/owner", "members": ["user:admin@example.com"]},
                        {"role": "roles/viewer", "members": ["user:intern@example.com"]},
                    ]
                }
            },
            "serviceData": {
                "policyDelta": {
                    "bindingDeltas": [
                        {"action": "ADD", "role": "roles/viewer", "member": "user:intern@example.com"}
                    ]
                }
            },
        },
    })
    alerts_routine = gcp_rules.check([], routine_delta_ev)
    assert [a["alert_type"] for a in alerts_routine] == ["GCP_IAM_POLICY_CHANGED"]
    assert alerts_routine[0]["severity"] == "MEDIUM"

    # B. REMOVE-only bindingDelta must NEVER trigger privilege escalation
    remove_only_ev = gcp_normalizer.normalize({
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "iam-remove",
        "timestamp": "2026-12-05T05:29:00Z",
        "protoPayload": {
            "serviceName": "cloudresourcemanager.googleapis.com",
            "methodName": "SetIamPolicy",
            "resourceName": "projects/example-gcp-project-001",
            "authenticationInfo": {"principalEmail": "admin@example.com"},
            "serviceData": {
                "policyDelta": {
                    "bindingDeltas": [
                        {"action": "REMOVE", "role": "roles/owner", "member": "user:old@example.com"}
                    ]
                }
            },
        },
    })
    alerts_remove = gcp_rules.check([], remove_only_ev)
    assert [a["alert_type"] for a in alerts_remove] == ["GCP_IAM_POLICY_CHANGED"]
    assert alerts_remove[0]["severity"] == "LOW"

    # C. SetIamPolicy without policy/binding context -> LOW GCP_IAM_POLICY_CHANGED (insufficient context)
    empty_ctx_ev = gcp_normalizer.normalize({
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "iam-empty-ctx",
        "timestamp": "2026-12-05T05:29:30Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "authenticationInfo": {"principalEmail": "admin@example.com"},
        },
    })
    alerts_empty = gcp_rules.check([], empty_ctx_ev)
    assert [a["alert_type"] for a in alerts_empty] == ["GCP_IAM_POLICY_CHANGED"]
    assert alerts_empty[0]["severity"] == "LOW"

    # D. Self-assigned serviceAccountTokenCreator on service account (real setup pattern) -> MEDIUM GCP_SENSITIVE_ROLE_ASSIGNMENT
    self_sa_ev = gcp_normalizer.normalize({
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "ypj2rlec3y89",
        "timestamp": "2026-12-05T05:28:36Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "resourceName": "projects/-/serviceAccounts/100438367556901593489",
            "authenticationInfo": {"principalEmail": "owner@example.com"},
            "serviceData": {
                "policyDelta": {
                    "bindingDeltas": [
                        {"action": "ADD", "role": "roles/iam.serviceAccountTokenCreator", "member": "user:owner@example.com"}
                    ]
                }
            },
        },
    })
    alerts_self_sa = gcp_rules.check([], self_sa_ev)
    assert [a["alert_type"] for a in alerts_self_sa] == ["GCP_SENSITIVE_ROLE_ASSIGNMENT"]
    assert alerts_self_sa[0]["severity"] == "MEDIUM"

    # E. Granting serviceAccountTokenCreator to ANOTHER user or granting roles/owner -> HIGH/CRITICAL GCP_IAM_PRIVILEGE_ESCALATION
    cross_sa_ev = gcp_normalizer.normalize({
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "iam-cross-esc",
        "timestamp": "2026-12-05T05:30:00Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "resourceName": "projects/-/serviceAccounts/100438367556901593489",
            "authenticationInfo": {"principalEmail": "attacker@example.com"},
            "serviceData": {
                "policyDelta": {
                    "bindingDeltas": [
                        {"action": "ADD", "role": "roles/iam.serviceAccountTokenCreator", "member": "user:external@attacker.net"}
                    ]
                }
            },
        },
    })
    alerts_cross = gcp_rules.check([], cross_sa_ev)
    assert [a["alert_type"] for a in alerts_cross] == ["GCP_IAM_PRIVILEGE_ESCALATION"]
    assert alerts_cross[0]["severity"] == "HIGH"
