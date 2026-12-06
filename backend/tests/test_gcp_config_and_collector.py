"""
Unit Tests for GCP Configuration, Checkpoint Repository, and Cloud Logging Collector
=====================================================================================

Covers:
1. Configuration validation (GCP disabled by default, project ID required when enabled,
   at least one category required, Data Access opt-in, AWS_SQS_ENABLED toggle).
2. Independent GCPCheckpointRepository (deterministic build_gcp_event_id, duplicate
   tracking, LRU bounding, atomic disk persistence & restart recovery in tmp_path).
3. GCPLoggingCollectorService:
   - ADC auth error handling (DefaultCredentialsError) without crashing or leaking secrets.
   - Cloud Logging PermissionDenied, Unauthenticated, quota (ResourceExhausted / 429),
     and ServiceUnavailable bounded exponential backoff + jitter retries, plus timeouts.
   - Multi-page iteration (`iterator.pages`).
   - Audit log filter construction (Admin Activity, System Event, Policy Denied, optional Data Access).
   - SDK OrderedDict direct `entry.payload` extraction, `to_api_repr()` extraction,
     and malformed entry handling.
   - Kafka delivery callback failure, missing callback / flush timeout, partial batch
     failure advancing checkpoint ONLY up to last contiguous confirmed event, and retry recovery.
"""

from collections import OrderedDict
from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from google.api_core import exceptions as gcp_api_exceptions
from google.auth import exceptions as gcp_auth_exceptions
from pydantic import ValidationError
import pytest

from app.config import Settings
from app.services.gcp_logging_service import GCPLoggingCollectorService
from app.storage.gcp_checkpoint_repository import (
    GCPCheckpointRepository,
    build_gcp_event_id,
)


def _base_env_kwargs():
    return {
        "_env_file": None,
        "KAFKA_BOOTSTRAP_SERVERS": "localhost:9092",
        "KAFKA_TOPIC": "cloud_logs",
        "OPENSEARCH_HOST": "localhost",
        "OPENSEARCH_USERNAME": "admin",
        "OPENSEARCH_PASSWORD": "TestPassword123!",
        "JWT_SECRET_KEY": "x" * 40,
    }


def _make_settings(**overrides):
    kwargs = _base_env_kwargs()
    kwargs.update(overrides)
    return Settings(**kwargs)


# ----------------------------------------------------------------------
# 1. Configuration Validation
# ----------------------------------------------------------------------


def test_gcp_disabled_by_default_allows_missing_project_and_preserves_aws_sqs():
    cfg = _make_settings()
    assert cfg.GCP_ENABLED is False
    assert cfg.GCP_COLLECT_DATA_ACCESS is False
    assert cfg.AWS_SQS_ENABLED is True
    assert cfg.GCP_PROJECT_ID is None


def test_gcp_enabled_requires_valid_project_id_and_category():
    with pytest.raises(ValidationError):
        _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID=None)

    with pytest.raises(ValidationError):
        _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="   ")

    with pytest.raises(ValidationError):
        _make_settings(
            GCP_ENABLED=True,
            GCP_PROJECT_ID="example-gcp-project-001",
            GCP_COLLECT_ADMIN_ACTIVITY=False,
            GCP_COLLECT_SYSTEM_EVENT=False,
            GCP_COLLECT_POLICY_DENIED=False,
            GCP_COLLECT_DATA_ACCESS=False,
        )

    valid = _make_settings(
        GCP_ENABLED=True,
        GCP_PROJECT_ID="  example-gcp-project-001  ",
        AWS_SQS_ENABLED=False,
    )
    assert valid.GCP_PROJECT_ID == "example-gcp-project-001"
    assert valid.AWS_SQS_ENABLED is False
    assert valid.GCP_COLLECT_DATA_ACCESS is False


# ----------------------------------------------------------------------
# 2. Independent GCP Checkpoint Repository
# ----------------------------------------------------------------------


def test_build_gcp_event_id_deterministic_and_provider_scoped():
    id_a = build_gcp_event_id(
        "proj-1",
        "projects/proj-1/logs/cloudaudit.googleapis.com%2Factivity",
        "ins-1",
        "2026-12-01T10:00:00Z",
    )
    id_b = build_gcp_event_id(
        "proj-1",
        "projects/proj-1/logs/cloudaudit.googleapis.com%2Factivity",
        "ins-1",
        "2026-12-01T10:00:00Z",
    )
    id_other_project = build_gcp_event_id(
        "proj-2",
        "projects/proj-2/logs/cloudaudit.googleapis.com%2Factivity",
        "ins-1",
        "2026-12-01T10:00:00Z",
    )

    assert id_a is not None
    assert id_a.startswith("gcp-")
    assert id_a == id_b
    assert id_a != id_other_project
    # Missing both insert_id and timestamp must not yield a fake shared ID
    assert build_gcp_event_id("proj-1", "log", "", "") is None


def test_gcp_checkpoint_repository_persists_atomically_and_recovers(tmp_path):
    disk_path = tmp_path / "gcp_checkpoints.json"
    mock_os_1 = MagicMock()
    mock_os_1.indices.exists.return_value = True
    mock_os_1.get.side_effect = Exception("Not in ES")

    repo1 = GCPCheckpointRepository(opensearch_client=mock_os_1, disk_file=disk_path, max_memory_events=100)
    repo1.update_project_checkpoint(
        project_id="example-gcp-project-001",
        last_event_timestamp="2026-12-01T10:05:00Z",
        last_insert_id="ins-5",
        events_delta=5,
        status="HEALTHY",
    )
    repo1.mark_event_processed(
        event_id="gcp-abc123",
        project_id="example-gcp-project-001",
        insert_id="ins-5",
        log_name="cloudaudit.googleapis.com/activity",
        event_timestamp="2026-12-01T10:05:00Z",
        flush_disk=True,
    )

    # Monotonicity: an older timestamp must not rewind the stored checkpoint
    repo1.update_project_checkpoint(
        project_id="example-gcp-project-001",
        last_event_timestamp="2026-12-01T09:00:00Z",
        last_insert_id="ins-older",
        events_delta=1,
        status="HEALTHY",
    )

    assert disk_path.exists()
    raw = json.loads(disk_path.read_text(encoding="utf-8"))
    assert raw["projects"]["example-gcp-project-001"]["last_event_timestamp"] == "2026-12-01T10:05:00Z"

    # Restart simulation with fresh repository instance against empty OpenSearch
    mock_os_2 = MagicMock()
    mock_os_2.indices.exists.return_value = True
    mock_os_2.get.side_effect = Exception("Not in ES")
    repo2 = GCPCheckpointRepository(opensearch_client=mock_os_2, disk_file=disk_path, max_memory_events=100)

    ckpt = repo2.get_project_checkpoint("example-gcp-project-001")
    assert ckpt is not None
    assert ckpt["last_event_timestamp"] == "2026-12-01T10:05:00Z"
    assert ckpt["events_processed"] == 6
    assert repo2.is_event_processed("gcp-abc123") is True
    assert repo2.is_event_processed("gcp-never-seen") is False


# ----------------------------------------------------------------------
# 3. Collector Filter, SDK Entry Extraction & Auth/Retry Behavior
# ----------------------------------------------------------------------


def test_build_audit_filter_defaults_vs_data_access_opt_in():
    start = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    default_filter = GCPLoggingCollectorService.build_audit_filter(
        project_id="example-gcp-project-001",
        start_time=start,
        collect_admin_activity=True,
        collect_system_event=True,
        collect_policy_denied=True,
        collect_data_access=False,
    )
    assert "cloudaudit.googleapis.com%2Factivity" in default_filter
    assert "cloudaudit.googleapis.com%2Fsystem_event" in default_filter
    assert "cloudaudit.googleapis.com%2Fpolicy" in default_filter
    assert "cloudaudit.googleapis.com%2Fdata_access" not in default_filter
    assert 'timestamp >= "2026-12-01T10:00:00Z"' in default_filter

    with_data_access = GCPLoggingCollectorService.build_audit_filter(
        project_id="example-gcp-project-001",
        start_time=start,
        collect_data_access=True,
    )
    assert "cloudaudit.googleapis.com%2Fdata_access" in with_data_access

    with pytest.raises(ValueError):
        GCPLoggingCollectorService.build_audit_filter(
            project_id="example-gcp-project-001",
            start_time=start,
            collect_admin_activity=False,
            collect_system_event=False,
            collect_policy_denied=False,
            collect_data_access=False,
        )


def test_extract_entry_dict_handles_sdk_ordered_dict_to_api_repr_and_malformed():
    # Case A: Python SDK entry where `entry.payload` is an OrderedDict without protoPayload nesting
    sdk_entry = SimpleNamespace(
        log_name="projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        insert_id="sdk-ins-1",
        severity="NOTICE",
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc),
        receive_timestamp=datetime(2026, 12, 1, 12, 0, 1, tzinfo=timezone.utc),
        resource=SimpleNamespace(type="project", labels={"project_id": "example-gcp-project-001"}),
        payload=OrderedDict(
            [
                ("serviceName", "cloudresourcemanager.googleapis.com"),
                ("methodName", "CreateProject"),
                ("authenticationInfo", OrderedDict([("principalEmail", "admin@example.com")])),
            ]
        ),
    )
    extracted_a = GCPLoggingCollectorService._extract_entry_dict(sdk_entry, "example-gcp-project-001")
    assert extracted_a["provider"] == "GCP"
    assert extracted_a["project_id"] == "example-gcp-project-001"
    assert extracted_a["protoPayload"]["methodName"] == "CreateProject"
    assert extracted_a["protoPayload"]["authenticationInfo"]["principalEmail"] == "admin@example.com"
    assert extracted_a["timestamp"] == "2026-12-01T12:00:00Z"

    # Case B: entry with to_api_repr() returning canonical protoPayload dict
    api_entry = MagicMock()
    api_entry.to_api_repr.return_value = {
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "api-ins-2",
        "timestamp": "2026-12-01T12:01:00Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
        },
    }
    extracted_b = GCPLoggingCollectorService._extract_entry_dict(api_entry, "example-gcp-project-001")
    assert extracted_b["insertId"] == "api-ins-2"
    assert extracted_b["protoPayload"]["methodName"] == "google.iam.admin.v1.CreateServiceAccountKey"

    # Case C: malformed object with missing payload does not crash extraction
    malformed = SimpleNamespace(payload="not-a-mapping")
    extracted_c = GCPLoggingCollectorService._extract_entry_dict(malformed, "example-gcp-project-001")
    assert extracted_c["provider"] == "GCP"
    assert isinstance(extracted_c["protoPayload"], dict)


def test_collector_handles_adc_auth_error_without_exposing_secrets(tmp_path):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp.json")
    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001")

    collector = GCPLoggingCollectorService(checkpoint_repo=repo, kafka_producer_service=MagicMock())
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg), \
         patch("app.services.gcp_logging_service.google.auth.default", side_effect=gcp_auth_exceptions.DefaultCredentialsError("secret_token_should_not_leak")):
        res = collector.poll_once()

    assert res["status"] == "AUTH_ERROR"
    stats = collector.get_stats()
    assert stats["status"] == "AUTH_ERROR"
    assert "secret_token_should_not_leak" not in stats["last_error"]
    assert "impersonate-service-account" in stats["last_error"]


@pytest.mark.parametrize(
    "exc,expected_status",
    [
        (gcp_api_exceptions.PermissionDenied("denied"), "PERMISSION_DENIED"),
        (gcp_api_exceptions.Unauthenticated("expired token"), "AUTH_ERROR"),
    ],
)
def test_collector_handles_non_retryable_api_errors(tmp_path, exc, expected_status):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp.json")
    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001", GCP_MAX_RETRIES=3)

    mock_client = MagicMock()
    mock_client.list_entries.side_effect = exc

    collector = GCPLoggingCollectorService(
        checkpoint_repo=repo,
        logging_client=mock_client,
        kafka_producer_service=MagicMock(),
    )
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        res = collector.poll_once()

    assert res["status"] == expected_status
    assert mock_client.list_entries.call_count == 1  # non-retryable


def test_collector_retries_transient_quota_and_503_with_backoff_and_paginates(tmp_path):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.get.side_effect = Exception("none")
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp.json")
    cfg = _make_settings(
        GCP_ENABLED=True,
        GCP_PROJECT_ID="example-gcp-project-001",
        GCP_MAX_RETRIES=3,
        GCP_RETRY_BACKOFF_SECONDS=1.0,
    )

    page1 = [
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "p1",
            "timestamp": "2026-12-01T12:00:00Z",
            "protoPayload": {"serviceName": "iam.googleapis.com", "methodName": "SetIamPolicy"},
        }
    ]
    page2 = [
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "p2",
            "timestamp": "2026-12-01T12:01:00Z",
            "protoPayload": {"serviceName": "storage.googleapis.com", "methodName": "storage.buckets.create"},
        }
    ]
    paged_iter = SimpleNamespace(pages=[page1, page2])

    mock_client = MagicMock()
    mock_client.list_entries.side_effect = [
        gcp_api_exceptions.ResourceExhausted("429 quota exceeded"),
        gcp_api_exceptions.ServiceUnavailable("503 unavailable"),
        paged_iter,
    ]

    sleep_delays = []
    fake_kafka = MagicMock()

    def _produce_ok(topic, value, callback):
        callback(None, MagicMock())

    fake_kafka.produce.side_effect = _produce_ok
    fake_kafka.flush.return_value = 0

    collector = GCPLoggingCollectorService(
        checkpoint_repo=repo,
        logging_client=mock_client,
        kafka_producer_service=SimpleNamespace(producer=fake_kafka),
        sleep_fn=sleep_delays.append,
    )
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        res = collector.poll_once()

    assert res["status"] == "OK"
    assert res["events_fetched"] == 2
    assert res["events_published"] == 2
    assert res["checkpoint_advanced_to"] == "2026-12-01T12:01:00Z"
    assert len(sleep_delays) == 2
    assert sleep_delays[0] >= 1.0
    assert sleep_delays[1] >= 2.0

    # Exhausting retries yields QUOTA_EXCEEDED / TRANSIENT_ERROR cleanly
    mock_client_exhausted = MagicMock()
    mock_client_exhausted.list_entries.side_effect = TimeoutError("socket timed out")
    collector2 = GCPLoggingCollectorService(
        checkpoint_repo=repo,
        logging_client=mock_client_exhausted,
        kafka_producer_service=SimpleNamespace(producer=fake_kafka),
        sleep_fn=lambda _d: None,
    )
    cfg_small = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001", GCP_MAX_RETRIES=2)
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg_small):
        res2 = collector2.poll_once()
    assert res2["status"] == "DISCONNECTED"
    assert mock_client_exhausted.list_entries.call_count == 3


# ----------------------------------------------------------------------
# 4. Kafka Reliable Delivery & Partial Failure Checkpoint Semantics
# ----------------------------------------------------------------------


def test_kafka_partial_failure_advances_checkpoint_only_to_last_contiguous_confirmed_and_recovers(tmp_path):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.get.side_effect = Exception("none")
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp.json")
    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001")

    entries = [
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "evt-1",
            "timestamp": "2026-12-01T12:00:00Z",
            "protoPayload": {"methodName": "Method1"},
        },
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "evt-2",
            "timestamp": "2026-12-01T12:01:00Z",
            "protoPayload": {"methodName": "Method2"},
        },
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "evt-3",
            "timestamp": "2026-12-01T12:02:00Z",
            "protoPayload": {"methodName": "Method3"},
        },
    ]

    mock_client = MagicMock()
    mock_client.list_entries.return_value = entries

    # Poll 1: evt-1 confirmed, evt-2 callback error, evt-3 confirmed (out-of-order/non-contiguous!)
    fake_kafka_1 = MagicMock()
    call_idx = {"n": 0}

    def _produce_partial(topic, value, callback):
        idx = call_idx["n"]
        call_idx["n"] += 1
        if idx == 1:
            callback("BrokerTimeout", None)
        else:
            callback(None, MagicMock())

    fake_kafka_1.produce.side_effect = _produce_partial
    fake_kafka_1.flush.return_value = 0

    collector = GCPLoggingCollectorService(
        checkpoint_repo=repo,
        logging_client=mock_client,
        kafka_producer_service=SimpleNamespace(producer=fake_kafka_1),
    )

    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        res1 = collector.poll_once()

    assert res1["status"] == "KAFKA_FAILURE"
    assert res1["events_published"] == 2
    assert res1["kafka_failures"] == 1
    # Checkpoint MUST advance only to evt-1, NOT evt-3!
    assert res1["checkpoint_advanced_to"] == "2026-12-01T12:00:00Z"
    ckpt = repo.get_project_checkpoint("example-gcp-project-001")
    assert ckpt["last_event_timestamp"] == "2026-12-01T12:00:00Z"

    # Poll 2: Cloud Logging returns evt-1, evt-2, evt-3 again (due to checkpoint/overlap)
    # evt-1 and evt-3 were already confirmed & marked processed, so only evt-2 is published now!
    fake_kafka_2 = MagicMock()
    fake_kafka_2.produce.side_effect = lambda topic, value, callback: callback(None, MagicMock())
    fake_kafka_2.flush.return_value = 0
    collector._kafka_producer = SimpleNamespace(producer=fake_kafka_2)

    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        res2 = collector.poll_once()

    assert res2["status"] == "OK"
    assert res2["duplicates_skipped"] == 2
    assert res2["events_published"] == 1
    assert res2["checkpoint_advanced_to"] == "2026-12-01T12:01:00Z"


def test_kafka_missing_callback_on_flush_timeout_does_not_advance_checkpoint(tmp_path):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.get.side_effect = Exception("none")
    repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp.json")
    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001")

    mock_client = MagicMock()
    mock_client.list_entries.return_value = [
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "evt-unconfirmed",
            "timestamp": "2026-12-01T12:05:00Z",
            "protoPayload": {"methodName": "SetIamPolicy"},
        }
    ]

    fake_kafka = MagicMock()
    # Callback is never invoked before flush() times out returning remaining=1
    fake_kafka.produce.return_value = None
    fake_kafka.flush.return_value = 1

    collector = GCPLoggingCollectorService(
        checkpoint_repo=repo,
        logging_client=mock_client,
        kafka_producer_service=SimpleNamespace(producer=fake_kafka),
    )

    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        res = collector.poll_once()

    assert res["status"] == "KAFKA_FAILURE"
    assert res["events_published"] == 0
    assert res["kafka_failures"] == 1
    assert res["checkpoint_advanced_to"] is None
    assert repo.get_project_checkpoint("example-gcp-project-001") is None
