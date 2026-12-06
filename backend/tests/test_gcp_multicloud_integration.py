"""
Mocked Multi-Cloud & End-to-End GCP Integration Tests
=====================================================

Covers:
1. End-to-end mocked pipeline:
   GCPLoggingCollectorService -> simulated Kafka queue -> KafkaConsumerService ->
   LogProcessor -> CorrelationEngine -> RiskEngine -> AlertEngine ->
   EventRepository & IncidentRepository (InMemoryOpenSearch),
   including duplicate delivery suppression and historical replay protection.
2. FastAPI multi-cloud endpoints & JWT auth enforcement:
   /events/search, /events/stats, /incidents/search, /dashboard/summary,
   /dashboard/risk-distribution, /dashboard/recent-incidents,
   /dashboard/service-stats, /dashboard/threat-categories,
   /dashboard/collectors, and /health/.
3. Operating mode isolation:
   - AWS-only mode (GCP disabled)
   - GCP-only mode (AWS SQS disabled)
   - Simultaneous AWS + GCP mode
   - Collector failure isolation (GCP failure does not stop AWS; AWS failure does not stop GCP).
"""

from datetime import datetime, timezone
import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.auth.jwt_handler import create_access_token
from app.config import Settings
from app.kafka.consumer import KafkaConsumerService
from app.main import app
from app.services.aws_sqs_consumer import AWSSQSConsumer
from app.services.gcp_logging_service import GCPLoggingCollectorService
from app.services.log_processor import LogProcessor
from app.storage.event_repository import EventRepository
from app.storage.gcp_checkpoint_repository import GCPCheckpointRepository
from app.storage.incident_repository import IncidentRepository
from app.storage.opensearch_client import client as global_os_client
from conftest import InMemoryOpenSearch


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


def _analyst_headers():
    token = create_access_token(
        {
            "sub": "user-analyst-1",
            "user_id": "user-analyst-1",
            "username": "soc_analyst",
            "role": "ANALYST",
        }
    )
    return {"Authorization": f"Bearer {token}"}


# ----------------------------------------------------------------------
# 1. End-to-End Mocked GCP Pipeline & Replay Protection
# ----------------------------------------------------------------------


def test_end_to_end_mocked_gcp_pipeline_and_duplicate_suppression(tmp_path):
    InMemoryOpenSearch.reset_store()
    os_client = InMemoryOpenSearch()
    event_repo = EventRepository(opensearch_client=os_client)
    incident_repo = IncidentRepository(opensearch_client=os_client)
    ckpt_repo = GCPCheckpointRepository(opensearch_client=os_client, disk_file=tmp_path / "gcp_ckpt.json")

    # Simulated Cloud Logging entries:
    # 1) Routine CreateProject (should be stored as event ONLY, zero incidents)
    # 2) Privileged SetIamPolicy granting roles/owner (stored as event AND generates CRITICAL incident)
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    entries = [
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "e2e-gcp-1",
            "severity": "NOTICE",
            "timestamp": now_iso,
            "resource": {"type": "project", "labels": {"project_id": "example-gcp-project-001", "location": "global"}},
            "protoPayload": {
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "CreateProject",
                "resourceName": "projects/example-gcp-project-001",
                "authenticationInfo": {"principalEmail": "owner@example.com"},
                "requestMetadata": {"callerIp": "198.51.100.20"},
            },
        },
        {
            "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": "e2e-gcp-2",
            "severity": "NOTICE",
            "timestamp": now_iso,
            "resource": {"type": "project", "labels": {"project_id": "example-gcp-project-001", "location": "global"}},
            "protoPayload": {
                "serviceName": "cloudresourcemanager.googleapis.com",
                "methodName": "SetIamPolicy",
                "resourceName": "projects/example-gcp-project-001",
                "authenticationInfo": {"principalEmail": "attacker@example.com"},
                "requestMetadata": {"callerIp": "203.0.113.88"},
                "request": {
                    "policy": {
                        "bindings": [{"role": "roles/owner", "members": ["user:attacker@example.com"]}]
                    }
                },
            },
        },
    ]

    mock_logging_client = MagicMock()
    mock_logging_client.list_entries.return_value = entries

    kafka_messages = []

    class _FakeKafkaProducer:
        def produce(self, topic, value, callback):
            kafka_messages.append((topic, value))
            callback(None, MagicMock())

        def flush(self, timeout=10):
            return 0

    collector = GCPLoggingCollectorService(
        checkpoint_repo=ckpt_repo,
        logging_client=mock_logging_client,
        kafka_producer_service=SimpleNamespace(producer=_FakeKafkaProducer()),
    )
    cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001")

    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        poll_res = collector.poll_once()

    assert poll_res["status"] == "OK"
    assert poll_res["events_published"] == 2
    assert len(kafka_messages) == 2

    # Consume messages via KafkaConsumerService.consume_logs loop with mocked Consumer
    raw_msgs = []
    for offset, (topic, payload) in enumerate(kafka_messages):
        m = MagicMock()
        m.error.return_value = None
        m.topic.return_value = topic
        m.partition.return_value = 0
        m.offset.return_value = offset
        m.value.return_value = payload.encode("utf-8") if isinstance(payload, str) else payload
        raw_msgs.append(m)

    processor = LogProcessor()
    consumer_svc = KafkaConsumerService()

    def _poll_seq(timeout=1.0):
        if raw_msgs:
            return raw_msgs.pop(0)
        consumer_svc._stop_event.set()
        return None

    fake_consumer = MagicMock()
    fake_consumer.poll.side_effect = _poll_seq
    consumer_svc.consumer = fake_consumer

    with patch("app.services.log_processor.event_repository", event_repo), \
         patch("app.services.log_processor.incident_repository", incident_repo), \
         patch("app.kafka.consumer.log_processor", processor):
        consumer_svc.consume_logs()

    assert fake_consumer.commit.call_count == 2

    # Verify EventRepository stored BOTH events under provider="GCP"
    events_res = event_repo.search_events(provider="GCP", project_id="example-gcp-project-001", page=1, size=20)
    assert events_res["total"] == 2
    event_names = {e["event_name"] for e in events_res["events"]}
    assert event_names == {"CreateProject", "SetIamPolicy"}

    # Verify IncidentRepository stored ONLY the privileged SetIamPolicy incident
    incidents_res = incident_repo.search_incidents(provider="GCP", project_id="example-gcp-project-001", page=1, size=20)
    assert incidents_res["total"] == 1
    inc = incidents_res["incidents"][0]
    assert inc["provider"] == "GCP"
    assert inc["project_id"] == "example-gcp-project-001"
    assert inc["risk_level"] == "CRITICAL"

    # Re-polling the same Cloud Logging entries must skip both via GCPCheckpointRepository
    with patch("app.services.gcp_logging_service.get_settings", return_value=cfg):
        poll_res_2 = collector.poll_once()
    assert poll_res_2["duplicates_skipped"] == 2
    assert poll_res_2["events_published"] == 0

    # Replaying historical SetIamPolicy message through LogProcessor must NOT create a second incident
    with patch("app.services.log_processor.event_repository", event_repo), \
         patch("app.services.log_processor.incident_repository", incident_repo):
        processor.process_log(json.loads(kafka_messages[1][1]))
    assert incident_repo.search_incidents(provider="GCP")["total"] == 1


# ----------------------------------------------------------------------
# 2. FastAPI Multi-Cloud API & Security Verification
# ----------------------------------------------------------------------


def test_fastapi_multicloud_filtering_auth_and_non_secret_health(tmp_path):
    InMemoryOpenSearch.reset_store()
    os_client = InMemoryOpenSearch()
    event_repo = EventRepository(opensearch_client=os_client)
    incident_repo = IncidentRepository(opensearch_client=os_client)

    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    # Seed AWS and GCP events & incidents in InMemoryOpenSearch
    event_repo.save_event(
        {
            "event_id": "aws-evt-1",
            "provider": "AWS",
            "event_name": "AttachUserPolicy",
            "service_name": "iam.amazonaws.com",
            "username": "aws_actor",
            "risk_level": "HIGH",
            "timestamp": now_iso,
        }
    )
    event_repo.save_event(
        {
            "event_id": "gcp-evt-1",
            "provider": "GCP",
            "project_id": "example-gcp-project-001",
            "event_name": "SetIamPolicy",
            "service_name": "cloudresourcemanager.googleapis.com",
            "username": "gcp_actor@example.com",
            "risk_level": "CRITICAL",
            "timestamp": now_iso,
        }
    )

    incident_repo.save_incident(
        {
            "incident_id": "INC-AWS-1",
            "provider": "AWS",
            "event_name": "AttachUserPolicy",
            "service_name": "iam.amazonaws.com",
            "username": "aws_actor",
            "status": "OPEN",
            "risk_score": 85,
            "risk_level": "HIGH",
            "created_at": now_iso,
            "alerts": [{"alert_type": "PRIVILEGE_ESCALATION"}],
        }
    )
    incident_repo.save_incident(
        {
            "incident_id": "INC-GCP-1",
            "provider": "GCP",
            "project_id": "example-gcp-project-001",
            "event_name": "SetIamPolicy",
            "service_name": "cloudresourcemanager.googleapis.com",
            "username": "gcp_actor@example.com",
            "status": "OPEN",
            "risk_score": 95,
            "risk_level": "CRITICAL",
            "created_at": now_iso,
            "alerts": [{"alert_type": "GCP_IAM_PRIVILEGE_ESCALATION"}],
        }
    )

    client = TestClient(app)
    headers = _analyst_headers()

    # Protected endpoints must reject unauthenticated requests
    assert client.get("/dashboard/collectors").status_code == 401
    assert client.get("/dashboard/service-stats").status_code == 401
    assert client.get("/dashboard/threat-categories").status_code == 401
    assert client.get("/events/search").status_code == 401
    assert client.get("/incidents/search").status_code == 401

    fake_gcp_collector = MagicMock()
    fake_gcp_collector.get_stats.return_value = {
        "enabled": True,
        "project_id": "example-gcp-project-001",
        "status": "HEALTHY",
        "last_error": "",
        "last_successful_poll_time": now_iso,
        "last_event_timestamp": now_iso,
        "total_events_published": 1,
        "total_duplicates_skipped": 0,
        "total_api_errors": 0,
        "total_kafka_failures": 0,
        "categories": {"admin_activity": True, "system_event": True, "policy_denied": True, "data_access": False},
    }
    fake_sqs = MagicMock()
    fake_sqs._thread = None
    fake_s3 = MagicMock()
    fake_s3._thread = None
    fake_s3.get_stats.return_value = {"enabled": False, "last_successful_scan_time": None, "total_records_published": 0, "total_file_failures": 0, "total_kafka_failures": 0}
    test_cfg = _make_settings(GCP_ENABLED=True, GCP_PROJECT_ID="example-gcp-project-001", AWS_SQS_ENABLED=True, AWS_SQS_QUEUE_URL="https://sqs.ap-south-1.amazonaws.com/123/q")

    with patch("app.auth.dependencies.repository.get_user_by_id", return_value={"enabled": True, "role": "ANALYST"}), \
         patch("app.services.event_service.event_repository", event_repo), \
         patch("app.services.incident_service.incident_repository", incident_repo), \
         patch("app.services.dashboard_service.incident_repository", incident_repo), \
         patch("app.services.dashboard_service.event_repository", event_repo), \
         patch("app.services.gcp_logging_service.gcp_logging_collector", fake_gcp_collector), \
         patch("app.services.aws_sqs_consumer.sqs_consumer", fake_sqs), \
         patch("app.services.cloudtrail_s3_service.s3_ingestion_service", fake_s3), \
         patch("app.routes.health.gcp_logging_collector", fake_gcp_collector), \
         patch("app.routes.health.settings", test_cfg), \
         patch("app.config.get_settings", return_value=test_cfg):

        # Events filtered by provider=GCP and project_id
        ev_gcp = client.get("/events/search?provider=GCP&project_id=example-gcp-project-001", headers=headers)
        assert ev_gcp.status_code == 200
        assert ev_gcp.json()["total"] == 1
        assert ev_gcp.json()["events"][0]["provider"] == "GCP"

        ev_stats = client.get("/events/stats?provider=GCP", headers=headers)
        assert ev_stats.status_code == 200
        assert ev_stats.json()["total_events"] == 1

        # Incidents filtered by provider=GCP vs provider=AWS
        inc_gcp = client.get("/incidents/search?provider=GCP", headers=headers)
        assert inc_gcp.status_code == 200
        assert inc_gcp.json()["total"] == 1
        assert inc_gcp.json()["incidents"][0]["incident_id"] == "INC-GCP-1"

        inc_aws = client.get("/incidents/search?provider=AWS", headers=headers)
        assert inc_aws.status_code == 200
        assert inc_aws.json()["total"] == 1
        assert inc_aws.json()["incidents"][0]["incident_id"] == "INC-AWS-1"

        # Dashboard summary, risk distribution, recent incidents, service stats, threat categories
        dash_gcp = client.get("/dashboard/summary?provider=GCP", headers=headers)
        assert dash_gcp.status_code == 200
        assert dash_gcp.json()["total_incidents"] == 1

        risk_gcp = client.get("/dashboard/risk-distribution?provider=GCP", headers=headers)
        assert risk_gcp.status_code == 200
        assert risk_gcp.json() == [{"risk_level": "CRITICAL", "count": 1}]

        recent_gcp = client.get("/dashboard/recent-incidents?provider=GCP", headers=headers)
        assert recent_gcp.status_code == 200
        assert len(recent_gcp.json()) == 1

        svc_stats = client.get("/dashboard/service-stats?provider=GCP", headers=headers)
        assert svc_stats.status_code == 200
        svc_body = svc_stats.json()
        svc_list = svc_body if isinstance(svc_body, list) else svc_body.get("services", [])
        assert any(item.get("service") == "cloudresourcemanager.googleapis.com" and item.get("count") == 1 for item in svc_list)

        threat_cats = client.get("/dashboard/threat-categories?provider=GCP", headers=headers)
        assert threat_cats.status_code == 200
        tc_body = threat_cats.json()
        tc_list = tc_body if isinstance(tc_body, list) else tc_body.get("categories", [])
        assert len(tc_list) >= 1

        collectors = client.get("/dashboard/collectors", headers=headers)
        assert collectors.status_code == 200
        col_json = collectors.json()
        assert col_json["gcp"]["status"] == "HEALTHY"
        assert col_json["aws"]["sqs_enabled"] is True

        # Public health check returns non-secret collector summary
        health = client.get("/health/")
        assert health.status_code == 200
        health_json = health.json()
        assert "collectors" in health_json
        assert health_json["collectors"]["gcp_status"] == "HEALTHY"
        assert "JWT_SECRET_KEY" not in json.dumps(health_json)
        assert "AWS_SECRET_ACCESS_KEY" not in json.dumps(health_json)


# ----------------------------------------------------------------------
# 3. Independent Multi-Cloud Operating Modes & Failure Isolation
# ----------------------------------------------------------------------


def test_independent_operating_modes_and_failure_isolation(tmp_path):
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    ckpt_repo = GCPCheckpointRepository(opensearch_client=mock_os, disk_file=tmp_path / "gcp_iso.json")

    # Mode 1: AWS-only (GCP_ENABLED=False, AWS_SQS_ENABLED=True)
    aws_only_cfg = _make_settings(GCP_ENABLED=False, AWS_SQS_ENABLED=True)
    gcp_disabled = GCPLoggingCollectorService(checkpoint_repo=ckpt_repo)
    with patch("app.services.gcp_logging_service.get_settings", return_value=aws_only_cfg):
        gcp_disabled.start()
        assert gcp_disabled.get_stats()["status"] == "DISABLED"

    # Mode 2: GCP-only (GCP_ENABLED=True, AWS_SQS_ENABLED=False)
    gcp_only_cfg = _make_settings(
        GCP_ENABLED=True,
        GCP_PROJECT_ID="example-gcp-project-001",
        AWS_SQS_ENABLED=False,
        AWS_SQS_QUEUE_URL="https://sqs.us-east-1.amazonaws.com/123456789012/queue",
        AWS_ACCESS_KEY_ID="AKIAEXAMPLE",
        AWS_SECRET_ACCESS_KEY="SECRET",
    )
    with patch("app.services.aws_sqs_consumer.settings", gcp_only_cfg):
        sqs_disabled = AWSSQSConsumer()
        assert sqs_disabled._configured is False
        sqs_disabled.start()
        assert sqs_disabled._thread is None

    # Mode 3: Simultaneous AWS + GCP -> failure in GCP never breaks AWS
    both_cfg = _make_settings(
        GCP_ENABLED=True,
        GCP_PROJECT_ID="example-gcp-project-001",
        AWS_SQS_ENABLED=True,
        AWS_SQS_QUEUE_URL="https://sqs.us-east-1.amazonaws.com/123456789012/queue",
        AWS_ACCESS_KEY_ID="AKIAEXAMPLE",
        AWS_SECRET_ACCESS_KEY="SECRET",
    )
    gcp_failing = GCPLoggingCollectorService(checkpoint_repo=ckpt_repo)
    with patch("app.services.gcp_logging_service.get_settings", return_value=both_cfg), \
         patch("app.services.gcp_logging_service.google.auth.default", side_effect=RuntimeError("ADC unavailable")):
        gcp_failing.start()
    assert gcp_failing.get_stats()["status"] == "ERROR"

    with patch("app.services.aws_sqs_consumer.settings", both_cfg):
        sqs_healthy = AWSSQSConsumer()
        assert sqs_healthy._configured is True


# ----------------------------------------------------------------------
# 4. Stage 2 Live-Discovered Defect Regression Tests
# ----------------------------------------------------------------------


def test_alert_engine_formats_datetime_event_summary_timestamp_as_iso8601():
    from app.alerts.alert_engine import AlertEngine

    engine = AlertEngine()
    dt = datetime(2026, 12, 5, 5, 28, 36, 974697, tzinfo=timezone.utc)
    ev = {
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "event_id": "gcp-547f41c5f8def05feba7305f62483193",
        "event_name": "google.iam.admin.v1.SetIAMPolicy",
        "service_name": "iam.googleapis.com",
        "username": "actor@example.com",
        "timestamp": dt,
        "event_time": "2026-12-05T05:28:36.974697Z",
    }
    inc = engine.generate_incident(ev, {"score": 70, "level": "HIGH", "alerts": [{"alert_type": "GCP_IAM_PRIVILEGE_ESCALATION"}]})
    summary_ts = inc["event_summary"]["timestamp"]
    # OpenSearch `date` strict_date_optional_time requires 'T' separator, never space from str(datetime)
    assert summary_ts == "2026-12-05T05:28:36.974697+00:00"
    assert " " not in summary_ts


def test_incident_pipeline_preserves_ingestion_timestamp_on_incident_and_non_incident():
    from app.pipeline.incident_pipeline import IncidentPipeline

    pipeline = IncidentPipeline()

    # Non-incident routine CreateProject
    routine = {
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "reg-1",
        "timestamp": "2026-12-05T05:23:35Z",
        "ingestion_timestamp": "2026-12-05T06:41:21Z",
        "protoPayload": {
            "serviceName": "cloudresourcemanager.googleapis.com",
            "methodName": "CreateProject",
            "authenticationInfo": {"principalEmail": "owner@example.com"},
        },
    }
    res_routine = pipeline.process_event(routine)
    assert res_routine["is_incident"] is False
    assert res_routine["event_time"] == "2026-12-05T05:23:35Z"
    assert res_routine["ingestion_timestamp"] == "2026-12-05T06:41:21Z"

    # Security incident SetIAMPolicy
    priv = {
        "provider": "GCP",
        "project_id": "example-gcp-project-001",
        "logName": "projects/example-gcp-project-001/logs/cloudaudit.googleapis.com%2Factivity",
        "insertId": "reg-2",
        "timestamp": "2026-12-05T05:28:36Z",
        "ingestion_timestamp": "2026-12-05T06:41:22Z",
        "protoPayload": {
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.SetIAMPolicy",
            "authenticationInfo": {"principalEmail": "actor@example.com"},
            "request": {"policy": {"bindings": [{"role": "roles/owner", "members": ["user:actor@example.com"]}]}},
        },
    }
    res_inc = pipeline.process_event(priv)
    assert res_inc["is_incident"] is True
    assert res_inc["event_time"] == "2026-12-05T05:28:36Z"
    assert res_inc["ingestion_timestamp"] == "2026-12-05T06:41:22Z"
    assert " " not in res_inc["event_summary"]["timestamp"]


def test_incident_repository_put_mapping_skips_legacy_conflicts_and_searches_project_id_compat():
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.search.return_value = {
        "hits": {
            "total": {"value": 1},
            "hits": [{"_source": {"incident_id": "INC-GCP-COMPAT", "provider": "GCP", "project_id": "example-gcp-project-001"}}],
        }
    }

    repo = IncidentRepository(opensearch_client=mock_os)
    mock_os.indices.put_mapping.assert_called_once()
    put_props = mock_os.indices.put_mapping.call_args.kwargs["body"]["properties"]
    assert "project_id" in put_props
    assert "service_name" in put_props
    assert "log_category" in put_props
    # Legacy text+keyword fields must NOT be redeclared on existing indices
    assert "region" not in put_props
    assert "source_ip" not in put_props
    assert "event_name" not in put_props

    res = repo.search_incidents(provider="GCP", project_id="example-gcp-project-001")
    assert res["total"] == 1
    search_must = mock_os.search.call_args.kwargs["body"]["query"]["bool"]["must"]
    assert {
        "bool": {
            "should": [
                {"term": {"project_id.keyword": "example-gcp-project-001"}},
                {"term": {"project_id": "example-gcp-project-001"}},
            ],
            "minimum_should_match": 1,
        }
    } in search_must


def test_event_repository_raises_and_logs_error_when_opensearch_index_fails(caplog):
    import logging
    from opensearchpy.exceptions import RequestError
    from app.storage.persistence_reliability import PermanentPersistenceError

    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.index.side_effect = RequestError(400, "mapper_parsing_exception", {"error": "failed to parse date"})

    repo = EventRepository(opensearch_client=mock_os)
    with caplog.at_level(logging.ERROR, logger="CloudGuardian"):
        with pytest.raises(PermanentPersistenceError):
            repo.save_event({"event_id": "evt-fail-1", "provider": "GCP", "event_name": "SetIAMPolicy"})

    assert "evt-fail-1" not in repo._local_cache
    assert any(
        rec.levelno == logging.ERROR and "Failed to index event evt-fail-1 to OpenSearch" in rec.getMessage()
        for rec in caplog.records
    )
