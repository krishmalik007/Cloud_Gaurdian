import json
import threading
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.kafka.consumer import KafkaConsumerService
from app.normalizer.aws import aws_normalizer
from app.normalizer.gcp import gcp_normalizer
from app.pipeline.incident_pipeline import IncidentPipeline
from app.services.dashboard_service import dashboard_service
from app.storage.event_repository import EventRepository
from app.storage.incident_repository import IncidentRepository


# ----------------------------------------------------------------------
# Phase 1: AWS Service Analytics & Propagation Regression Tests
# ----------------------------------------------------------------------


def test_aws_normalizer_populates_service_name_without_fabrication():
    raw_event = {
        "eventID": "aws-svc-1",
        "eventName": "AssumeRole",
        "eventSource": "sts.amazonaws.com",
        "eventTime": "2026-12-05T08:00:00Z",
        "awsRegion": "ap-south-1",
        "sourceIPAddress": "198.51.100.10",
        "userIdentity": {"type": "IAMUser", "userName": "alice"},
    }
    norm = aws_normalizer.normalize(raw_event)
    assert norm["provider"] == "AWS"
    assert norm["service_name"] == "sts.amazonaws.com"
    assert norm["event_name"] == "AssumeRole"

    eb_event = {
        "event_id": "aws-svc-2",
        "event_name": "GetBucketAcl",
        "raw_log": {"detail": {"eventSource": "s3.amazonaws.com"}},
        "event_time": "2026-12-05T08:01:00Z",
        "region": "us-east-1",
    }
    norm_eb = aws_normalizer.normalize(eb_event)
    assert norm_eb["service_name"] == "s3.amazonaws.com"

    missing_svc = {
        "eventID": "aws-svc-3",
        "eventName": "UnknownOp",
        "eventTime": "2026-12-05T08:02:00Z",
        "awsRegion": "us-east-1",
    }
    norm_missing = aws_normalizer.normalize(missing_svc)
    assert norm_missing["service_name"] is None


def test_pipeline_and_repositories_propagate_aws_service_name():
    pipeline = IncidentPipeline()

    # Non-incident informational AWS event
    info_norm = aws_normalizer.normalize(
        {
            "eventID": "aws-info-1",
            "eventName": "ListBuckets",
            "eventSource": "s3.amazonaws.com",
            "eventTime": "2026-12-05T08:05:00Z",
            "awsRegion": "ap-south-1",
            "sourceIPAddress": "s3.amazonaws.com",
            "readOnly": True,
            "userIdentity": {"type": "AWSService", "invokedBy": "s3.amazonaws.com"},
        }
    )
    info_result = pipeline.process_event(info_norm)
    assert info_result["is_incident"] is False
    assert info_result["service_name"] == "s3.amazonaws.com"
    assert info_result["event_summary"]["service_name"] == "s3.amazonaws.com"

    # High-risk incident AWS event
    inc_norm = aws_normalizer.normalize(
        {
            "eventID": "aws-inc-1",
            "eventName": "CreateAccessKey",
            "eventSource": "iam.amazonaws.com",
            "eventTime": "2026-12-05T08:06:00Z",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.55",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
        }
    )
    inc_result = pipeline.process_event(inc_norm)
    assert inc_result["service_name"] == "iam.amazonaws.com"
    assert inc_result["event_summary"]["service_name"] == "iam.amazonaws.com"

    # Defensive propagation on legacy docs saved directly to repositories
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    evt_repo = EventRepository(opensearch_client=mock_os)
    inc_repo = IncidentRepository(opensearch_client=mock_os)

    saved_evt = evt_repo.save_event(
        {
            "event_id": "legacy-aws-save-1",
            "provider": "AWS",
            "event_name": "DescribeInstances",
            "raw_log": {"eventSource": "ec2.amazonaws.com"},
        }
    )
    assert saved_evt["service_name"] == "ec2.amazonaws.com"

    saved_inc = inc_repo.save_incident(
        {
            "incident_id": "INC-LEGACY-1",
            "provider": "AWS",
            "raw_log": {"eventSource": "iam.amazonaws.com"},
        }
    )
    assert saved_inc["service_name"] == "iam.amazonaws.com"


def test_event_repository_service_stats_disjoint_aws_legacy_and_no_double_counting():
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    repo = EventRepository(opensearch_client=mock_os)

    def _fake_search(index, body):
        query_json = json.dumps(body)
        # Verify disjoint OpenSearch query shapes
        aggs = body.get("aggs", {})
        assert "services" in aggs
        assert "services_legacy_aws" in aggs
        must_not = aggs["services_legacy_aws"]["filter"]["bool"]["must_not"]
        assert {"exists": {"field": "service_name.keyword"}} in must_not

        if '"AWS"' in query_json:
            return {
                "hits": {"total": {"value": 15}},
                "aggregations": {
                    "providers": {"buckets": [{"key": "AWS", "doc_count": 15}]},
                    "categories": {"buckets": []},
                    "is_incident": {"buckets": []},
                    "risk_levels": {"buckets": []},
                    "services": {
                        "buckets": [
                            {"key": "sts.amazonaws.com", "doc_count": 2},
                        ]
                    },
                    "services_legacy_aws": {
                        "services": {
                            "buckets": [
                                {"key": "sts.amazonaws.com", "doc_count": 3},
                                {"key": "s3.amazonaws.com", "doc_count": 10},
                            ]
                        }
                    },
                    "projects": {"buckets": []},
                },
            }
        if '"GCP"' in query_json:
            return {
                "hits": {"total": {"value": 5}},
                "aggregations": {
                    "providers": {"buckets": [{"key": "GCP", "doc_count": 5}]},
                    "categories": {"buckets": []},
                    "is_incident": {"buckets": []},
                    "risk_levels": {"buckets": []},
                    "services": {
                        "buckets": [
                            {"key": "serviceusage.googleapis.com", "doc_count": 4},
                            {"key": "iam.googleapis.com", "doc_count": 1},
                        ]
                    },
                    "services_legacy_aws": {"services": {"buckets": []}},
                    "projects": {"buckets": []},
                },
            }
        # Combined All Clouds
        return {
            "hits": {"total": {"value": 20}},
            "aggregations": {
                "providers": {"buckets": [{"key": "AWS", "doc_count": 15}, {"key": "GCP", "doc_count": 5}]},
                "categories": {"buckets": []},
                "is_incident": {"buckets": []},
                "risk_levels": {"buckets": []},
                "services": {
                    "buckets": [
                        {"key": "serviceusage.googleapis.com", "doc_count": 4},
                        {"key": "sts.amazonaws.com", "doc_count": 2},
                        {"key": "iam.googleapis.com", "doc_count": 1},
                    ]
                },
                "services_legacy_aws": {
                    "services": {
                        "buckets": [
                            {"key": "sts.amazonaws.com", "doc_count": 3},
                            {"key": "s3.amazonaws.com", "doc_count": 10},
                        ]
                    }
                },
                "projects": {"buckets": []},
            },
        }

    mock_os.search.side_effect = _fake_search

    aws_stats = repo.get_event_stats(provider="AWS")
    assert aws_stats["services"] == [
        {"service": "s3.amazonaws.com", "count": 10},
        {"service": "sts.amazonaws.com", "count": 5},
    ]

    gcp_stats = repo.get_event_stats(provider="GCP")
    assert gcp_stats["services"] == [
        {"service": "serviceusage.googleapis.com", "count": 4},
        {"service": "iam.googleapis.com", "count": 1},
    ]

    with patch("app.services.dashboard_service.event_repository", repo):
        all_svcs = dashboard_service.get_service_stats(provider=None)
    assert all_svcs == [
        {"service": "s3.amazonaws.com", "count": 10},
        {"service": "sts.amazonaws.com", "count": 5},
        {"service": "serviceusage.googleapis.com", "count": 4},
        {"service": "iam.googleapis.com", "count": 1},
    ]


def test_event_repository_service_stats_local_fallback_no_fabrication():
    mock_os = MagicMock()
    mock_os.indices.exists.return_value = True
    mock_os.index.return_value = {"result": "created"}
    repo = EventRepository(opensearch_client=mock_os)

    # New AWS event with both service_name and raw_log.eventSource (counted ONCE)
    repo.save_event(
        {
            "event_id": "new-aws-1",
            "provider": "AWS",
            "service_name": "sts.amazonaws.com",
            "raw_log": {"eventSource": "sts.amazonaws.com"},
        }
    )
    # Historical AWS event with ONLY raw_log.eventSource
    repo.save_event(
        {
            "event_id": "old-aws-1",
            "provider": "AWS",
            "raw_log": {"eventSource": "s3.amazonaws.com"},
        }
    )
    # Record with missing service info (must not fabricate a service name)
    with repo._lock:
        repo._local_cache["no-svc-1"] = {"event_id": "no-svc-1", "provider": "AWS", "raw_log": {}}
        repo._local_cache["gcp-1"] = {"event_id": "gcp-1", "provider": "GCP", "service_name": "iam.googleapis.com"}

    mock_os.search.side_effect = ConnectionError("OpenSearch temporarily offline")
    aws_fallback = repo.get_event_stats(provider="AWS")
    assert aws_fallback["services"] == [
        {"service": "s3.amazonaws.com", "count": 1},
        {"service": "sts.amazonaws.com", "count": 1},
    ]
    all_fallback = repo.get_event_stats(provider=None)
    assert all_fallback["services"] == [
        {"service": "iam.googleapis.com", "count": 1},
        {"service": "s3.amazonaws.com", "count": 1},
        {"service": "sts.amazonaws.com", "count": 1},
    ]


# ----------------------------------------------------------------------
# Phase 2: Windows Kafka Consumer Lifecycle Stabilization Tests
# ----------------------------------------------------------------------


def test_kafka_consumer_orderly_start_stop_single_close():
    fake_consumer = MagicMock()
    poll_started = threading.Event()

    def _poll(timeout=1.0):
        poll_started.set()
        time.sleep(0.01)
        return None

    fake_consumer.poll.side_effect = _poll

    with patch("app.kafka.consumer.Consumer", return_value=fake_consumer):
        svc = KafkaConsumerService(retry_backoff_seconds=0.0)
        svc.start()
        assert poll_started.wait(timeout=2.0)
        svc.stop(join_timeout=2.0)
        # Idempotent repeated stop() must not call close() a second time
        svc.stop(join_timeout=2.0)

    fake_consumer.subscribe.assert_called_once()
    fake_consumer.close.assert_called_once()
    assert svc.consumer is None
    assert svc._thread is None


def test_kafka_consumer_concurrent_stop_never_double_closes():
    fake_consumer = MagicMock()
    close_calls = []
    close_lock = threading.Lock()

    def _slow_close():
        with close_lock:
            close_calls.append(threading.current_thread().name)
        time.sleep(0.05)

    fake_consumer.close.side_effect = _slow_close
    fake_consumer.poll.return_value = None

    with patch("app.kafka.consumer.Consumer", return_value=fake_consumer):
        svc = KafkaConsumerService(retry_backoff_seconds=0.0)
        svc.start()
        time.sleep(0.03)

        threads = [threading.Thread(target=svc.stop, kwargs={"join_timeout": 2.0}) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=3.0)

    assert len(close_calls) == 1


def test_kafka_consumer_stalled_poll_avoids_concurrent_close():
    release_poll = threading.Event()
    poll_entered = threading.Event()
    fake_consumer = MagicMock()

    def _blocking_poll(timeout=1.0):
        poll_entered.set()
        release_poll.wait(timeout=3.0)
        return None

    fake_consumer.poll.side_effect = _blocking_poll

    with patch("app.kafka.consumer.Consumer", return_value=fake_consumer):
        svc = KafkaConsumerService(retry_backoff_seconds=0.0)
        svc.start()
        assert poll_entered.wait(timeout=2.0)

        # Short join timeout expires while consume_logs is blocked inside poll()
        svc.stop(join_timeout=0.05)
        assert fake_consumer.close.call_count == 0

        # Once poll returns, the owning thread exits and closes once in finally
        release_poll.set()
        svc._thread.join(timeout=2.0)
        assert fake_consumer.close.call_count == 1


def test_kafka_consumer_startup_failure_closes_handle_safely():
    fake_consumer = MagicMock()
    fake_consumer.subscribe.side_effect = RuntimeError("Broker metadata unreachable")

    with patch("app.kafka.consumer.Consumer", return_value=fake_consumer):
        svc = KafkaConsumerService(retry_backoff_seconds=0.0)
        svc.start()

    assert svc._thread is None
    assert svc.consumer is None
    fake_consumer.close.assert_called_once()
