from typing import Optional
from app.logger import logger
from app.storage.incident_repository import incident_repository
from app.storage.event_repository import event_repository


class DashboardService:
    """
    Dashboard Analytics Service
    """

    def get_summary(self, provider: Optional[str] = None):
        logger.info(f"Fetching dashboard summary (provider={provider}).")
        return incident_repository.get_dashboard_summary(provider=provider)

    def get_provider_stats(self):
        logger.info("Fetching provider statistics.")
        return incident_repository.get_provider_stats()

    def get_risk_distribution(self, provider: Optional[str] = None):
        logger.info(f"Fetching risk distribution (provider={provider}).")
        return incident_repository.get_risk_distribution(provider=provider)

    def get_recent_incidents(self, limit: int = 10, provider: Optional[str] = None):
        logger.info(f"Fetching {limit} recent incidents (provider={provider}).")
        return incident_repository.get_recent_incidents(limit=limit, provider=provider)

    def get_service_stats(self, provider: Optional[str] = None):
        logger.info(f"Fetching cloud service activity stats (provider={provider}).")
        stats = event_repository.get_event_stats(provider=provider)
        return stats.get("services", [])

    def get_threat_categories(self, provider: Optional[str] = None):
        logger.info(f"Fetching threat category stats (provider={provider}).")
        return incident_repository.get_threat_categories(provider=provider)

    def get_collector_health(self):
        """Return non-secret collector status and last ingestion metrics for AWS and GCP."""
        from app.config import get_settings
        from app.kafka.producer import kafka_producer
        from app.services.cloudtrail_s3_service import s3_ingestion_service
        from app.services.aws_sqs_consumer import sqs_consumer
        from app.services.gcp_logging_service import gcp_logging_collector
        from app.services.opensearch_service import opensearch_service

        cfg = get_settings()
        s3_stats = s3_ingestion_service.get_stats()
        gcp_stats = gcp_logging_collector.get_stats()

        sqs_enabled = bool(getattr(cfg, "AWS_SQS_ENABLED", True) and cfg.AWS_SQS_QUEUE_URL)
        sqs_alive = bool(sqs_consumer._thread is not None and sqs_consumer._thread.is_alive())
        s3_enabled = bool(s3_stats.get("enabled"))
        s3_alive = bool(s3_ingestion_service._thread is not None and s3_ingestion_service._thread.is_alive())
        kafka_connected = kafka_producer.is_connected(timeout=1.0)
        os_connected = bool(opensearch_service.ping())

        return {
            "infrastructure": {
                "kafka": "connected" if kafka_connected else "disconnected",
                "opensearch": "connected" if os_connected else "disconnected",
            },
            "aws": {
                "enabled": s3_enabled or sqs_enabled,
                "s3_enabled": s3_enabled,
                "s3_running": s3_alive,
                "sqs_enabled": sqs_enabled,
                "sqs_running": sqs_alive,
                "status": "HEALTHY" if (s3_alive or sqs_alive) else ("DISABLED" if not (s3_enabled or sqs_enabled) else "DISCONNECTED"),
                "last_successful_ingestion_time": s3_stats.get("last_successful_scan_time"),
                "records_published": s3_stats.get("total_records_published", 0),
                "failures": s3_stats.get("total_file_failures", 0) + s3_stats.get("total_kafka_failures", 0),
            },
            "gcp": {
                "enabled": bool(gcp_stats.get("enabled")),
                "project_id": gcp_stats.get("project_id") if gcp_stats.get("enabled") else None,
                "status": gcp_stats.get("status", "DISABLED"),
                "last_error": gcp_stats.get("last_error", ""),
                "last_successful_poll_time": gcp_stats.get("last_successful_poll_time"),
                "last_successful_publish_time": gcp_stats.get("last_successful_publish_time"),
                "last_successful_ingestion_time": gcp_stats.get("last_successful_poll_time"),
                "last_event_timestamp": gcp_stats.get("last_event_timestamp"),
                "checkpoint_storage": gcp_stats.get("checkpoint_storage", {"mode": "unknown"}),
                "events_published": gcp_stats.get("total_events_published", 0),
                "duplicates_skipped": gcp_stats.get("total_duplicates_skipped", 0),
                "api_errors": gcp_stats.get("total_api_errors", 0),
                "kafka_failures": gcp_stats.get("total_kafka_failures", 0),
                "categories": gcp_stats.get("categories", {}),
            },
        }

    def get_active_analysts_count(self):
        from app.storage.session_repository import session_repository
        logger.info("Fetching active analyst sessions count.")
        count = session_repository.count_active_analyst_users()
        return {"count": count}

dashboard_service = DashboardService()