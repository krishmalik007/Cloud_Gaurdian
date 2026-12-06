import time
from typing import Callable, Optional

from app.logger import logger

from app.pipeline.incident_pipeline import incident_pipeline
from app.storage.incident_repository import incident_repository
from app.storage.event_repository import event_repository
from app.storage.persistence_reliability import (
    PermanentPersistenceError,
    TransientPersistenceError,
)
from app.services.websocket_manager import ws_manager


class LogProcessor:
    """
    Cloud Guardian Log Processing Service

    Flow:
    Raw Log
        ↓
    Incident Pipeline (Normalize, Threat Intel, Correlation, Risk Scoring, Incident Classification)
        ↓
    Event Repository (ALWAYS durably store & index event in OpenSearch `events` index with bounded retries)
        ↓
    Is Security Incident?
       ├── NO  → Return non-incident event record (no incident saved, no WS broadcast)
       └── YES → Deduplicate & Durably Save in `incidents` repository → Broadcast WS notification
    """

    def __init__(
        self,
        max_persistence_retries: int = 3,
        base_backoff_seconds: float = 0.5,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        self._max_persistence_retries = max(0, int(max_persistence_retries))
        self._base_backoff_seconds = max(0.0, float(base_backoff_seconds))
        self._sleep_fn = sleep_fn or time.sleep

    def _save_with_retry(self, op_fn: Callable[[], dict], op_label: str) -> dict:
        """
        Execute an idempotent OpenSearch persistence operation with bounded
        exponential backoff for transient failures. Never swallows failures so
        Kafka offset commit is suppressed unless persistence succeeds.
        """
        for attempt in range(self._max_persistence_retries + 1):
            try:
                return op_fn()
            except PermanentPersistenceError:
                raise
            except TransientPersistenceError as err:
                if attempt >= self._max_persistence_retries:
                    logger.error(
                        f"{op_label} failed after {self._max_persistence_retries + 1} attempts: {err}"
                    )
                    raise
                delay = self._base_backoff_seconds * (2 ** attempt)
                logger.warning(
                    f"Transient failure during {op_label} (attempt {attempt + 1}/"
                    f"{self._max_persistence_retries + 1}), retrying in {delay:.2f}s: {err}"
                )
                if delay > 0:
                    self._sleep_fn(delay)

    def process_log(self, raw_log: dict) -> dict:

        logger.info("=" * 60)
        logger.info("Starting Log Processing Service")

        # 1. Process raw log through the pipeline
        output = incident_pipeline.process_event(raw_log)

        # 2. ALWAYS durably index the event in OpenSearch `events` repository first.
        # Running this before incident dedup also guarantees recovery of a missing event
        # when a prior partial attempt saved the incident before event persistence failed.
        self._save_with_retry(
            lambda: event_repository.save_event(output),
            f"event_repository.save_event({output.get('event_id')})",
        )
        logger.info(f"Event {output.get('event_id')} indexed in events repository.")

        # 3. Check if this event warrants a security incident
        is_incident = output.get("is_incident")
        # Backwards compatibility: if is_incident is None but incident_id exists, treat as incident
        if is_incident is None:
            is_incident = bool(output.get("incident_id"))

        if not is_incident:
            logger.info(
                f"Event {output.get('event_id')} recorded as {output.get('status', 'INFORMATIONAL')}. "
                "No security incident generated or broadcasted."
            )
            logger.info("Log Processing Completed")
            logger.info("=" * 60)
            return output

        # 4. For true security incidents: deduplicate at incident persistence boundary
        incident = output
        incident_id = incident.get("incident_id")

        existing = incident_repository.get_incident(incident_id)
        if existing:
            logger.info(
                f"Incident {incident_id} already exists in repository. "
                "Skipping duplicate persistence and notification."
            )
            return existing

        # 5. Durably save incident in OpenSearch
        try:
            self._save_with_retry(
                lambda: incident_repository.save_incident(incident),
                f"incident_repository.save_incident({incident_id})",
            )
            logger.info(
                f"Incident {incident['incident_id']} stored successfully."
            )
        except Exception as e:
            logger.error(f"Failed to save incident {incident.get('incident_id')}: {e}")
            raise e

        # Extract event name and title for notifications
        proto_payload = raw_log.get("protoPayload") if isinstance(raw_log.get("protoPayload"), dict) else {}
        event_name = (
            incident.get("event_summary", {}).get("event_name")
            or incident.get("event_name")
            or raw_log.get("eventName")
            or raw_log.get("event_name")
            or proto_payload.get("methodName")
            or "CloudEvent"
        )
        title = incident.get("title") or f"{event_name} Activity"

        # Construct a dashboard-safe payload, strictly excluding raw logs and credentials
        safe_incident_data = {
            "incident_id": incident.get("incident_id"),
            "title": title,
            "event_name": event_name,
            "status": incident.get("status"),
            "priority": incident.get("priority"),
            "risk_score": incident.get("risk_score"),
            "risk_level": incident.get("risk_level"),
            "username": incident.get("username"),
            "provider": incident.get("provider"),
            "project_id": incident.get("project_id"),
            "service_name": incident.get("service_name"),
            "resource": incident.get("resource"),
            "created_at": incident.get("created_at"),
            "threat_score": incident.get("threat_score"),
            "threat_level": incident.get("threat_level"),
            "threat_tags": incident.get("threat_tags", [])
        }

        # Safely broadcast to WebSockets; failure here MUST NOT affect the pipeline
        try:
            ws_manager.broadcast_sync({
                "type": "incident_created",
                "timestamp": incident.get("created_at"),
                "data": safe_incident_data
            })
        except Exception as e:
            logger.error(f"WebSocket broadcast failed: {e}")

        logger.info("Log Processing Completed")
        logger.info("=" * 60)

        return incident


log_processor = LogProcessor()