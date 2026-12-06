"""
Persistence Reliability, Error Classification, and Durable Quarantine
====================================================================

Distinguishes transient OpenSearch/network failures (retryable) from
permanent malformed-document failures (non-retryable, durably quarantined)
so Kafka offsets are never committed while required writes fail silently.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Dict, Optional

from opensearchpy import exceptions as os_exceptions

from app.logger import logger
from app.utils.redaction import redact_sensitive_data


QUARANTINE_FILE = (
    Path(__file__).resolve().parent.parent.parent / "data" / "quarantine" / "failed_events.jsonl"
)


class PersistenceError(RuntimeError):
    """Base exception for durable OpenSearch persistence failures."""


class TransientPersistenceError(PersistenceError):
    """Retryable OpenSearch / network / timeout / 429 / 5xx / RBAC failure."""


class PermanentPersistenceError(PersistenceError):
    """Non-retryable malformed document / schema rejection (e.g., HTTP 400)."""


def classify_opensearch_error(exc: Exception) -> PersistenceError:
    """
    Classify an OpenSearch/serialization failure into either
    PermanentPersistenceError or TransientPersistenceError.
    """
    if isinstance(exc, PersistenceError):
        return exc

    if isinstance(exc, (TypeError, ValueError)):
        return PermanentPersistenceError(f"Permanent serialization/value error: {exc}")

    # HTTP 400 RequestError (e.g. mapper_parsing_exception, illegal_argument_exception)
    if isinstance(exc, os_exceptions.RequestError):
        return PermanentPersistenceError(f"Permanent OpenSearch document rejection: {exc}")

    if isinstance(exc, os_exceptions.TransportError):
        status = getattr(exc, "status_code", None)
        if status == 400:
            return PermanentPersistenceError(f"Permanent OpenSearch 400 error: {exc}")
        return TransientPersistenceError(f"Transient OpenSearch transport error (status={status}): {exc}")

    return TransientPersistenceError(f"Transient OpenSearch persistence error: {type(exc).__name__}: {exc}")


class DurableQuarantineWriter:
    """
    Append-only fsync-backed local JSONL quarantine store for permanently
    rejected Kafka records (zero new external infrastructure required).
    """

    def __init__(self, quarantine_file: Optional[Path] = None) -> None:
        self._quarantine_file = quarantine_file or QUARANTINE_FILE
        self._lock = threading.Lock()

    @property
    def quarantine_file(self) -> Path:
        return self._quarantine_file

    def quarantine(
        self,
        raw_record: Any,
        error: Exception,
        topic: str = "",
        partition: int = -1,
        offset: int = -1,
        event_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Durably append a sanitized rejected record and fsync to disk."""
        sanitized = redact_sensitive_data(raw_record)
        entry = {
            "quarantined_at": datetime.now(timezone.utc).isoformat(),
            "topic": topic,
            "partition": partition,
            "offset": offset,
            "event_id": event_id,
            "error_type": type(error).__name__,
            "error_message": str(error)[:500],
            "record": sanitized,
        }
        line = json.dumps(entry, default=str) + "\n"

        with self._lock:
            self._quarantine_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self._quarantine_file, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())

        logger.error(
            f"Quarantined permanent failure record (event_id={event_id}, "
            f"topic={topic}, partition={partition}, offset={offset}) to {self._quarantine_file}"
        )
        return entry


quarantine_writer = DurableQuarantineWriter()
