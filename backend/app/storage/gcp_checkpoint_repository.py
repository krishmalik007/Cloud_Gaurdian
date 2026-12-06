"""
GCP Cloud Logging Checkpoint Repository
=======================================

Tracks incremental Cloud Logging polling checkpoints (last confirmed event timestamp)
and individual processed GCP event identities independently from AWS S3 checkpoints.

Primary Store: OpenSearch indices `cloudguardian_gcp_checkpoints` and
`cloudguardian_gcp_processed_events`.
Fallback / Resilience: Atomic local disk JSON cache + bounded in-memory LRU cache.
"""

from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
from typing import Any, Dict, Optional

from app.logger import logger
from app.storage.opensearch_client import client

DISK_CHECKPOINT_FILE = (
    Path(__file__).resolve().parent.parent.parent / "data" / "gcp_checkpoints.json"
)
MAX_MEMORY_EVENTS = 50000


def build_gcp_event_id(
    project_id: Optional[str],
    log_name: Optional[str],
    insert_id: Optional[str],
    timestamp: Optional[str],
) -> Optional[str]:
    """
    Build a deterministic, provider-scoped event identifier for a GCP audit log entry.
    Does not rely on insertId being globally unique across projects or log streams.
    Returns None if both insert_id and timestamp are missing so malformed/anonymous
    events are not falsely deduplicated.
    """
    proj = str(project_id or "").strip()
    lname = str(log_name or "").strip()
    iid = str(insert_id or "").strip()
    ts = str(timestamp or "").strip()

    if not iid and not ts:
        return None

    material = f"gcp|{proj}|{lname}|{iid}|{ts}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    return f"gcp-{digest}"


class GCPCheckpointRepository:
    """
    Independent persistent checkpoint repository for GCP Cloud Audit Log collection.
    """

    CHECKPOINT_INDEX = "cloudguardian_gcp_checkpoints"
    EVENT_INDEX = "cloudguardian_gcp_processed_events"

    def __init__(
        self,
        opensearch_client=None,
        disk_file: Optional[Path] = None,
        max_memory_events: int = MAX_MEMORY_EVENTS,
    ) -> None:
        self._opensearch_client = opensearch_client
        self._disk_file = disk_file or DISK_CHECKPOINT_FILE
        self._max_memory_events = max(100, int(max_memory_events))
        self._lock = threading.Lock()
        self._local_project_cache: Dict[str, Dict[str, Any]] = {}
        self._local_event_cache: OrderedDict[str, str] = OrderedDict()
        self._indices_initialized = False
        self._opensearch_healthy = False
        self._last_opensearch_error = ""
        self._load_from_disk()
        self._init_indices()

    def get_storage_status(self) -> Dict[str, Any]:
        """Return whether GCP checkpoints are persisting to OpenSearch or local disk fallback."""
        with self._lock:
            project_count = len(self._local_project_cache)
            event_count = len(self._local_event_cache)
        mode = "opensearch" if (self._indices_initialized and self._opensearch_healthy) else "disk_fallback"
        return {
            "mode": mode,
            "opensearch_available": bool(self._indices_initialized and self._opensearch_healthy),
            "disk_fallback_active": mode == "disk_fallback",
            "disk_cache_path": str(self._disk_file.name),
            "cached_projects": project_count,
            "cached_events": event_count,
            "last_error": self._last_opensearch_error,
        }

    @property
    def client(self):
        if self._opensearch_client is not None:
            return self._opensearch_client
        import app.storage.opensearch_client as os_mod
        return os_mod.client

    @client.setter
    def client(self, value) -> None:
        self._opensearch_client = value

    def _load_from_disk(self) -> None:
        try:
            if self._disk_file.exists():
                with open(self._disk_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                self._local_project_cache = dict(data.get("projects", {}))
                events = data.get("events", [])
                self._local_event_cache = OrderedDict()
                for eid in events[-self._max_memory_events :]:
                    self._local_event_cache[str(eid)] = ""
                logger.info(
                    f"Loaded {len(self._local_project_cache)} GCP project checkpoint(s) and "
                    f"{len(self._local_event_cache)} GCP event checkpoint(s) from disk cache."
                )
        except Exception as e:
            logger.warning(f"Could not load GCP checkpoints from disk: {e}")

    def _flush_to_disk(self) -> None:
        try:
            self._disk_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = self._disk_file.with_suffix(".tmp")
            payload = {
                "projects": self._local_project_cache,
                "events": list(self._local_event_cache.keys()),
            }
            with open(tmp_file, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            tmp_file.replace(self._disk_file)
        except Exception as e:
            logger.debug(f"Could not flush GCP checkpoints to disk: {e}")

    def _init_indices(self) -> None:
        try:
            if not self.client.indices.exists(index=self.CHECKPOINT_INDEX):
                checkpoint_mapping = {
                    "mappings": {
                        "properties": {
                            "project_id": {"type": "keyword"},
                            "last_event_timestamp": {"type": "date"},
                            "last_insert_id": {"type": "keyword"},
                            "last_poll_at": {"type": "date"},
                            "events_processed": {"type": "long"},
                            "status": {"type": "keyword"},
                            "error_message": {"type": "text"},
                        }
                    }
                }
                self.client.indices.create(
                    index=self.CHECKPOINT_INDEX,
                    body=checkpoint_mapping,
                )
                logger.info(f"Created OpenSearch index: {self.CHECKPOINT_INDEX}")

            if not self.client.indices.exists(index=self.EVENT_INDEX):
                event_mapping = {
                    "mappings": {
                        "properties": {
                            "event_id": {"type": "keyword"},
                            "project_id": {"type": "keyword"},
                            "insert_id": {"type": "keyword"},
                            "log_name": {"type": "keyword"},
                            "event_timestamp": {"type": "date"},
                            "processed_at": {"type": "date"},
                        }
                    }
                }
                self.client.indices.create(
                    index=self.EVENT_INDEX,
                    body=event_mapping,
                )
                logger.info(f"Created OpenSearch index: {self.EVENT_INDEX}")

            self._indices_initialized = True
            self._opensearch_healthy = True
            self._last_opensearch_error = ""
        except Exception as e:
            logger.warning(
                f"OpenSearch indices check/creation failed for GCP checkpoints: {e}. "
                "Operating with in-memory/disk resilient fallback."
            )
            self._indices_initialized = False
            self._opensearch_healthy = False
            self._last_opensearch_error = f"{type(e).__name__}: {e}"[:200]

    def _remember_event_in_memory(self, event_id: str) -> None:
        if event_id in self._local_event_cache:
            self._local_event_cache.move_to_end(event_id)
            return
        self._local_event_cache[event_id] = ""
        while len(self._local_event_cache) > self._max_memory_events:
            self._local_event_cache.popitem(last=False)

    def get_project_checkpoint(self, project_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve the last confirmed collection checkpoint for a GCP project."""
        if not project_id:
            return None

        with self._lock:
            cached = self._local_project_cache.get(project_id)
            if cached:
                return dict(cached)

        try:
            response = self.client.get(index=self.CHECKPOINT_INDEX, id=project_id)
            if isinstance(response, dict):
                source = response.get("_source")
                if isinstance(source, dict):
                    with self._lock:
                        self._local_project_cache[project_id] = dict(source)
                        self._flush_to_disk()
                    return dict(source)
        except Exception:
            pass

        return None

    def update_project_checkpoint(
        self,
        project_id: str,
        last_event_timestamp: Optional[str],
        last_insert_id: str = "",
        events_delta: int = 0,
        status: str = "HEALTHY",
        error_message: str = "",
    ) -> Dict[str, Any]:
        """
        Persist an updated project checkpoint ONLY after corresponding events
        have been confirmed delivered to Kafka.
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            prev = self._local_project_cache.get(project_id, {})
            prev_ts = prev.get("last_event_timestamp")
            effective_ts = last_event_timestamp or prev_ts
            if prev_ts and last_event_timestamp and str(prev_ts) > str(last_event_timestamp):
                effective_ts = prev_ts

            total_processed = int(prev.get("events_processed", 0)) + max(0, int(events_delta))
            doc = {
                "project_id": project_id,
                "last_event_timestamp": effective_ts,
                "last_insert_id": last_insert_id or prev.get("last_insert_id", ""),
                "last_poll_at": now_iso,
                "events_processed": total_processed,
                "status": status,
                "error_message": (error_message or "")[:500],
            }
            self._local_project_cache[project_id] = doc
            self._flush_to_disk()

        try:
            self.client.index(
                index=self.CHECKPOINT_INDEX,
                id=project_id,
                body=doc,
                refresh=True,
            )
            self._indices_initialized = True
            self._opensearch_healthy = True
            self._last_opensearch_error = ""
        except Exception as e:
            self._opensearch_healthy = False
            self._last_opensearch_error = f"{type(e).__name__}: {e}"[:200]
            logger.warning(f"Failed to persist GCP project checkpoint to OpenSearch (using disk fallback): {e}")

        return dict(doc)

    def is_event_processed(self, event_id: Optional[str]) -> bool:
        """Check if a deterministic GCP event ID has already been processed."""
        if not event_id:
            return False

        with self._lock:
            if event_id in self._local_event_cache:
                self._local_event_cache.move_to_end(event_id)
                return True

        try:
            response = self.client.get(index=self.EVENT_INDEX, id=event_id)
            if isinstance(response, dict) and response.get("found") is True:
                with self._lock:
                    self._remember_event_in_memory(event_id)
                    self._flush_to_disk()
                return True
        except Exception:
            pass

        return False

    def mark_event_processed(
        self,
        event_id: str,
        project_id: str = "",
        insert_id: str = "",
        log_name: str = "",
        event_timestamp: Optional[str] = None,
        flush_disk: bool = True,
    ) -> None:
        """Record a confirmed GCP event ID as processed."""
        if not event_id:
            return

        with self._lock:
            self._remember_event_in_memory(event_id)
            if flush_disk:
                self._flush_to_disk()

        try:
            doc = {
                "event_id": event_id,
                "project_id": project_id,
                "insert_id": insert_id,
                "log_name": log_name,
                "event_timestamp": event_timestamp,
                "processed_at": datetime.now(timezone.utc).isoformat(),
            }
            self.client.index(
                index=self.EVENT_INDEX,
                id=event_id,
                body=doc,
                refresh=False,
            )
            self._indices_initialized = True
            self._opensearch_healthy = True
            self._last_opensearch_error = ""
        except Exception as e:
            self._opensearch_healthy = False
            self._last_opensearch_error = f"{type(e).__name__}: {e}"[:200]
            logger.warning(f"Failed to persist GCP event checkpoint to OpenSearch (using disk fallback): {e}")

    def reconcile_to_opensearch(self, verify_event_exists_fn=None) -> Dict[str, Any]:
        """
        Idempotently reconcile local GCP checkpoint state (project watermark and
        processed event IDs) into OpenSearch checkpoint indices.

        - Preserves the newer timestamp when comparing local vs remote OpenSearch checkpoints.
        - Uses deterministic document IDs (`project_id` and `event_id`).
        - Optionally verifies each event ID against persisted OpenSearch `events` via `verify_event_exists_fn`.
        """
        if not self._indices_initialized:
            self._init_indices()
        if not self._indices_initialized:
            raise RuntimeError("OpenSearch GCP checkpoint indices are not accessible for reconciliation.")

        summary = {
            "projects_reconciled": 0,
            "events_reconciled": 0,
            "events_skipped_unverified": 0,
        }

        with self._lock:
            local_projects = {k: dict(v) for k, v in self._local_project_cache.items()}
            local_events = list(self._local_event_cache.keys())

        for project_id, local_doc in local_projects.items():
            remote_doc = None
            try:
                resp = self.client.get(index=self.CHECKPOINT_INDEX, id=project_id)
                if isinstance(resp, dict):
                    remote_doc = resp.get("_source")
            except Exception:
                remote_doc = None

            merged_doc = dict(local_doc)
            if isinstance(remote_doc, dict):
                remote_ts = remote_doc.get("last_event_timestamp")
                local_ts = local_doc.get("last_event_timestamp")
                if remote_ts and (not local_ts or str(remote_ts) > str(local_ts)):
                    merged_doc["last_event_timestamp"] = remote_ts
                    merged_doc["last_insert_id"] = remote_doc.get("last_insert_id") or merged_doc.get("last_insert_id", "")
                merged_doc["events_processed"] = max(
                    int(local_doc.get("events_processed", 0)),
                    int(remote_doc.get("events_processed", 0)),
                )

            self.client.index(
                index=self.CHECKPOINT_INDEX,
                id=project_id,
                body=merged_doc,
                refresh=True,
            )
            with self._lock:
                self._local_project_cache[project_id] = merged_doc
            summary["projects_reconciled"] += 1

        for event_id in local_events:
            if verify_event_exists_fn is not None and not verify_event_exists_fn(event_id):
                summary["events_skipped_unverified"] += 1
                continue
            doc = {
                "event_id": event_id,
                "project_id": next(iter(local_projects.keys()), ""),
                "insert_id": "",
                "log_name": "",
                "event_timestamp": None,
                "processed_at": datetime.now(timezone.utc).isoformat(),
            }
            self.client.index(
                index=self.EVENT_INDEX,
                id=event_id,
                body=doc,
                refresh=False,
            )
            summary["events_reconciled"] += 1

        self.client.indices.refresh(index=self.EVENT_INDEX)
        self._flush_to_disk()
        self._opensearch_healthy = True
        self._last_opensearch_error = ""
        return summary

    def flush_disk(self) -> None:
        """Explicitly flush in-memory state to disk atomically (used after batch processing)."""
        with self._lock:
            self._flush_to_disk()

    def clear_local_cache(self, remove_disk: bool = True) -> None:
        """Clear local in-memory caches and optionally persistent disk cache (for unit tests)."""
        with self._lock:
            self._local_project_cache.clear()
            self._local_event_cache.clear()
            if remove_disk and self._disk_file.exists():
                try:
                    self._disk_file.unlink()
                except Exception:
                    pass


gcp_checkpoint_repository = GCPCheckpointRepository()
