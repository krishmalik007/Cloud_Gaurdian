"""
GCP Cloud Audit Log Collector Service
=====================================

Periodically polls the Google Cloud Logging API (`google.cloud.logging_v2`)
using Application Default Credentials (ADC, including service account
impersonation), extracts Cloud Audit Log entries, attaches provider &
ingestion metadata, and publishes them reliably into the existing Kafka topic
(`settings.KAFKA_TOPIC`).

Key Design Properties:
- Independent lifecycle: Disabled by default (`GCP_ENABLED=False`). Failures
  in GCP collection never affect AWS S3/SQS collectors.
- Least-privilege ADC: Uses `google.auth.default()` without service account
  JSON key files or hardcoded local credential paths.
- Audit log categories: Admin Activity, System Event, Policy Denied, and
  optional Data Access (disabled by default via `GCP_COLLECT_DATA_ACCESS=False`).
- SDK-safe extraction: Supports `entry.to_api_repr()`, `OrderedDict` / mapping
  `entry.payload` (direct `methodName` without extra `protoPayload` nesting),
  and malformed entries without crashing.
- Reliable at-least-once Kafka delivery: Confirms per-message delivery callbacks
  in addition to `flush()`. Checkpoints advance ONLY for confirmed contiguous
  delivered batches.
- Bounded retries: Exponential backoff with jitter for quota (`429`), transient
  network, and `503` errors; clear non-secret error reporting for auth/permission
  failures.
"""

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
import json
import random
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import google.auth
from google.api_core import exceptions as gcp_api_exceptions
from google.auth import exceptions as gcp_auth_exceptions
from google.cloud import logging_v2

from app.config import get_settings
from app.kafka.producer import kafka_producer
from app.logger import logger
from app.storage.gcp_checkpoint_repository import (
    GCPCheckpointRepository,
    build_gcp_event_id,
    gcp_checkpoint_repository,
)
from app.utils.redaction import redact_sensitive_data

settings = get_settings()

GCP_LOGGING_READ_SCOPE = "https://www.googleapis.com/auth/logging.read"


def _to_plain_data(obj: Any) -> Any:
    """Recursively convert OrderedDict / protobuf MapComposite / Repeated to plain Python JSON types."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo is not None else obj.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(obj, Mapping):
        return {str(k): _to_plain_data(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain_data(item) for item in obj]
    return str(obj)


def _format_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except Exception:
            return None
    return None


class GCPLoggingCollectorService:
    """
    Background GCP Cloud Audit Log collector integrated into FastAPI lifespan.
    """

    def __init__(
        self,
        checkpoint_repo: Optional[GCPCheckpointRepository] = None,
        logging_client: Any = None,
        kafka_producer_service: Any = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
    ) -> None:
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._logging_client = logging_client
        self._checkpoint_repo = checkpoint_repo or gcp_checkpoint_repository
        self._kafka_producer = kafka_producer_service or kafka_producer
        self._sleep_fn = sleep_fn

        self._stats_lock = threading.Lock()
        self._status: str = "DISABLED" if not settings.GCP_ENABLED else "STARTING"
        self._last_error: str = ""
        self._last_successful_poll_time: Optional[str] = None
        self._last_successful_publish_time: Optional[str] = None
        self._last_event_timestamp: Optional[str] = None
        self._total_polls_completed: int = 0
        self._total_events_fetched: int = 0
        self._total_events_published: int = 0
        self._total_duplicates_skipped: int = 0
        self._total_kafka_failures: int = 0
        self._total_api_errors: int = 0
        self._restore_persisted_checkpoint_state()

    def _restore_persisted_checkpoint_state(self, project_id: Optional[str] = None) -> None:
        """Restore watermark timestamps from persistent checkpoint storage on init/start."""
        cfg = get_settings()
        target_proj = (project_id or cfg.GCP_PROJECT_ID or "").strip()
        if not target_proj:
            return
        try:
            ckpt = self._checkpoint_repo.get_project_checkpoint(target_proj)
            if isinstance(ckpt, dict):
                with self._stats_lock:
                    if ckpt.get("last_event_timestamp") and not self._last_event_timestamp:
                        self._last_event_timestamp = ckpt["last_event_timestamp"]
                    if ckpt.get("last_poll_at") and not self._last_successful_poll_time:
                        self._last_successful_poll_time = ckpt["last_poll_at"]
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Start the periodic GCP Cloud Logging polling loop in a background daemon thread."""
        cfg = get_settings()
        if not cfg.GCP_ENABLED:
            with self._stats_lock:
                self._status = "DISABLED"
            logger.info(
                "GCP Cloud Logging ingestion is disabled by configuration (GCP_ENABLED=False)."
            )
            return

        if not cfg.GCP_PROJECT_ID:
            with self._stats_lock:
                self._status = "CONFIG_ERROR"
                self._last_error = "GCP_PROJECT_ID is not configured."
            logger.error("GCP_PROJECT_ID is not configured. GCP collector will not start.")
            return

        if self._thread is not None and self._thread.is_alive():
            logger.warning("GCPLoggingCollectorService.start() called while thread is already running.")
            return

        if self._logging_client is None:
            self._logging_client = self._create_logging_client(cfg.GCP_PROJECT_ID)
            if self._logging_client is None:
                logger.error(
                    "GCP Cloud Logging client initialization failed; GCP collector will not start. "
                    "Existing AWS collectors remain unaffected."
                )
                return

        self._stop_event.clear()
        self._restore_persisted_checkpoint_state(cfg.GCP_PROJECT_ID)
        with self._stats_lock:
            self._status = "STARTING"
            self._last_error = ""
        self._thread = threading.Thread(
            target=self._scheduler_loop,
            name="GCPLoggingCollectorThread",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            f"GCP Cloud Logging collector started. Project: {cfg.GCP_PROJECT_ID} | "
            f"Interval: {cfg.GCP_POLL_INTERVAL_SECONDS}s | "
            f"DataAccess: {cfg.GCP_COLLECT_DATA_ACCESS}"
        )

    def stop(self) -> None:
        """Signal the GCP polling thread to exit gracefully."""
        if self._thread is None or not self._thread.is_alive():
            return

        logger.info("GCP Cloud Logging collector stopping...")
        self._stop_event.set()
        self._thread.join(timeout=15)
        if self._thread.is_alive():
            logger.warning("GCP collector thread did not stop within 15s.")
        else:
            logger.info("GCP Cloud Logging collector stopped cleanly.")

    def get_stats(self) -> Dict[str, Any]:
        """Return thread-safe runtime health and collection metrics (never includes credentials)."""
        cfg = get_settings()
        with self._stats_lock:
            return {
                "enabled": bool(cfg.GCP_ENABLED),
                "project_id": cfg.GCP_PROJECT_ID,
                "status": self._status,
                "last_error": self._last_error,
                "poll_interval_seconds": cfg.GCP_POLL_INTERVAL_SECONDS,
                "page_size": cfg.GCP_PAGE_SIZE,
                "categories": {
                    "admin_activity": bool(cfg.GCP_COLLECT_ADMIN_ACTIVITY),
                    "system_event": bool(cfg.GCP_COLLECT_SYSTEM_EVENT),
                    "policy_denied": bool(cfg.GCP_COLLECT_POLICY_DENIED),
                    "data_access": bool(cfg.GCP_COLLECT_DATA_ACCESS),
                },
                "last_successful_poll_time": self._last_successful_poll_time,
                "last_successful_publish_time": self._last_successful_publish_time,
                "last_event_timestamp": self._last_event_timestamp,
                "checkpoint_storage": self._checkpoint_repo.get_storage_status()
                if hasattr(self._checkpoint_repo, "get_storage_status")
                else {"mode": "unknown"},
                "total_polls_completed": self._total_polls_completed,
                "total_events_fetched": self._total_events_fetched,
                "total_events_published": self._total_events_published,
                "total_duplicates_skipped": self._total_duplicates_skipped,
                "total_kafka_failures": self._total_kafka_failures,
                "total_api_errors": self._total_api_errors,
            }

    # ------------------------------------------------------------------
    # Client Factory (ADC only, never JSON key files)
    # ------------------------------------------------------------------

    def _create_logging_client(self, project_id: str) -> Optional[Any]:
        """Create a Google Cloud Logging v2 client using Application Default Credentials."""
        try:
            credentials, _ = google.auth.default(scopes=[GCP_LOGGING_READ_SCOPE])
            return logging_v2.Client(project=project_id, credentials=credentials)
        except gcp_auth_exceptions.DefaultCredentialsError as auth_err:
            with self._stats_lock:
                self._status = "AUTH_ERROR"
                self._last_error = (
                    "Application Default Credentials (ADC) not available. "
                    "Run 'gcloud auth application-default login --impersonate-service-account=...'."
                )
            logger.error(f"GCP ADC authentication failed: {type(auth_err).__name__}")
            return None
        except Exception as err:
            with self._stats_lock:
                self._status = "ERROR"
                self._last_error = f"Failed to initialize GCP Logging client: {type(err).__name__}"
            logger.error(f"Failed to initialize GCP Logging client: {type(err).__name__}: {err}")
            return None

    # ------------------------------------------------------------------
    # Scheduler & Polling Loop
    # ------------------------------------------------------------------

    def _scheduler_loop(self) -> None:
        cfg = get_settings()
        interval = max(5, int(cfg.GCP_POLL_INTERVAL_SECONDS))
        logger.info(f"GCP polling loop started (interval={interval}s).")

        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                with self._stats_lock:
                    self._status = "ERROR"
                    self._last_error = f"Unhandled polling error: {type(exc).__name__}"
                    self._total_api_errors += 1
                logger.error(f"Unhandled exception in GCP polling loop: {exc}")

            self._stop_event.wait(timeout=interval)

        logger.info("GCP polling loop exited cleanly.")

    def _wait_backoff(self, delay_seconds: float) -> None:
        if self._sleep_fn is not None:
            self._sleep_fn(delay_seconds)
        else:
            self._stop_event.wait(timeout=delay_seconds)

    # ------------------------------------------------------------------
    # Filter & Entry Conversion
    # ------------------------------------------------------------------

    @staticmethod
    def build_audit_filter(
        project_id: str,
        start_time: datetime,
        collect_admin_activity: bool = True,
        collect_system_event: bool = True,
        collect_policy_denied: bool = True,
        collect_data_access: bool = False,
    ) -> str:
        """
        Build a Cloud Logging API filter restricting retrieval to enabled
        Cloud Audit Log streams for the target project and bounded timestamp.
        """
        log_names: List[str] = []
        if collect_admin_activity:
            log_names.append(f'logName="projects/{project_id}/logs/cloudaudit.googleapis.com%2Factivity"')
        if collect_system_event:
            log_names.append(f'logName="projects/{project_id}/logs/cloudaudit.googleapis.com%2Fsystem_event"')
        if collect_policy_denied:
            log_names.append(f'logName="projects/{project_id}/logs/cloudaudit.googleapis.com%2Fpolicy"')
        if collect_data_access:
            log_names.append(f'logName="projects/{project_id}/logs/cloudaudit.googleapis.com%2Fdata_access"')

        if not log_names:
            raise ValueError("At least one GCP audit log category must be enabled.")

        log_clause = "(" + " OR ".join(log_names) + ")"
        ts_clause = f'timestamp >= "{_format_utc_iso(start_time)}"'
        return f"{log_clause} AND {ts_clause}"

    @staticmethod
    def _extract_entry_dict(entry: Any, project_id: str) -> Dict[str, Any]:
        """
        Convert a google.cloud.logging_v2 entry (or dict/OrderedDict) into a
        canonical API-shaped audit log dict containing `protoPayload`.

        Handles the known Python SDK behavior where `entry.payload` is an
        OrderedDict with `methodName` directly at top-level rather than nested
        under `entry.payload['protoPayload']`.
        """
        if isinstance(entry, Mapping):
            raw_dict = _to_plain_data(entry)
        elif hasattr(entry, "to_api_repr") and callable(entry.to_api_repr):
            api_repr = entry.to_api_repr()
            raw_dict = _to_plain_data(api_repr) if isinstance(api_repr, Mapping) else {}
        else:
            raw_dict = {}

        # Fallback extraction if to_api_repr() was unavailable or returned partial fields
        if not raw_dict:
            payload = getattr(entry, "payload", None)
            plain_payload = _to_plain_data(payload) if isinstance(payload, Mapping) else {}
            if "protoPayload" in plain_payload and isinstance(plain_payload["protoPayload"], dict):
                proto_payload = plain_payload["protoPayload"]
            else:
                proto_payload = plain_payload

            resource_obj = getattr(entry, "resource", None)
            resource_dict: Dict[str, Any] = {}
            if isinstance(resource_obj, Mapping):
                resource_dict = _to_plain_data(resource_obj)
            elif resource_obj is not None:
                resource_dict = {
                    "type": getattr(resource_obj, "type", None),
                    "labels": _to_plain_data(getattr(resource_obj, "labels", {}) or {}),
                }

            raw_dict = {
                "logName": getattr(entry, "log_name", None),
                "insertId": getattr(entry, "insert_id", None),
                "severity": getattr(entry, "severity", None),
                "timestamp": _to_plain_data(getattr(entry, "timestamp", None)),
                "receiveTimestamp": _to_plain_data(getattr(entry, "receive_timestamp", None)),
                "resource": resource_dict,
                "protoPayload": proto_payload,
            }
        elif "protoPayload" not in raw_dict:
            # Handle case where entry.payload was passed directly without protoPayload wrapper
            payload = getattr(entry, "payload", None)
            if isinstance(payload, Mapping):
                plain_payload = _to_plain_data(payload)
                if isinstance(plain_payload.get("protoPayload"), dict):
                    raw_dict["protoPayload"] = plain_payload["protoPayload"]
                elif plain_payload:
                    raw_dict["protoPayload"] = plain_payload

        # Ensure protoPayload is a dict if present
        if raw_dict.get("protoPayload") is None:
            raw_dict["protoPayload"] = {}

        # Attach CloudGuardian routing & ingestion envelope (preserving original timestamp)
        raw_dict["provider"] = "GCP"
        raw_dict["project_id"] = raw_dict.get("project_id") or project_id
        raw_dict["ingestion_source"] = "GCP_CLOUD_LOGGING"
        raw_dict["ingestion_timestamp"] = _format_utc_iso(datetime.now(timezone.utc))

        return raw_dict

    # ------------------------------------------------------------------
    # Single Poll Cycle
    # ------------------------------------------------------------------

    def poll_once(self) -> Dict[str, Any]:
        """
        Execute one incremental Cloud Logging poll cycle for the configured project.
        """
        cfg = get_settings()
        project_id = (cfg.GCP_PROJECT_ID or "").strip()
        cycle_stats = {
            "project_id": project_id,
            "status": "OK",
            "events_fetched": 0,
            "events_published": 0,
            "duplicates_skipped": 0,
            "kafka_failures": 0,
            "api_errors": 0,
            "checkpoint_advanced_to": None,
        }

        if not cfg.GCP_ENABLED or not project_id:
            cycle_stats["status"] = "DISABLED"
            return cycle_stats

        if self._logging_client is None:
            self._logging_client = self._create_logging_client(project_id)
            if self._logging_client is None:
                cycle_stats["status"] = "AUTH_ERROR"
                cycle_stats["api_errors"] = 1
                return cycle_stats

        # Compute bounded start timestamp from persistent checkpoint or initial lookback
        checkpoint = self._checkpoint_repo.get_project_checkpoint(project_id)
        now_utc = datetime.now(timezone.utc)
        last_ckpt_dt = _parse_utc_iso((checkpoint or {}).get("last_event_timestamp"))

        if last_ckpt_dt is not None:
            overlap = max(0, int(cfg.GCP_LOOKBACK_OVERLAP_SECONDS))
            start_time = last_ckpt_dt - timedelta(seconds=overlap)
        else:
            lookback_mins = max(1, int(cfg.GCP_INITIAL_LOOKBACK_MINUTES))
            start_time = now_utc - timedelta(minutes=lookback_mins)

        filter_str = self.build_audit_filter(
            project_id=project_id,
            start_time=start_time,
            collect_admin_activity=bool(cfg.GCP_COLLECT_ADMIN_ACTIVITY),
            collect_system_event=bool(cfg.GCP_COLLECT_SYSTEM_EVENT),
            collect_policy_denied=bool(cfg.GCP_COLLECT_POLICY_DENIED),
            collect_data_access=bool(cfg.GCP_COLLECT_DATA_ACCESS),
        )

        # Fetch entries with bounded exponential backoff + jitter
        entries_or_err = self._fetch_entries_with_retry(
            project_id=project_id,
            filter_str=filter_str,
            page_size=int(cfg.GCP_PAGE_SIZE),
            max_retries=int(cfg.GCP_MAX_RETRIES),
            base_backoff=float(cfg.GCP_RETRY_BACKOFF_SECONDS),
            timeout=int(cfg.GCP_REQUEST_TIMEOUT_SECONDS),
        )

        if not entries_or_err["success"]:
            cycle_stats["status"] = entries_or_err["status"]
            cycle_stats["api_errors"] = 1
            with self._stats_lock:
                self._status = entries_or_err["status"]
                self._last_error = entries_or_err["error"]
                self._total_api_errors += 1
            return cycle_stats

        raw_entries = entries_or_err["entries"]
        cycle_stats["events_fetched"] = len(raw_entries)

        candidates: List[Tuple[str, Dict[str, Any], str, str, str]] = []
        for entry in raw_entries:
            if self._stop_event.is_set():
                break
            try:
                event_doc = self._extract_entry_dict(entry, project_id)
            except Exception as parse_err:
                logger.warning(f"Skipping malformed GCP log entry during extraction: {parse_err}")
                continue

            insert_id = str(event_doc.get("insertId") or "")
            log_name = str(event_doc.get("logName") or "")
            event_ts = str(event_doc.get("timestamp") or event_doc.get("receiveTimestamp") or "")
            event_id = build_gcp_event_id(project_id, log_name, insert_id, event_ts)
            if event_id:
                event_doc["event_id"] = event_id

            if event_id and self._checkpoint_repo.is_event_processed(event_id):
                cycle_stats["duplicates_skipped"] += 1
                continue

            candidates.append((event_id or "", event_doc, insert_id, log_name, event_ts))

        if candidates:
            pub_res = self._publish_batch_to_kafka(candidates)
            confirmed = pub_res["confirmed"]
            failed_count = pub_res["failed_count"]
            cycle_stats["events_published"] = len(confirmed)
            cycle_stats["kafka_failures"] = failed_count

            # Mark confirmed events as processed even on partial failure so retries don't duplicate them
            for eid, _doc, iid, lname, ets in confirmed:
                if eid:
                    self._checkpoint_repo.mark_event_processed(
                        event_id=eid,
                        project_id=project_id,
                        insert_id=iid,
                        log_name=lname,
                        event_timestamp=ets or None,
                        flush_disk=False,
                    )
            if confirmed:
                self._checkpoint_repo.flush_disk()

            # Advance timestamp checkpoint ONLY up to the last contiguous confirmed event
            # (never jump past a failed event in the middle of the batch!)
            contiguous_ts = pub_res["contiguous_confirmed_timestamp"]
            contiguous_iid = pub_res["contiguous_confirmed_insert_id"]

            if failed_count > 0:
                if contiguous_ts:
                    self._checkpoint_repo.update_project_checkpoint(
                        project_id=project_id,
                        last_event_timestamp=contiguous_ts,
                        last_insert_id=contiguous_iid,
                        events_delta=len(confirmed),
                        status="DEGRADED",
                        error_message=pub_res["error"],
                    )
                    cycle_stats["checkpoint_advanced_to"] = contiguous_ts
                cycle_stats["status"] = "KAFKA_FAILURE"
                with self._stats_lock:
                    self._status = "DEGRADED"
                    self._last_error = pub_res["error"]
                    self._total_polls_completed += 1
                    self._total_events_fetched += cycle_stats["events_fetched"]
                    self._total_events_published += cycle_stats["events_published"]
                    self._total_duplicates_skipped += cycle_stats["duplicates_skipped"]
                    self._total_kafka_failures += failed_count
                    if contiguous_ts:
                        self._last_event_timestamp = contiguous_ts
                return cycle_stats

            if contiguous_ts:
                self._checkpoint_repo.update_project_checkpoint(
                    project_id=project_id,
                    last_event_timestamp=contiguous_ts,
                    last_insert_id=contiguous_iid,
                    events_delta=len(confirmed),
                    status="HEALTHY",
                    error_message="",
                )
                cycle_stats["checkpoint_advanced_to"] = contiguous_ts

        poll_done_iso = _format_utc_iso(datetime.now(timezone.utc))
        with self._stats_lock:
            self._status = "HEALTHY"
            self._last_error = ""
            self._last_successful_poll_time = poll_done_iso
            if cycle_stats["events_published"] > 0:
                self._last_successful_publish_time = poll_done_iso
            if cycle_stats["checkpoint_advanced_to"]:
                self._last_event_timestamp = cycle_stats["checkpoint_advanced_to"]
            self._total_polls_completed += 1
            self._total_events_fetched += cycle_stats["events_fetched"]
            self._total_events_published += cycle_stats["events_published"]
            self._total_duplicates_skipped += cycle_stats["duplicates_skipped"]

        return cycle_stats

    def _fetch_entries_with_retry(
        self,
        project_id: str,
        filter_str: str,
        page_size: int,
        max_retries: int,
        base_backoff: float,
        timeout: int,
    ) -> Dict[str, Any]:
        """
        Paginate through Cloud Logging `list_entries` with bounded retries and jitter.
        """
        resource_names = [f"projects/{project_id}"]

        for attempt in range(max_retries + 1):
            if self._stop_event.is_set():
                return {"success": False, "status": "STOPPED", "error": "Collector stopped.", "entries": []}
            try:
                list_kwargs: Dict[str, Any] = {
                    "resource_names": resource_names,
                    "filter_": filter_str,
                    "order_by": logging_v2.ASCENDING,
                    "page_size": page_size,
                }
                try:
                    iterator = self._logging_client.list_entries(**list_kwargs, timeout=timeout)
                except TypeError:
                    # Fallback if a mock or client wrapper doesn't accept `timeout`
                    iterator = self._logging_client.list_entries(**list_kwargs)

                collected: List[Any] = []
                if hasattr(iterator, "pages"):
                    for page in iterator.pages:
                        if self._stop_event.is_set():
                            break
                        collected.extend(list(page))
                else:
                    for entry in iterator:
                        if self._stop_event.is_set():
                            break
                        collected.append(entry)

                return {"success": True, "status": "HEALTHY", "error": "", "entries": collected}

            except gcp_auth_exceptions.GoogleAuthError as auth_err:
                msg = f"GCP authentication failed: {type(auth_err).__name__}"
                logger.error(msg)
                return {"success": False, "status": "AUTH_ERROR", "error": msg, "entries": []}

            except gcp_api_exceptions.PermissionDenied as perm_err:
                msg = f"GCP Logging permission denied for project '{project_id}': {type(perm_err).__name__}"
                logger.error(msg)
                return {"success": False, "status": "PERMISSION_DENIED", "error": msg, "entries": []}

            except gcp_api_exceptions.Unauthenticated as unauth_err:
                msg = f"GCP Logging unauthenticated: {type(unauth_err).__name__}"
                logger.error(msg)
                return {"success": False, "status": "AUTH_ERROR", "error": msg, "entries": []}

            except (
                gcp_api_exceptions.ResourceExhausted,
                gcp_api_exceptions.TooManyRequests,
                gcp_api_exceptions.ServiceUnavailable,
                gcp_api_exceptions.DeadlineExceeded,
                gcp_api_exceptions.InternalServerError,
                ConnectionError,
                TimeoutError,
            ) as transient_err:
                is_quota = isinstance(
                    transient_err,
                    (gcp_api_exceptions.ResourceExhausted, gcp_api_exceptions.TooManyRequests),
                )
                is_disconnected = isinstance(
                    transient_err,
                    (
                        gcp_api_exceptions.ServiceUnavailable,
                        gcp_api_exceptions.DeadlineExceeded,
                        ConnectionError,
                        TimeoutError,
                    ),
                )
                err_status = "QUOTA_EXCEEDED" if is_quota else ("DISCONNECTED" if is_disconnected else "TRANSIENT_ERROR")
                if attempt >= max_retries:
                    msg = f"GCP Logging {err_status} after {max_retries + 1} attempts: {type(transient_err).__name__}"
                    logger.error(msg)
                    return {"success": False, "status": err_status, "error": msg, "entries": []}

                delay = min(60.0, base_backoff * (2 ** attempt)) + random.uniform(0, min(1.0, base_backoff))
                logger.warning(
                    f"Transient GCP Cloud Logging error ({type(transient_err).__name__}), "
                    f"retrying in {delay:.2f}s (attempt {attempt + 1}/{max_retries})."
                )
                self._wait_backoff(delay)

            except Exception as err:
                msg = f"Unexpected GCP Cloud Logging error: {type(err).__name__}"
                logger.error(f"{msg}: {err}")
                return {"success": False, "status": "ERROR", "error": msg, "entries": []}

        return {"success": False, "status": "ERROR", "error": "Retry loop exhausted.", "entries": []}

    def _publish_batch_to_kafka(
        self,
        candidates: List[Tuple[str, Dict[str, Any], str, str, str]],
    ) -> Dict[str, Any]:
        """
        Publish a chronological batch of GCP events to `settings.KAFKA_TOPIC`
        and require per-message delivery callbacks in addition to `flush()`.
        """
        cfg = get_settings()
        topic = cfg.KAFKA_TOPIC
        producer = getattr(self._kafka_producer, "producer", self._kafka_producer)

        statuses: Dict[int, Optional[str]] = {}  # idx -> None (delivered) or error str
        produce_exception_idx: Optional[int] = None
        produce_exception_msg = ""

        for idx, (_eid, event_doc, _iid, _lname, _ets) in enumerate(candidates):
            def _make_cb(msg_idx: int):
                def _cb(err, msg):
                    if err is not None:
                        statuses[msg_idx] = str(err)
                    else:
                        statuses[msg_idx] = None
                return _cb

            try:
                sanitized_preview = redact_sensitive_data(event_doc)
                method_name = (
                    sanitized_preview.get("protoPayload", {}).get("methodName", "Unknown")
                    if isinstance(sanitized_preview, dict)
                    else "Unknown"
                )
                logger.debug(f"Queuing GCP audit log '{method_name}' to Kafka topic '{topic}'.")
                producer.produce(
                    topic=topic,
                    value=json.dumps(event_doc),
                    callback=_make_cb(idx),
                )
            except Exception as exc:
                produce_exception_idx = idx
                produce_exception_msg = f"Kafka produce() error: {exc}"
                logger.error(produce_exception_msg)
                break

        queued_count = len(candidates) if produce_exception_idx is None else produce_exception_idx
        remaining = 0
        if queued_count > 0:
            try:
                remaining = producer.flush(timeout=10)
            except Exception as flush_err:
                return {
                    "confirmed": [],
                    "failed_count": len(candidates),
                    "contiguous_confirmed_timestamp": None,
                    "contiguous_confirmed_insert_id": "",
                    "error": f"Kafka flush() error: {flush_err}",
                }

        confirmed: List[Tuple[str, Dict[str, Any], str, str, str]] = []
        failed_count = 0
        errors: List[str] = []
        if produce_exception_msg:
            errors.append(produce_exception_msg)
        if remaining > 0:
            errors.append(f"Kafka flush() left {remaining} unconfirmed message(s).")

        contiguous_broken = False
        contiguous_ts: Optional[str] = None
        contiguous_iid = ""

        for idx, item in enumerate(candidates):
            if idx >= queued_count:
                failed_count += 1
                contiguous_broken = True
                continue
            if idx not in statuses:
                # Callback was never invoked (e.g., flush timed out / unconfirmed)
                failed_count += 1
                contiguous_broken = True
                errors.append(f"Delivery callback missing for message index {idx}.")
                continue
            if statuses[idx] is not None:
                failed_count += 1
                contiguous_broken = True
                errors.append(f"Delivery callback failed for message index {idx}: {statuses[idx]}")
                continue

            confirmed.append(item)
            if not contiguous_broken:
                _, _doc, iid, _lname, ets = item
                if ets:
                    contiguous_ts = ets
                    contiguous_iid = iid

        if remaining > 0 and failed_count == 0:
            failed_count = remaining

        return {
            "confirmed": confirmed,
            "failed_count": failed_count,
            "contiguous_confirmed_timestamp": contiguous_ts,
            "contiguous_confirmed_insert_id": contiguous_iid,
            "error": "; ".join(errors[:3]) if errors else "",
        }


gcp_logging_collector = GCPLoggingCollectorService()
