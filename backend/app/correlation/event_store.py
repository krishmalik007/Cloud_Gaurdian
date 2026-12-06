from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple


MAX_EVENTS_PER_SCOPE = 500


class EventStore:
    """
    Stores recent events for correlation, scoped by (provider, account/project, identity).
    Automatically evicts expired events outside the correlation window and caps per-scope memory.
    """

    def __init__(self, window_minutes: int = 10, max_events_per_scope: int = MAX_EVENTS_PER_SCOPE):
        self.default_window = timedelta(minutes=window_minutes)
        self.max_events_per_scope = max_events_per_scope
        self.event_memory: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
        self.linked_identity_memory: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    @staticmethod
    def build_scope_key(event: Dict[str, Any]) -> Tuple[str, str, str]:
        provider = str(event.get("provider") or "UNKNOWN").strip().upper()
        raw = event.get("raw_log") if isinstance(event.get("raw_log"), dict) else {}
        scope_id = str(
            event.get("project_id")
            or event.get("account_id")
            or raw.get("recipientAccountId")
            or event.get("eventbridge_account")
            or "default"
        ).strip()
        username = str(event.get("username") or "UNKNOWN").strip()
        return (provider, scope_id, username)

    @staticmethod
    def _normalize_timestamp(event: Dict[str, Any]) -> datetime:
        ts = event.get("timestamp")
        if isinstance(ts, datetime):
            dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
        else:
            event_time = event.get("event_time") or ts
            if isinstance(event_time, datetime):
                dt = event_time if event_time.tzinfo is not None else event_time.replace(tzinfo=timezone.utc)
            elif isinstance(event_time, str) and event_time.strip():
                try:
                    parsed = datetime.fromisoformat(event_time.strip().replace("Z", "+00:00"))
                    dt = parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
                except Exception:
                    dt = datetime.now(timezone.utc)
            else:
                dt = datetime.now(timezone.utc)
        event["timestamp"] = dt
        return dt

    def add_event(self, event: Dict[str, Any]) -> None:
        self._normalize_timestamp(event)
        scope_key = self.build_scope_key(event)

        self.event_memory[scope_key].append(event)
        self.cleanup(scope_key)

        linked_id = event.get("linked_identity_id") or event.get("federated_identity")
        if linked_id:
            lk = str(linked_id).strip()
            if lk:
                self.linked_identity_memory[lk].append(event)
                self._cleanup_bucket(self.linked_identity_memory, lk)

    def _cleanup_bucket(self, memory_map: Dict[Any, List[Dict[str, Any]]], key: Any) -> None:
        events = memory_map.get(key, [])
        if not events:
            return
        latest_time = events[-1]["timestamp"]
        filtered = [
            ev for ev in events
            if latest_time - ev["timestamp"] <= self.default_window
        ]
        if len(filtered) > self.max_events_per_scope:
            filtered = filtered[-self.max_events_per_scope :]
        memory_map[key] = filtered

    def cleanup(self, scope_key: Any) -> None:
        self._cleanup_bucket(self.event_memory, scope_key)

    def get_events(
        self,
        username: Any,
        window_minutes: Optional[int] = None,
        event: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        if event is not None:
            scope_key = self.build_scope_key(event)
            events = self.event_memory.get(scope_key, [])
        elif isinstance(username, tuple):
            events = self.event_memory.get(username, [])
        else:
            # Backward-compatible lookup by username if no full event context was passed
            uname = str(username or "UNKNOWN").strip()
            events = [
                ev
                for k, bucket in self.event_memory.items()
                if isinstance(k, tuple) and len(k) == 3 and k[2] == uname
                for ev in bucket
            ]

        if window_minutes is None or not events:
            return events

        reference_time = events[-1]["timestamp"]
        custom_window = timedelta(minutes=window_minutes)
        return [
            ev for ev in events
            if reference_time - ev["timestamp"] <= custom_window
        ]

    def get_linked_identity_events(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        linked_id = event.get("linked_identity_id") or event.get("federated_identity")
        if not linked_id:
            return []
        return list(self.linked_identity_memory.get(str(linked_id).strip(), []))

    def clear(self) -> None:
        self.event_memory.clear()
        self.linked_identity_memory.clear()
