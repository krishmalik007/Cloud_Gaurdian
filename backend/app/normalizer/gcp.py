"""
GCP Cloud Audit Log Normalizer
==============================

Normalizes Google Cloud Audit Logs (Admin Activity, System Event, Policy Denied,
and optional Data Access) into the unified CloudGuardian normalized event schema.

Supports:
- Full Cloud Logging API representations (`protoPayload`, `insertId`, `logName`,
  `resource`, `severity`, `timestamp`)
- Python SDK `OrderedDict` / mapping-compatible payloads where `methodName` sits
  directly on `payload` without a nested `protoPayload` key
- Pre-parsed `raw_log` envelopes
- Manual `/logs/` payloads routed with `provider="GCP"`
"""

from collections.abc import Mapping
from datetime import datetime, timezone
import re
from typing import Any, Dict, List, Optional

from app.normalizer.base import BaseNormalizer
from app.storage.gcp_checkpoint_repository import build_gcp_event_id
from app.utils.redaction import redact_sensitive_data


def _to_plain(obj: Any) -> Any:
    """Convert OrderedDict / Mapping / list structures safely into plain Python objects."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo is not None else obj.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(obj, Mapping):
        return {str(k): _to_plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(item) for item in obj]
    return obj


def _normalize_utc_timestamp(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except Exception:
            return text
    return str(value)


def _extract_project_id(log: Dict[str, Any], payload: Dict[str, Any], resource: Dict[str, Any]) -> Optional[str]:
    if log.get("project_id"):
        return str(log["project_id"]).strip() or None

    labels = resource.get("labels") if isinstance(resource.get("labels"), dict) else {}
    if labels.get("project_id"):
        return str(labels["project_id"]).strip() or None

    log_name = str(log.get("logName") or "")
    match = re.match(r"^projects/([^/]+)/logs/", log_name)
    if match:
        return match.group(1)

    res_name = str(payload.get("resourceName") or log.get("resourceName") or "")
    res_match = re.match(r"^projects/([^/]+)", res_name)
    if res_match:
        return res_match.group(1)

    return None


def _extract_log_category(log_name: Optional[str]) -> str:
    if not log_name:
        return "AUDIT"
    lowered = log_name.lower()
    if "cloudaudit.googleapis.com%2factivity" in lowered or "cloudaudit.googleapis.com/activity" in lowered:
        return "ADMIN_ACTIVITY"
    if "cloudaudit.googleapis.com%2fsystem_event" in lowered or "cloudaudit.googleapis.com/system_event" in lowered:
        return "SYSTEM_EVENT"
    if "cloudaudit.googleapis.com%2fpolicy" in lowered or "cloudaudit.googleapis.com/policy" in lowered:
        return "POLICY_DENIED"
    if "cloudaudit.googleapis.com%2fdata_access" in lowered or "cloudaudit.googleapis.com/data_access" in lowered:
        return "DATA_ACCESS"
    return "AUDIT"


def _classify_gcp_method(service_name: str, method_name: str, action_status: str, status_code: int, log_category: str) -> str:
    svc = (service_name or "").lower()
    method = (method_name or "").strip()
    method_lower = method.lower()

    if log_category == "POLICY_DENIED" or status_code in (7, 16) or (action_status == "FAILURE" and "denied" in method_lower):
        return "PERMISSION_DENIED"

    # IAM & Service Accounts
    if "createserviceaccountkey" in method_lower:
        return "CREATE_ACCESS_KEY"
    if "deleteserviceaccountkey" in method_lower:
        return "DELETE_ACCESS_KEY"
    if "createserviceaccount" in method_lower:
        return "IAM_SERVICE_ACCOUNT_CREATE"
    if "deleteserviceaccount" in method_lower:
        return "IAM_SERVICE_ACCOUNT_DELETE"
    if method_lower.endswith("setiampolicy") or "setiampermissions" in method_lower:
        return "UPDATE_POLICY"
    if any(tok in method_lower for tok in ("generateaccesstoken", "generateidtoken", "signblob", "signjwt", "impersonateserviceaccount")):
        return "IAM_IMPERSONATION"
    if "iam" in svc or "iam.roles" in method_lower:
        if any(tok in method_lower for tok in ("create", "update", "patch", "delete", "undelete")):
            return "IAM"
        return "IAM_READ"

    # Logging & Audit Configuration
    if "logging" in svc or "configservicev2" in method_lower:
        if any(tok in method_lower for tok in ("deletesink", "updatesink", "createsink", "createexclusion", "updateexclusion", "deleteexclusion", "updatesettings")):
            return "LOGGING"

    # Network & Firewall
    if "firewalls." in method_lower or "compute.networks" in method_lower or "subnetworks" in method_lower:
        return "NETWORK"

    # Storage
    if "storage." in method_lower or "storage.googleapis.com" in svc:
        return "STORAGE"

    # Secret Manager & KMS
    if "secretmanager" in svc or "secretmanager" in method_lower:
        return "SECRET_MANAGER"
    if "cloudkms" in svc or "cryptokeys" in method_lower:
        return "SECURITY"

    # Service Usage (API enablement/disablement)
    if "serviceusage" in svc or "services.enable" in method_lower or "services.disable" in method_lower:
        return "CONFIGURATION"

    # Resource Manager / Project lifecycle
    if "cloudresourcemanager" in svc or "createproject" in method_lower or "deleteproject" in method_lower:
        return "RESOURCE_MANAGEMENT"

    # Compute
    if "compute." in svc or "compute." in method_lower or "cloudfunctions" in svc or "run.googleapis.com" in svc:
        return "COMPUTE"

    return "AUDIT"


def _is_read_only_method(method_name: str) -> bool:
    if not method_name:
        return False
    leaf = method_name.rsplit(".", 1)[-1].lower()
    read_prefixes = (
        "get",
        "list",
        "describe",
        "lookup",
        "search",
        "check",
        "testiampermissions",
        "query",
        "watch",
        "inspect",
        "read",
    )
    return leaf.startswith(read_prefixes)


class GCPNormalizer(BaseNormalizer):
    """
    Normalizer for Google Cloud Audit Logs.
    """

    def normalize(self, log: Any) -> Dict[str, Any]:
        if not isinstance(log, Mapping):
            raise ValueError("GCP log must be a dictionary or mapping.")

        plain_log = _to_plain(log)
        raw = plain_log.get("raw_log", plain_log)
        if not isinstance(raw, dict):
            raw = plain_log

        # Support both full API representation (`protoPayload`) and SDK direct mapping (`methodName` on payload)
        raw_proto = raw.get("protoPayload")
        if isinstance(raw_proto, dict):
            payload = raw_proto
        elif isinstance(raw.get("payload"), dict):
            inner = raw["payload"]
            payload = inner.get("protoPayload") if isinstance(inner.get("protoPayload"), dict) else inner
        elif "methodName" in raw or "serviceName" in raw or "authenticationInfo" in raw:
            payload = raw
        else:
            payload = {}

        resource_obj = raw.get("resource") if isinstance(raw.get("resource"), dict) else {}
        resource_labels = resource_obj.get("labels") if isinstance(resource_obj.get("labels"), dict) else {}

        auth_info = payload.get("authenticationInfo") if isinstance(payload.get("authenticationInfo"), dict) else {}
        request_meta = payload.get("requestMetadata") if isinstance(payload.get("requestMetadata"), dict) else {}
        user_identity = raw.get("userIdentity") if isinstance(raw.get("userIdentity"), dict) else {}

        # Principal / Actor
        username = (
            auth_info.get("principalEmail")
            or auth_info.get("principalSubject")
            or user_identity.get("userName")
            or plain_log.get("username")
        )
        if isinstance(username, str):
            username = username.strip() or None

        identity_type = None
        if username:
            lowered_user = username.lower()
            if lowered_user.endswith(".gserviceaccount.com"):
                if "cloudservices.gserviceaccount.com" in lowered_user or "gcp-sa-" in lowered_user:
                    identity_type = "GoogleManagedService"
                else:
                    identity_type = "ServiceAccount"
            elif user_identity.get("type"):
                identity_type = str(user_identity.get("type"))
            else:
                identity_type = "User"

        # Method & Service
        event_name = (
            payload.get("methodName")
            or plain_log.get("event_name")
            or plain_log.get("eventName")
            or "Unknown Event"
        )
        service_name = payload.get("serviceName") or plain_log.get("service_name") or None

        # Target resource
        resource = (
            payload.get("resourceName")
            or raw.get("resourceName")
            or plain_log.get("resource")
            or resource_labels.get("bucket_name")
            or resource_labels.get("instance_id")
            or resource_obj.get("type")
        )

        # Source IP & User Agent
        source_ip = (
            request_meta.get("callerIp")
            or payload.get("callerIp")
            or plain_log.get("source_ip")
            or plain_log.get("sourceIPAddress")
        )
        if isinstance(source_ip, str):
            source_ip = source_ip.strip() or None
        user_agent = request_meta.get("callerSuppliedUserAgent")

        # Region / Location (preserve actual GCP location; do not fabricate defaults)
        region = (
            resource_labels.get("location")
            or resource_labels.get("region")
            or resource_labels.get("zone")
            or raw.get("resourceLocation")
            or raw.get("location")
            or plain_log.get("region")
            or plain_log.get("awsRegion")
        )
        if isinstance(region, str):
            region = region.strip() or None
            if region and region.lower() in {"none", "null", "unknown"}:
                region = None

        # Project & Log metadata
        project_id = _extract_project_id(raw, payload, resource_obj)
        log_name = raw.get("logName")
        log_category = _extract_log_category(log_name)
        insert_id = raw.get("insertId")
        provider_severity = raw.get("severity")

        # Original event timestamp (UTC) vs ingestion timestamp
        event_time = _normalize_utc_timestamp(
            raw.get("timestamp")
            or plain_log.get("event_time")
            or plain_log.get("eventTime")
            or raw.get("receiveTimestamp")
        )
        ingestion_timestamp = _normalize_utc_timestamp(raw.get("ingestion_timestamp"))

        # Status & Authorization evaluation
        status_obj = payload.get("status") if isinstance(payload.get("status"), dict) else {}
        raw_code = status_obj.get("code", 0)
        try:
            status_code = int(raw_code) if raw_code is not None else 0
        except (TypeError, ValueError):
            status_code = 0
        status_message = str(status_obj.get("message") or "").strip()

        raw_authz = payload.get("authorizationInfo")
        authz_list: List[Dict[str, Any]] = []
        any_denied_authz = False
        if isinstance(raw_authz, list):
            for entry in raw_authz:
                if isinstance(entry, dict):
                    granted = entry.get("granted")
                    if granted is False:
                        any_denied_authz = True
                    authz_list.append(
                        {
                            "permission": entry.get("permission"),
                            "granted": granted,
                            "resource": entry.get("resource"),
                        }
                    )

        is_failure = (status_code != 0) or bool(status_message) or any_denied_authz or (log_category == "POLICY_DENIED")
        action_status = "FAILURE" if is_failure else "SUCCESS"

        # Deterministic provider-scoped event ID
        event_id = (
            plain_log.get("event_id")
            or raw.get("event_id")
            or build_gcp_event_id(project_id, log_name, insert_id, event_time)
        )

        # Event type & routine/informational classification
        event_type = _classify_gcp_method(
            service_name=str(service_name or ""),
            method_name=str(event_name),
            action_status=action_status,
            status_code=status_code,
            log_category=log_category,
        )
        if event_type == "AUDIT":
            search_text = self.build_search_text({"eventName": event_name, "message": str(event_name)})
            fallback_type = self.classify_event(search_text)
            if fallback_type != "UNKNOWN":
                event_type = fallback_type

        is_read_only = _is_read_only_method(str(event_name))
        is_service_activity = False
        service_context = ""

        if identity_type == "GoogleManagedService" and not is_failure:
            is_service_activity = True
            service_context = str(username)
        elif is_read_only and not is_failure and event_type not in {"PERMISSION_DENIED", "IAM_IMPERSONATION"}:
            is_service_activity = True
            service_context = "GCP_READ_ONLY_DISCOVERY"

        # Ordinary administrative actions (e.g. CreateProject) are INFORMATIONAL unless correlated/flagged
        if is_service_activity:
            event_category = "INFORMATIONAL"
        elif str(event_name) in {"CreateProject", "cloudresourcemanager.projects.create"} and not is_failure:
            event_category = "INFORMATIONAL"
        else:
            event_category = "SECURITY"

        sanitized_raw = redact_sensitive_data(raw)

        return {
            "provider": "GCP",
            "project_id": project_id,
            "account_id": project_id,
            "username": username,
            "identity_type": identity_type,
            "service_name": service_name,
            "event_name": event_name,
            "event_type": event_type,
            "event_category": event_category,
            "resource": resource,
            "source_ip": source_ip,
            "user_agent": user_agent,
            "region": region,
            "event_time": event_time,
            "timestamp": event_time,
            "ingestion_timestamp": ingestion_timestamp,
            "event_id": event_id,
            "insert_id": insert_id,
            "log_name": log_name,
            "log_category": log_category,
            "provider_severity": provider_severity,
            "action_status": action_status,
            "status_code": status_code,
            "status_message": status_message,
            "authorization_info": authz_list,
            "is_read_only": is_read_only,
            "is_service_activity": is_service_activity,
            "service_context": service_context,
            "is_operational_health": False,
            "operational_issue": "",
            "raw_log": sanitized_raw,
        }


gcp_normalizer = GCPNormalizer()
