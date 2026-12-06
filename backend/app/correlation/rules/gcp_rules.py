"""
GCP Security Threat Detection & Correlation Rules
=================================================

Context-aware detection rules tailored to actual Google Cloud Audit Log
structures (`protoPayload.methodName`, `serviceName`, `request`, `status`,
`authorizationInfo`, `authenticationInfo`).

Design Principles:
- Only evaluates events with `provider == "GCP"`.
- Distinguishes ordinary administrative activity (e.g. `CreateProject`,
  `CreateServiceAccount` alone, read-only queries) from genuine security risks.
- Accounts for operation success vs. failure (`status.code == 0` vs nonzero).
- Scopes multi-event correlations strictly within the same GCP project and actor.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from app.correlation.alerts import Alert
from app.correlation.rule_config import RULE_CONFIG

PRIVILEGED_GCP_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
    "roles/resourcemanager.organizationAdmin",
    "roles/resourcemanager.folderAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/storage.admin",
    "roles/secretmanager.admin",
    "roles/compute.admin",
    "roles/cloudkms.admin",
}

DELEGATION_SENSITIVE_ROLES = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountUser",
    "roles/iam.serviceAccountAdmin",
}

PUBLIC_IAM_MEMBERS = {"allUsers", "allAuthenticatedUsers"}

SENSITIVE_SECURITY_SERVICES = {
    "logging.googleapis.com",
    "cloudkms.googleapis.com",
    "securitycenter.googleapis.com",
    "iam.googleapis.com",
    "secretmanager.googleapis.com",
    "accesscontextmanager.googleapis.com",
}


def _parse_ts(event: Dict[str, Any]) -> datetime:
    ts = event.get("timestamp") or event.get("event_time")
    if isinstance(ts, datetime):
        return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    if isinstance(ts, str) and ts.strip():
        try:
            dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _get_proto(event: Dict[str, Any]) -> Dict[str, Any]:
    raw = event.get("raw_log")
    if isinstance(raw, dict):
        proto = raw.get("protoPayload")
        if isinstance(proto, dict):
            return proto
        if "methodName" in raw or "request" in raw:
            return raw
    return {}


def _extract_iam_bindings(proto: Dict[str, Any]) -> List[Dict[str, Any]]:
    req = proto.get("request") if isinstance(proto.get("request"), dict) else {}
    policy = req.get("policy") if isinstance(req.get("policy"), dict) else {}
    bindings = policy.get("bindings")
    if isinstance(bindings, list):
        return [b for b in bindings if isinstance(b, dict)]
    # Some services put bindings directly on request
    if isinstance(req.get("bindings"), list):
        return [b for b in req["bindings"] if isinstance(b, dict)]
    return []


def _extract_binding_deltas(proto: Dict[str, Any]) -> List[Dict[str, Any]]:
    service_data = proto.get("serviceData") if isinstance(proto.get("serviceData"), dict) else {}
    policy_delta = service_data.get("policyDelta") if isinstance(service_data.get("policyDelta"), dict) else {}
    deltas = policy_delta.get("bindingDeltas")
    if isinstance(deltas, list):
        return [d for d in deltas if isinstance(d, dict)]
    return []


def _make_alert(alert_type: str, severity: str, event: Dict[str, Any], description: str, related=None) -> Dict[str, Any]:
    return Alert(
        alert_type=alert_type,
        severity=severity,
        username=event.get("username") or "Unknown",
        provider="GCP",
        description=description,
        event=event,
        related_events=related or [],
    ).to_dict()


def check(recent_events: List[Dict[str, Any]], current_event: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Execute all GCP detection and correlation rules."""
    if str(current_event.get("provider", "")).upper() != "GCP":
        return []

    alerts: List[Dict[str, Any]] = []
    alerts.extend(check_iam_and_public_access(current_event))
    alerts.extend(check_service_account_keys(current_event))
    alerts.extend(check_service_account_impersonation(current_event))
    alerts.extend(check_logging_tampering(current_event))
    alerts.extend(check_firewall_and_storage(current_event))
    alerts.extend(check_secret_manager_and_services(current_event))
    alerts.extend(check_sensitive_resource_deletions(current_event))
    alerts.extend(check_gcp_correlations(recent_events, current_event))
    return alerts


# ------------------------------------------------------------------
# 1. IAM Policy, Privileged Role Grants & Public IAM
# ------------------------------------------------------------------

def check_iam_and_public_access(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    method = str(event.get("event_name") or "")
    method_lower = method.lower()
    service = str(event.get("service_name") or "").lower()
    actor = str(event.get("username") or "").strip().lower()
    resource_str = str(event.get("resource") or "")
    resource_lower = resource_str.lower()

    if event.get("action_status") == "FAILURE":
        return alerts

    is_iam_mutation = (
        method_lower.endswith("setiampolicy")
        or "setiampermissions" in method_lower
        or method_lower in {
            "google.iam.admin.v1.createrole",
            "google.iam.admin.v1.updaterole",
            "google.iam.admin.v1.deleterole",
        }
    )
    if not is_iam_mutation:
        return alerts

    proto = _get_proto(event)
    all_deltas = _extract_binding_deltas(proto)
    bindings = _extract_iam_bindings(proto)
    req = proto.get("request") if isinstance(proto.get("request"), dict) else {}

    # Prefer authoritative policyDelta.bindingDeltas when present so pre-existing
    # bindings on the policy are not misclassified as newly added escalations.
    add_grants: List[tuple[str, str]] = []
    remove_grants: List[tuple[str, str]] = []

    if all_deltas:
        for d in all_deltas:
            action = str(d.get("action") or "").upper()
            role = str(d.get("role") or "").strip()
            member = str(d.get("member") or "").strip()
            if action == "ADD":
                add_grants.append((role, member))
            elif action == "REMOVE":
                remove_grants.append((role, member))
    elif bindings:
        for b in bindings:
            role = str(b.get("role") or "").strip()
            members = b.get("members") if isinstance(b.get("members"), list) else []
            if not members:
                add_grants.append((role, ""))
            for m in members:
                add_grants.append((role, str(m).strip()))

    public_members_found: List[str] = []
    escalation_grants: List[tuple[str, str]] = []
    self_delegation_grants: List[tuple[str, str]] = []
    other_added_roles: List[str] = []

    is_sa_resource = "serviceaccounts/" in resource_lower or "serviceaccount" in resource_lower

    for role, member in add_grants:
        if member in PUBLIC_IAM_MEMBERS:
            public_members_found.append(f"{member} ({role})")

        member_identity = member.split(":", 1)[-1].strip().lower() if member else ""
        is_self_grant = bool(actor and member_identity and member_identity == actor)

        if role in DELEGATION_SENSITIVE_ROLES:
            if is_sa_resource and is_self_grant:
                self_delegation_grants.append((role, member))
            else:
                escalation_grants.append((role, member))
        elif role in PRIVILEGED_GCP_ROLES or "admin" in role.lower():
            escalation_grants.append((role, member))
        elif role:
            other_added_roles.append(role)

    if public_members_found:
        if "storage" in service or "storage." in method_lower:
            alerts.append(_make_alert(
                "GCP_PUBLIC_STORAGE_EXPOSURE",
                RULE_CONFIG["GCP_PUBLIC_STORAGE_EXPOSURE"]["severity"],
                event,
                f"Public Cloud Storage IAM access configured ({', '.join(public_members_found[:3])}).",
            ))
        else:
            alerts.append(_make_alert(
                "GCP_PUBLIC_IAM_ACCESS",
                RULE_CONFIG["GCP_PUBLIC_IAM_ACCESS"]["severity"],
                event,
                f"Overly permissive public IAM principal granted ({', '.join(public_members_found[:3])}).",
            ))

    if escalation_grants:
        esc_roles = sorted({r for r, _ in escalation_grants if r})
        esc_members = sorted({m for _, m in escalation_grants if m})
        sev = "CRITICAL" if any(r in {"roles/owner", "roles/resourcemanager.organizationAdmin"} for r in esc_roles) else "HIGH"
        member_note = f" to {', '.join(esc_members[:3])}" if esc_members else ""
        scope_note = f" on {resource_str}" if resource_str else ""
        alerts.append(_make_alert(
            "GCP_IAM_PRIVILEGE_ESCALATION",
            sev,
            event,
            f"Privileged GCP IAM role grant detected: {', '.join(esc_roles[:4])}{member_note}{scope_note}.",
        ))
    elif self_delegation_grants:
        del_roles = sorted({r for r, _ in self_delegation_grants if r})
        alerts.append(_make_alert(
            "GCP_SENSITIVE_ROLE_ASSIGNMENT",
            RULE_CONFIG["GCP_SENSITIVE_ROLE_ASSIGNMENT"]["severity"],
            event,
            f"Sensitive self-assigned service account delegation role ({', '.join(del_roles[:3])}) on {resource_str or 'service account'}; verify intended setup.",
        ))
    elif not public_members_found:
        if not add_grants and not remove_grants:
            alerts.append(_make_alert(
                "GCP_IAM_POLICY_CHANGED",
                "LOW",
                event,
                f"GCP IAM policy modification ({method}) without detailed policy/binding context in audit payload.",
            ))
        elif not add_grants and remove_grants:
            alerts.append(_make_alert(
                "GCP_IAM_POLICY_CHANGED",
                "LOW",
                event,
                f"GCP IAM binding(s) removed on {resource_str or 'resource'} via {method}.",
            ))
        else:
            alerts.append(_make_alert(
                "GCP_IAM_POLICY_CHANGED",
                RULE_CONFIG["GCP_IAM_POLICY_CHANGED"]["severity"],
                event,
                f"GCP IAM policy or role modified via {method} ({', '.join(sorted(set(other_added_roles))[:3]) or 'role change'}).",
            ))

    # Detect auditConfigs tampering inside SetIamPolicy
    policy = req.get("policy") if isinstance(req.get("policy"), dict) else {}
    update_mask = str(req.get("updateMask") or "")
    if "auditconfigs" in update_mask.lower() or "auditConfigs" in policy:
        alerts.append(_make_alert(
            "GCP_AUDIT_LOGGING_TAMPERED",
            RULE_CONFIG["GCP_AUDIT_LOGGING_TAMPERED"]["severity"],
            event,
            "GCP Data Access audit logging configuration modified via SetIamPolicy.",
        ))

    return alerts


# ------------------------------------------------------------------
# 2. Service Account Key Creation & Deletion
# ------------------------------------------------------------------

def check_service_account_keys(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    if event.get("action_status") == "FAILURE":
        return alerts

    method_lower = str(event.get("event_name") or "").lower()
    if "createserviceaccountkey" in method_lower:
        alerts.append(_make_alert(
            "GCP_SERVICE_ACCOUNT_KEY_CREATED",
            RULE_CONFIG["GCP_SERVICE_ACCOUNT_KEY_CREATED"]["severity"],
            event,
            f"GCP service account private key created for {event.get('resource') or 'service account'}.",
        ))
    elif "deleteserviceaccountkey" in method_lower:
        alerts.append(_make_alert(
            "GCP_SERVICE_ACCOUNT_KEY_DELETED",
            RULE_CONFIG["GCP_SERVICE_ACCOUNT_KEY_DELETED"]["severity"],
            event,
            f"GCP service account key deleted on {event.get('resource') or 'service account'}.",
        ))
    return alerts


# ------------------------------------------------------------------
# 3. Service Account Impersonation
# ------------------------------------------------------------------

def check_service_account_impersonation(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    method_lower = str(event.get("event_name") or "").lower()
    proto = _get_proto(event)
    auth_info = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
    delegation = auth_info.get("serviceAccountDelegationInfo")

    is_impersonation_method = any(
        tok in method_lower
        for tok in ("generateaccesstoken", "generateidtoken", "signblob", "signjwt", "impersonateserviceaccount")
    )
    if is_impersonation_method or (isinstance(delegation, list) and len(delegation) > 0):
        sev = "HIGH" if event.get("action_status") == "FAILURE" or "impersonate" in method_lower or "generateaccesstoken" in method_lower else "MEDIUM"
        alerts.append(_make_alert(
            "GCP_SERVICE_ACCOUNT_IMPERSONATION",
            sev,
            event,
            f"GCP service account impersonation/token minting observed ({event.get('event_name')}).",
        ))
    return alerts


# ------------------------------------------------------------------
# 4. Logging & Monitoring Tampering
# ------------------------------------------------------------------

def check_logging_tampering(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    if event.get("action_status") == "FAILURE":
        return alerts

    method_lower = str(event.get("event_name") or "").lower()
    proto = _get_proto(event)
    req = proto.get("request") if isinstance(proto.get("request"), dict) else {}

    if any(tok in method_lower for tok in ("deletesink", "updatesink", "createsink", "createexclusion", "updateexclusion", "deleteexclusion", "updatesettings")):
        sink_obj = req.get("sink") if isinstance(req.get("sink"), dict) else {}
        is_disabled = bool(sink_obj.get("disabled")) or "delete" in method_lower or "exclusion" in method_lower
        sev = RULE_CONFIG["GCP_AUDIT_LOGGING_TAMPERED"]["severity"] if is_disabled else "MEDIUM"
        alerts.append(_make_alert(
            "GCP_AUDIT_LOGGING_TAMPERED",
            sev,
            event,
            f"GCP Cloud Logging configuration modified ({event.get('event_name')}).",
        ))
    return alerts


# ------------------------------------------------------------------
# 5. Firewall & Cloud Storage Exposure
# ------------------------------------------------------------------

def check_firewall_and_storage(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    if event.get("action_status") == "FAILURE":
        return alerts

    method_lower = str(event.get("event_name") or "").lower()
    proto = _get_proto(event)
    req = proto.get("request") if isinstance(proto.get("request"), dict) else {}

    # Firewall insert / patch / update
    if any(tok in method_lower for tok in ("compute.firewalls.insert", "compute.firewalls.patch", "compute.firewalls.update")):
        fw = req.get("firewallResource") if isinstance(req.get("firewallResource"), dict) else req
        source_ranges = fw.get("sourceRanges") if isinstance(fw.get("sourceRanges"), list) else []
        allowed = fw.get("allowed") if isinstance(fw.get("allowed"), list) else []
        is_public = any(str(r).strip() in {"0.0.0.0/0", "::/0"} for r in source_ranges)
        if is_public and allowed:
            # Check for sensitive ports (SSH 22, RDP 3389, or all ports)
            high_risk_ports = False
            for rule in allowed:
                if not isinstance(rule, dict):
                    continue
                ports = rule.get("ports")
                proto_name = str(rule.get("IPProtocol", "")).lower()
                if proto_name == "all" or not ports:
                    high_risk_ports = True
                elif isinstance(ports, list) and any(str(p) in {"22", "3389", "0-65535"} for p in ports):
                    high_risk_ports = True
            sev = "CRITICAL" if high_risk_ports else "HIGH"
            alerts.append(_make_alert(
                "GCP_FIREWALL_OPEN_TO_INTERNET",
                sev,
                event,
                f"Permissive GCP VPC firewall rule allowing internet ingress (0.0.0.0/0) via {event.get('event_name')}.",
            ))

    # Cloud Storage bucket publicAccessPrevention disabled
    if any(tok in method_lower for tok in ("storage.buckets.patch", "storage.buckets.update")):
        iam_cfg = req.get("iamConfiguration") if isinstance(req.get("iamConfiguration"), dict) else {}
        pap = str(iam_cfg.get("publicAccessPrevention") or "").lower()
        ubla = iam_cfg.get("uniformBucketLevelAccess") if isinstance(iam_cfg.get("uniformBucketLevelAccess"), dict) else {}
        if pap == "inherited" or ubla.get("enabled") is False:
            alerts.append(_make_alert(
                "GCP_PUBLIC_STORAGE_EXPOSURE",
                "HIGH",
                event,
                f"Cloud Storage bucket public access restriction weakened on {event.get('resource')}.",
            ))

    return alerts


# ------------------------------------------------------------------
# 6. Secret Manager & Service Usage Disablement
# ------------------------------------------------------------------

def check_secret_manager_and_services(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    if event.get("action_status") == "FAILURE":
        return alerts

    method_lower = str(event.get("event_name") or "").lower()
    service = str(event.get("service_name") or "").lower()

    if "secretmanager" in service or "secretmanager" in method_lower:
        if any(tok in method_lower for tok in ("setiampolicy", "destroysecretversion", "disablesecretversion", "deletesecret")):
            alerts.append(_make_alert(
                "GCP_SECRET_MANAGER_IAM_CHANGE",
                RULE_CONFIG["GCP_SECRET_MANAGER_IAM_CHANGE"]["severity"],
                event,
                f"Sensitive Secret Manager operation detected: {event.get('event_name')}.",
            ))

    if "serviceusage.services.disable" in method_lower or "disableservice" in method_lower:
        resource = str(event.get("resource") or "").lower()
        is_sec_svc = any(sec in resource for sec in SENSITIVE_SECURITY_SERVICES)
        alerts.append(_make_alert(
            "GCP_SECURITY_API_DISABLED",
            "HIGH" if is_sec_svc else "MEDIUM",
            event,
            f"GCP API service disabled: {event.get('resource') or event.get('event_name')}.",
        ))

    return alerts


# ------------------------------------------------------------------
# 7. Sensitive Resource Deletions
# ------------------------------------------------------------------

def check_sensitive_resource_deletions(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    alerts: List[Dict[str, Any]] = []
    if event.get("action_status") == "FAILURE":
        return alerts

    method_lower = str(event.get("event_name") or "").lower()
    sensitive_deletions = (
        "deleteproject",
        "projects.delete",
        "storage.buckets.delete",
        "destroycryptokeyversion",
        "sql.instances.delete",
        "compute.firewalls.delete",
    )
    if any(tok in method_lower for tok in sensitive_deletions):
        alerts.append(_make_alert(
            "GCP_SENSITIVE_RESOURCE_DELETED",
            RULE_CONFIG["GCP_SENSITIVE_RESOURCE_DELETED"]["severity"],
            event,
            f"Sensitive GCP resource deletion detected ({event.get('event_name')} on {event.get('resource')}).",
        ))
    return alerts


# ------------------------------------------------------------------
# 8. Multi-Event Scoped GCP Correlations
# ------------------------------------------------------------------

def check_gcp_correlations(recent_events: List[Dict[str, Any]], current_event: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Recent events are already scoped to (provider='GCP', project_id, username)
    by EventStore/CorrelationEngine.
    """
    alerts: List[Dict[str, Any]] = []
    current_ts = _parse_ts(current_event)
    method_lower = str(current_event.get("event_name") or "").lower()

    # 8A. Repeated permission-denied operations within configurable window
    if current_event.get("event_type") == "PERMISSION_DENIED" or current_event.get("status_code") in (7, 16) or current_event.get("action_status") == "FAILURE":
        cfg = RULE_CONFIG["GCP_REPEATED_PERMISSION_DENIED"]
        window = timedelta(minutes=cfg["window_minutes"])
        denied_events = [
            e for e in recent_events
            if (e.get("event_type") == "PERMISSION_DENIED" or e.get("status_code") in (7, 16) or e.get("action_status") == "FAILURE")
            and timedelta(0) <= (current_ts - _parse_ts(e)) <= window
        ]
        if len(denied_events) == cfg["threshold"]:
            alerts.append(_make_alert(
                "GCP_REPEATED_PERMISSION_DENIED",
                cfg["severity"],
                current_event,
                f"{len(denied_events)} permission-denied GCP API requests within {cfg['window_minutes']} minutes.",
                related=denied_events,
            ))

    # 8B. Service Account creation followed by Key creation
    if "createserviceaccountkey" in method_lower and current_event.get("action_status") != "FAILURE":
        cfg = RULE_CONFIG["GCP_SA_CREATED_THEN_KEY_CREATED"]
        window = timedelta(minutes=cfg["window_minutes"])
        prior_sa = [
            e for e in recent_events
            if e is not current_event
            and "createserviceaccount" in str(e.get("event_name") or "").lower()
            and "key" not in str(e.get("event_name") or "").lower()
            and timedelta(0) <= (current_ts - _parse_ts(e)) <= window
        ]
        if prior_sa:
            alerts.append(_make_alert(
                "GCP_SA_CREATED_THEN_KEY_CREATED",
                cfg["severity"],
                current_event,
                "Service account creation followed by service account key creation within correlation window.",
                related=prior_sa + [current_event],
            ))

    # 8C. Privilege assignment / IAM change followed by sensitive admin or resource activity
    sensitive_admin_tokens = (
        "createserviceaccountkey",
        "deletesink",
        "updatesink",
        "firewalls.",
        "serviceusage.services.",
        "deleteproject",
        "destroycryptokeyversion",
        "secretmanager",
        "storage.buckets.",
    )
    if any(tok in method_lower for tok in sensitive_admin_tokens) and current_event.get("action_status") != "FAILURE":
        cfg = RULE_CONFIG["GCP_PRIV_OR_IAM_THEN_SENSITIVE_ACTIVITY"]
        window = timedelta(minutes=cfg["window_minutes"])
        prior_iam = [
            e for e in recent_events
            if e is not current_event
            and str(e.get("event_type") or "") in {"UPDATE_POLICY", "IAM", "IAM_IMPERSONATION"}
            and e.get("action_status") != "FAILURE"
            and timedelta(0) <= (current_ts - _parse_ts(e)) <= window
        ]
        if prior_iam:
            alerts.append(_make_alert(
                "GCP_PRIV_OR_IAM_THEN_SENSITIVE_ACTIVITY",
                cfg["severity"],
                current_event,
                f"GCP IAM change followed by sensitive operation ({current_event.get('event_name')}).",
                related=prior_iam + [current_event],
            ))

    # 8D. Security logging change followed by sensitive operation
    if any(tok in method_lower for tok in sensitive_admin_tokens + ("setiampolicy",)) and current_event.get("action_status") != "FAILURE":
        cfg = RULE_CONFIG["GCP_LOGGING_CHANGE_THEN_SENSITIVE_OP"]
        window = timedelta(minutes=cfg["window_minutes"])
        prior_logging = [
            e for e in recent_events
            if e is not current_event
            and any(t in str(e.get("event_name") or "").lower() for t in ("deletesink", "updatesink", "exclusion", "updatesettings"))
            and timedelta(0) <= (current_ts - _parse_ts(e)) <= window
        ]
        if prior_logging:
            alerts.append(_make_alert(
                "GCP_LOGGING_CHANGE_THEN_SENSITIVE_OP",
                cfg["severity"],
                current_event,
                f"GCP Cloud Logging modification followed by sensitive operation ({current_event.get('event_name')}).",
                related=prior_logging + [current_event],
            ))

    # 8E. Multiple suspicious non-read-only operations by same scoped actor
    if not current_event.get("is_read_only") and not current_event.get("is_service_activity"):
        suspicious_types = {
            "UPDATE_POLICY", "CREATE_ACCESS_KEY", "DELETE_ACCESS_KEY", "IAM_IMPERSONATION",
            "LOGGING", "NETWORK", "SECRET_MANAGER", "PERMISSION_DENIED", "SECURITY",
        }
        if current_event.get("event_type") in suspicious_types:
            cfg = RULE_CONFIG["GCP_MULTIPLE_SUSPICIOUS_OPS"]
            window = timedelta(minutes=cfg["window_minutes"])
            matched = [
                e for e in recent_events
                if e.get("event_type") in suspicious_types
                and not e.get("is_read_only")
                and timedelta(0) <= (current_ts - _parse_ts(e)) <= window
            ]
            if len(matched) == cfg["threshold"]:
                alerts.append(_make_alert(
                    "GCP_MULTIPLE_SUSPICIOUS_OPS",
                    cfg["severity"],
                    current_event,
                    f"{len(matched)} suspicious GCP operations by '{current_event.get('username')}' within {cfg['window_minutes']} minutes.",
                    related=matched,
                ))

    return alerts
