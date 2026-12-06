"""
Unit Tests for GCP Normalization, Threat Detection Rules, Scoped Correlation & Risk Scoring
============================================================================================
"""

from datetime import datetime, timedelta, timezone
import pytest

from app.correlation.correlation_engine import CorrelationEngine
from app.correlation.rules import gcp_rules
from app.normalizer.factory import normalizer_factory
from app.normalizer.gcp import GCPNormalizer, gcp_normalizer
from app.risk.risk_engine import RiskEngine


def _make_gcp_audit_log(
    method_name: str,
    service_name: str = "cloudresourcemanager.googleapis.com",
    principal: str = "alice@example.com",
    project_id: str = "example-gcp-project-001",
    insert_id: str = "ins-100",
    timestamp: str = "2026-12-01T10:00:00Z",
    log_suffix: str = "activity",
    caller_ip: str = "203.0.113.10",
    resource_name: str = "projects/example-gcp-project-001",
    status_code: int = 0,
    status_message: str = "",
    auth_info: list | None = None,
    request: dict | None = None,
    service_data: dict | None = None,
    delegation_info: list | None = None,
    location: str | None = "global",
):
    proto = {
        "serviceName": service_name,
        "methodName": method_name,
        "resourceName": resource_name,
        "authenticationInfo": {
            "principalEmail": principal,
        },
        "requestMetadata": {
            "callerIp": caller_ip,
            "callerSuppliedUserAgent": "google-cloud-sdk/500.0",
        },
        "status": {"code": status_code, "message": status_message} if (status_code or status_message) else {},
    }
    if auth_info is not None:
        proto["authorizationInfo"] = auth_info
    if request is not None:
        proto["request"] = request
    if service_data is not None:
        proto["serviceData"] = service_data
    if delegation_info is not None:
        proto["authenticationInfo"]["serviceAccountDelegationInfo"] = delegation_info

    resource = {"type": "project", "labels": {"project_id": project_id}}
    if location:
        resource["labels"]["location"] = location

    return {
        "provider": "GCP",
        "project_id": project_id,
        "logName": f"projects/{project_id}/logs/cloudaudit.googleapis.com%2F{log_suffix}",
        "insertId": insert_id,
        "severity": "NOTICE" if status_code == 0 else "ERROR",
        "timestamp": timestamp,
        "ingestion_timestamp": "2026-12-01T10:00:15Z",
        "resource": resource,
        "protoPayload": proto,
    }


# ----------------------------------------------------------------------
# 1. GCP Normalizer Tests
# ----------------------------------------------------------------------


def test_gcp_normalizer_factory_and_create_project_sanitized_fixture():
    assert isinstance(normalizer_factory.get_normalizer("gcp"), GCPNormalizer)

    raw = _make_gcp_audit_log(
        method_name="CreateProject",
        service_name="cloudresourcemanager.googleapis.com",
        principal="cloud-owner@example.com",
        request={"project": {"projectId": "example-gcp-project-001"}},
    )
    raw["protoPayload"]["credentials"] = {"private_key_data": "SUPER_SECRET_KEY", "access_token": "ya29.secret"}
    raw["protoPayload"]["authDebug"] = {"private_key_data": "SUPER_SECRET_KEY", "access_token": "ya29.secret"}

    norm = gcp_normalizer.normalize(raw)
    assert norm["provider"] == "GCP"
    assert norm["project_id"] == "example-gcp-project-001"
    assert norm["account_id"] == "example-gcp-project-001"
    assert norm["username"] == "cloud-owner@example.com"
    assert norm["event_name"] == "CreateProject"
    assert norm["event_type"] == "RESOURCE_MANAGEMENT"
    assert norm["event_category"] == "INFORMATIONAL"
    assert norm["action_status"] == "SUCCESS"
    assert norm["status_code"] == 0
    assert norm["event_time"] == "2026-12-01T10:00:00Z"
    assert norm["ingestion_timestamp"] == "2026-12-01T10:00:15Z"
    assert norm["region"] == "global"
    assert norm["log_category"] == "ADMIN_ACTIVITY"
    assert norm["event_id"].startswith("gcp-")
    assert norm["raw_log"]["protoPayload"]["credentials"] == "[REDACTED]"
    assert norm["raw_log"]["protoPayload"]["authDebug"]["private_key_data"] == "[REDACTED]"
    assert norm["raw_log"]["protoPayload"]["authDebug"]["access_token"] == "[REDACTED]"


def test_gcp_normalizer_handles_missing_fields_malformed_and_denied_status():
    with pytest.raises(ValueError):
        gcp_normalizer.normalize("not-a-dict")

    # Minimal log without location must NOT fabricate 'unknown' region or crash
    minimal = gcp_normalizer.normalize({"logName": "projects/p-min/logs/cloudaudit.googleapis.com%2Fsystem_event"})
    assert minimal["provider"] == "GCP"
    assert minimal["project_id"] == "p-min"
    assert minimal["log_category"] == "SYSTEM_EVENT"
    assert minimal["region"] is None
    assert minimal["event_name"] == "Unknown Event"

    # gRPC code 7 (PermissionDenied) & authorizationInfo granted=False
    denied_7 = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.iam.admin.v1.CreateServiceAccountKey",
            service_name="iam.googleapis.com",
            status_code=7,
            status_message="PERMISSION_DENIED: Caller does not have permission",
            auth_info=[{"permission": "iam.serviceAccountKeys.create", "granted": False, "resource": "projects/p/sa"}],
        )
    )
    assert denied_7["action_status"] == "FAILURE"
    assert denied_7["status_code"] == 7
    assert denied_7["event_type"] == "PERMISSION_DENIED"
    assert denied_7["event_category"] == "SECURITY"

    # gRPC code 16 (Unauthenticated)
    denied_16 = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            service_name="cloudresourcemanager.googleapis.com",
            status_code=16,
            status_message="UNAUTHENTICATED",
            log_suffix="policy",
        )
    )
    assert denied_16["action_status"] == "FAILURE"
    assert denied_16["status_code"] == 16
    assert denied_16["log_category"] == "POLICY_DENIED"
    assert denied_16["event_type"] == "PERMISSION_DENIED"


# ----------------------------------------------------------------------
# 2. GCP Single-Event Detection Rules & False-Positive Control
# ----------------------------------------------------------------------


def test_routine_create_project_and_create_sa_alone_produce_zero_alerts_and_zero_risk():
    engine = RiskEngine()
    for method, service in [
        ("CreateProject", "cloudresourcemanager.googleapis.com"),
        ("google.iam.admin.v1.CreateServiceAccount", "iam.googleapis.com"),
    ]:
        ev = gcp_normalizer.normalize(_make_gcp_audit_log(method_name=method, service_name=service))
        alerts = gcp_rules.check([], ev)
        assert alerts == []
        risk = engine.calculate_risk(ev, alerts)
        assert risk["score"] == 0
        assert risk["level"] == "LOW"


def test_gcp_detection_rules_cover_all_critical_and_high_scenarios():
    # 1) Privileged SetIamPolicy (roles/owner -> CRITICAL)
    owner_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            service_name="cloudresourcemanager.googleapis.com",
            request={"policy": {"bindings": [{"role": "roles/owner", "members": ["user:bad@example.com"]}]}},
        )
    )
    owner_alerts = gcp_rules.check([], owner_ev)
    assert any(a["alert_type"] == "GCP_IAM_PRIVILEGE_ESCALATION" and a["severity"] == "CRITICAL" for a in owner_alerts)

    # 2) Non-privileged SetIamPolicy -> MEDIUM GCP_IAM_POLICY_CHANGED
    viewer_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            service_name="cloudresourcemanager.googleapis.com",
            request={"policy": {"bindings": [{"role": "roles/viewer", "members": ["user:dev@example.com"]}]}},
        )
    )
    viewer_alerts = gcp_rules.check([], viewer_ev)
    assert [a["alert_type"] for a in viewer_alerts] == ["GCP_IAM_POLICY_CHANGED"]
    assert viewer_alerts[0]["severity"] == "MEDIUM"

    # 3) Public project IAM (allUsers) -> CRITICAL GCP_PUBLIC_IAM_ACCESS
    pub_iam_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            service_name="cloudresourcemanager.googleapis.com",
            request={"policy": {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]}},
        )
    )
    assert any(a["alert_type"] == "GCP_PUBLIC_IAM_ACCESS" and a["severity"] == "CRITICAL" for a in gcp_rules.check([], pub_iam_ev))

    # 4) SA key created (HIGH) & deleted (MEDIUM)
    key_create_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(method_name="google.iam.admin.v1.CreateServiceAccountKey", service_name="iam.googleapis.com")
    )
    assert any(a["alert_type"] == "GCP_SERVICE_ACCOUNT_KEY_CREATED" and a["severity"] == "HIGH" for a in gcp_rules.check([], key_create_ev))

    key_del_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(method_name="google.iam.admin.v1.DeleteServiceAccountKey", service_name="iam.googleapis.com")
    )
    assert any(a["alert_type"] == "GCP_SERVICE_ACCOUNT_KEY_DELETED" and a["severity"] == "MEDIUM" for a in gcp_rules.check([], key_del_ev))

    # 5) Service account impersonation -> HIGH
    imp_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="GenerateAccessToken",
            service_name="iamcredentials.googleapis.com",
            delegation_info=[{"firstPartyPrincipal": {"principalEmail": "alice@example.com"}}],
        )
    )
    assert any(a["alert_type"] == "GCP_SERVICE_ACCOUNT_IMPERSONATION" and a["severity"] == "HIGH" for a in gcp_rules.check([], imp_ev))

    # 6) Cloud Logging sink deletion -> CRITICAL GCP_AUDIT_LOGGING_TAMPERED
    sink_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(method_name="google.logging.v2.ConfigServiceV2.DeleteSink", service_name="logging.googleapis.com")
    )
    assert any(a["alert_type"] == "GCP_AUDIT_LOGGING_TAMPERED" and a["severity"] == "CRITICAL" for a in gcp_rules.check([], sink_ev))

    # 7) Firewall 0.0.0.0/0 (SSH port 22 -> CRITICAL; 443 -> HIGH)
    fw_ssh_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="v1.compute.firewalls.insert",
            service_name="compute.googleapis.com",
            request={"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]},
        )
    )
    assert any(a["alert_type"] == "GCP_FIREWALL_OPEN_TO_INTERNET" and a["severity"] == "CRITICAL" for a in gcp_rules.check([], fw_ssh_ev))

    fw_https_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="v1.compute.firewalls.patch",
            service_name="compute.googleapis.com",
            request={"sourceRanges": ["0.0.0.0/0"], "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]},
        )
    )
    assert any(a["alert_type"] == "GCP_FIREWALL_OPEN_TO_INTERNET" and a["severity"] == "HIGH" for a in gcp_rules.check([], fw_https_ev))

    # 8) Public Cloud Storage exposure (allAuthenticatedUsers / SetIamPolicy) -> CRITICAL
    gcs_pub_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="storage.setIamPermissions",
            service_name="storage.googleapis.com",
            request={"policy": {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}},
        )
    )
    assert any(a["alert_type"] == "GCP_PUBLIC_STORAGE_EXPOSURE" and a["severity"] == "CRITICAL" for a in gcp_rules.check([], gcs_pub_ev))

    # 9) Secret Manager IAM change -> HIGH
    sec_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.cloud.secretmanager.v1.SecretManagerService.SetIamPolicy",
            service_name="secretmanager.googleapis.com",
        )
    )
    assert any(a["alert_type"] == "GCP_SECRET_MANAGER_IAM_CHANGE" and a["severity"] == "HIGH" for a in gcp_rules.check([], sec_ev))

    # 10) Security API disablement -> HIGH
    svc_dis_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.api.serviceusage.v1.ServiceUsage.DisableService",
            service_name="serviceusage.googleapis.com",
            resource_name="projects/123/services/logging.googleapis.com",
        )
    )
    assert any(a["alert_type"] == "GCP_SECURITY_API_DISABLED" and a["severity"] == "HIGH" for a in gcp_rules.check([], svc_dis_ev))

    # 11) Sensitive resource deletion -> HIGH
    del_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(method_name="storage.buckets.delete", service_name="storage.googleapis.com")
    )
    assert any(a["alert_type"] == "GCP_SENSITIVE_RESOURCE_DELETED" and a["severity"] == "HIGH" for a in gcp_rules.check([], del_ev))


# ----------------------------------------------------------------------
# 3. Correlated GCP Rules & Strict Cross-Provider Scoping
# ----------------------------------------------------------------------


def test_gcp_correlated_attack_chains():
    corr = CorrelationEngine()
    base = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)

    # A. Repeated permission-denied burst (5 in 5m)
    burst_alerts = []
    for i in range(5):
        ts = (base + timedelta(seconds=i * 15)).isoformat().replace("+00:00", "Z")
        ev = gcp_normalizer.normalize(
            _make_gcp_audit_log(
                method_name="google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
                service_name="secretmanager.googleapis.com",
                principal="probe@example.com",
                insert_id=f"deny-{i}",
                timestamp=ts,
                status_code=7,
                status_message="PERMISSION_DENIED",
            )
        )
        burst_alerts.extend(corr.process_event(ev))
    assert any(a["alert_type"] == "GCP_REPEATED_PERMISSION_DENIED" for a in burst_alerts)

    # B. SA creation -> Key creation AND IAM change -> sensitive op AND Logging tamper -> sensitive op
    actor = "intruder@example.com"
    sa_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.iam.admin.v1.CreateServiceAccount",
            service_name="iam.googleapis.com",
            principal=actor,
            insert_id="chain-1",
            timestamp=(base + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        )
    )
    iam_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            service_name="cloudresourcemanager.googleapis.com",
            principal=actor,
            insert_id="chain-2",
            timestamp=(base + timedelta(minutes=2)).isoformat().replace("+00:00", "Z"),
            request={"policy": {"bindings": [{"role": "roles/viewer", "members": ["user:intruder@example.com"]}]}},
        )
    )
    log_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.logging.v2.ConfigServiceV2.DeleteSink",
            service_name="logging.googleapis.com",
            principal=actor,
            insert_id="chain-3",
            timestamp=(base + timedelta(minutes=3)).isoformat().replace("+00:00", "Z"),
        )
    )
    key_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.iam.admin.v1.CreateServiceAccountKey",
            service_name="iam.googleapis.com",
            principal=actor,
            insert_id="chain-4",
            timestamp=(base + timedelta(minutes=4)).isoformat().replace("+00:00", "Z"),
        )
    )

    corr.process_event(sa_ev)
    corr.process_event(iam_ev)
    corr.process_event(log_ev)
    final_alerts = corr.process_event(key_ev)
    types = {a["alert_type"] for a in final_alerts}
    assert "GCP_SA_CREATED_THEN_KEY_CREATED" in types
    assert "GCP_PRIV_OR_IAM_THEN_SENSITIVE_ACTIVITY" in types
    assert "GCP_LOGGING_CHANGE_THEN_SENSITIVE_OP" in types


def test_unrelated_aws_and_gcp_identities_do_not_correlate_without_linked_identity():
    corr = CorrelationEngine()
    base = datetime(2026, 12, 1, 16, 0, 0, tzinfo=timezone.utc)

    # AWS ConsoleLogin for username "shared-admin" without linked_identity_id
    aws_ev = {
        "provider": "AWS",
        "account_id": "111122223333",
        "username": "shared-admin",
        "event_name": "ConsoleLogin",
        "event_type": "LOGIN",
        "source_ip": "198.51.100.5",
        "timestamp": base.isoformat().replace("+00:00", "Z"),
        "action_status": "SUCCESS",
        "raw_log": {},
    }
    # Separate GCP activity for same username "shared-admin" and same IP, WITHOUT linked_identity_id
    gcp_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="google.iam.admin.v1.CreateServiceAccount",
            service_name="iam.googleapis.com",
            principal="shared-admin",
            caller_ip="198.51.100.5",
            timestamp=(base + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
        )
    )

    assert corr.process_event(aws_ev) == []
    gcp_alerts = corr.process_event(gcp_ev)
    assert all(a["alert_type"] != "MULTIPLE_PROVIDER_LOGIN" for a in gcp_alerts)

    # Now verify cross-project isolation inside GCP: same username in project-A and project-B must NOT merge bursts
    for idx in range(3):
        corr.process_event(
            gcp_normalizer.normalize(
                _make_gcp_audit_log(
                    method_name="SetIamPolicy",
                    project_id="project-a",
                    principal="shared-admin",
                    insert_id=f"pa-{idx}",
                    timestamp=(base + timedelta(minutes=2, seconds=idx)).isoformat().replace("+00:00", "Z"),
                    status_code=7,
                )
            )
        )
    alerts_b = []
    for idx in range(3):
        alerts_b.extend(
            corr.process_event(
                gcp_normalizer.normalize(
                    _make_gcp_audit_log(
                        method_name="SetIamPolicy",
                        project_id="project-b",
                        principal="shared-admin",
                        insert_id=f"pb-{idx}",
                        timestamp=(base + timedelta(minutes=2, seconds=10 + idx)).isoformat().replace("+00:00", "Z"),
                        status_code=7,
                    )
                )
            )
        )
    assert all(a["alert_type"] != "GCP_REPEATED_PERMISSION_DENIED" for a in alerts_b)

    # Now test with LOGIN_SUCCESS events sharing username/IP WITHOUT linked_identity_id
    aws_login = {
        "provider": "AWS",
        "account_id": "111122223333",
        "username": "shared-admin",
        "event_name": "ConsoleLogin",
        "event_type": "LOGIN_SUCCESS",
        "source_ip": "198.51.100.5",
        "timestamp": base.isoformat().replace("+00:00", "Z"),
        "action_status": "SUCCESS",
        "raw_log": {},
    }
    gcp_login = {
        **gcp_normalizer.normalize(
            _make_gcp_audit_log(
                method_name="google.iam.admin.v1.SignIn",
                service_name="iam.googleapis.com",
                principal="shared-admin",
                caller_ip="198.51.100.5",
                timestamp=(base + timedelta(minutes=1)).isoformat().replace("+00:00", "Z"),
            )
        ),
        "event_type": "LOGIN_SUCCESS",
    }
    assert corr.process_event(aws_login) == []
    assert all(a["alert_type"] != "MULTIPLE_PROVIDER_LOGIN" for a in corr.process_event(gcp_login))

    # With explicit linked_identity_id across AWS + GCP LOGIN_SUCCESS, MULTIPLE_PROVIDER_LOGIN MUST trigger
    aws_fed = {**aws_login, "linked_identity_id": "corp-sso-999"}
    gcp_fed = {
        **gcp_login,
        "username": "federated-user@example.com",
        "linked_identity_id": "corp-sso-999",
        "timestamp": (base + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
    }
    corr.process_event(aws_fed)
    fed_alerts = corr.process_event(gcp_fed)
    assert any(a["alert_type"] == "MULTIPLE_PROVIDER_LOGIN" for a in fed_alerts)


# ----------------------------------------------------------------------
# 4. GCP Risk Scoring Tiers (LOW=0, MEDIUM=40, HIGH=70, CRITICAL=90+)
# ----------------------------------------------------------------------


def test_gcp_risk_engine_tiers():
    engine = RiskEngine()

    low_ev = gcp_normalizer.normalize(_make_gcp_audit_log(method_name="CreateProject"))
    low_risk = engine.calculate_risk(low_ev, [])
    assert low_risk["score"] == 0
    assert low_risk["level"] == "LOW"

    med_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            request={"policy": {"bindings": [{"role": "roles/viewer", "members": ["user:a@b.com"]}]}},
        )
    )
    med_alerts = gcp_rules.check([], med_ev)
    med_risk = engine.calculate_risk(med_ev, med_alerts)
    assert med_risk["score"] == 40
    assert med_risk["level"] == "MEDIUM"

    high_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(method_name="google.iam.admin.v1.CreateServiceAccountKey", service_name="iam.googleapis.com")
    )
    high_alerts = gcp_rules.check([], high_ev)
    high_risk = engine.calculate_risk(high_ev, high_alerts)
    assert high_risk["score"] == 70
    assert high_risk["level"] == "HIGH"

    crit_ev = gcp_normalizer.normalize(
        _make_gcp_audit_log(
            method_name="SetIamPolicy",
            request={"policy": {"bindings": [{"role": "roles/owner", "members": ["user:bad@b.com"]}]}},
        )
    )
    crit_alerts = gcp_rules.check([], crit_ev)
    crit_risk = engine.calculate_risk(crit_ev, crit_alerts)
    assert crit_risk["score"] >= 90
    assert crit_risk["level"] == "CRITICAL"
