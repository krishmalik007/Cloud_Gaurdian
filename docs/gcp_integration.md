# Cloud Guardian — Google Cloud Platform (GCP) Integration Guide

Cloud Guardian supports multi-cloud security monitoring across **AWS** (CloudTrail S3/SQS) and **GCP** (Cloud Audit Logs via Cloud Logging API v2). Both collectors operate independently and can run in **AWS-only**, **GCP-only**, or **simultaneous AWS + GCP** modes.

---

## 1. Multi-Cloud Architecture

```text
  +-----------------------------+         +-----------------------------------+
  |            AWS              |         |                GCP                |
  | CloudTrail -> S3 / SQS      |         | Cloud Audit Logs (Logging API v2) |
  +--------------+--------------+         +-----------------+-----------------+
                 |                                          |
   AWSSQSConsumer / S3Service                GCPLoggingCollectorService
   (s3_checkpoint_repository)                (gcp_checkpoint_repository)
                 |                                          |
                 +------------------+    +------------------+
                                    |    |
                                    v    v
                         Kafka Topic (`KAFKA_TOPIC`)
                                    |
                                    v
                          KafkaConsumerService
                                    |
                                    v
                              LogProcessor
                       +------------+------------+
                       |                         |
                       v                         v
            NormalizerFactory          IncidentPipeline
         (AWS / Azure / GCP)      (Threat -> Scoped Correlation -> Risk -> Alert)
                       |                         |
                       v                         v
               EventRepository           IncidentRepository
              (OpenSearch `events`)    (OpenSearch `incidents`)
                                    |
                                    v
                         FastAPI + React Dashboard
                (Global & Provider/Project-Scoped Filtering)
```

### Design Guarantees
- **AWS Compatibility:** `GCP_ENABLED=False` by default. Disabling GCP leaves AWS behavior unchanged; a failure in either cloud collector does not stop the other.
- **No Static Keys:** Uses Application Default Credentials (`google.auth.default()`) with service account impersonation. Do not create or commit JSON service account private keys.
- **Reliable Checkpointing:** `GCPCheckpointRepository` uses OpenSearch (`cloudguardian_gcp_checkpoints`, `cloudguardian_gcp_processed_events`) with an atomic local disk fallback (`backend/data/gcp_checkpoints.json`, gitignored). Checkpoints advance **only** up to the last contiguous Kafka-confirmed message callback after `flush(timeout=10)`.
- **Provider-Scoped Correlation:** `EventStore` scopes recent correlation state by `(provider, account_id/project_id, username)`. Cross-cloud correlation (`MULTIPLE_PROVIDER_LOGIN`) requires an explicit `linked_identity_id` or `federated_identity`.

---

## 2. GCP Prerequisites & Authentication (ADC Impersonation)

### Required APIs & IAM Roles
1. Enable APIs on your target GCP project:
   - `logging.googleapis.com` (Cloud Logging API)
   - `iamcredentials.googleapis.com` (IAM Service Account Credentials API)
2. Service Account (example: `cloudguardian-gcp-collector@<PROJECT_ID>.iam.gserviceaccount.com`):
   - Grant **`roles/logging.viewer`** (Logs Viewer) on the target project.
   - Grant the authorized operator **`roles/iam.serviceAccountTokenCreator`** on the collector service account so ADC impersonation works without downloading a private key file.

### Configure ADC on Windows (PowerShell)

```powershell
gcloud auth application-default login `
  --impersonate-service-account="cloudguardian-gcp-collector@<PROJECT_ID>.iam.gserviceaccount.com"
```

---

## 3. Environment Configuration (`backend/.env`)

GCP is disabled by default. Add these variables to `backend/.env` only when enabling GCP (never commit `.env`):

| Variable | Default | Description |
|---|---|---|
| `AWS_SQS_ENABLED` | `True` | Toggle AWS SQS CloudTrail consumer (`False` for GCP-only mode) |
| `GCP_ENABLED` | `False` | Enable periodic GCP Cloud Logging collection |
| `GCP_PROJECT_ID` | `None` | Target GCP project ID (required when `GCP_ENABLED=True`) |
| `GCP_POLL_INTERVAL_SECONDS` | `30` | Poll interval in seconds (`5`–`3600`) |
| `GCP_INITIAL_LOOKBACK_MINUTES` | `5` | Initial lookback window when no checkpoint exists (`1`–`10080`) |
| `GCP_LOOKBACK_OVERLAP_SECONDS` | `60` | Timestamp overlap for delayed Cloud Logging delivery (`0`–`600`) |
| `GCP_PAGE_SIZE` | `100` | Entries requested per Cloud Logging API page (`1`–`1000`) |
| `GCP_MAX_RETRIES` | `5` | Max retries for `429`/quota/`503`/timeout errors (`0`–`20`) |
| `GCP_RETRY_BACKOFF_SECONDS` | `2.0` | Base exponential backoff delay with jitter (`0.5`–`60.0`) |
| `GCP_REQUEST_TIMEOUT_SECONDS` | `30` | Timeout per Cloud Logging API request (`5`–`300`) |
| `GCP_COLLECT_ADMIN_ACTIVITY` | `True` | Collect `cloudaudit.googleapis.com/activity` |
| `GCP_COLLECT_SYSTEM_EVENT` | `True` | Collect `cloudaudit.googleapis.com/system_event` |
| `GCP_COLLECT_POLICY_DENIED` | `True` | Collect `cloudaudit.googleapis.com/policy` |
| `GCP_COLLECT_DATA_ACCESS` | `False` | Collect `cloudaudit.googleapis.com/data_access` (opt-in; high volume) |

### Cost & Quota Guidance
- `Admin Activity` and `System Event` audit logs are enabled and included in GCP without per-log ingestion surcharges.
- `GCP_COLLECT_DATA_ACCESS` remains **`False` by default** because Data Access logs must be explicitly enabled in GCP Audit Configs and can generate significant logging volume and quota usage (`ResourceExhausted` / HTTP 429).

---

## 4. Detection Rules, Audit Categories & Coverage Matrix

Routine administrative events (e.g. `CreateProject`, `CreateServiceAccount` alone, read-only `get`/`list` discovery calls, or Google-managed background service actions) are classified as `INFORMATIONAL` and stored in `events` **without** generating false-positive incidents.

| Alert Type | Severity | Primary GCP Method / Signal | Audit Log Stream | Limitation / Prerequisite |
|---|---|---|---|---|
| `GCP_IAM_PRIVILEGE_ESCALATION` | `CRITICAL` / `HIGH` | `SetIamPolicy` granting `roles/owner`, `organizationAdmin`, or `*admin*` roles | Admin Activity | Evaluates bindings / `bindingDeltas` in request/serviceData |
| `GCP_IAM_POLICY_CHANGED` | `MEDIUM` | Non-privileged `SetIamPolicy`, `CreateRole`, `UpdateRole`, `DeleteRole` | Admin Activity | Custom role permission impact requires external IAM inspection |
| `GCP_PUBLIC_IAM_ACCESS` | `CRITICAL` | `SetIamPolicy` adding `allUsers` or `allAuthenticatedUsers` | Admin Activity | Project/resource IAM only |
| `GCP_PUBLIC_STORAGE_EXPOSURE` | `CRITICAL` / `HIGH` | Storage IAM `allUsers`/`allAuthenticatedUsers`, or `publicAccessPrevention` set to `inherited` / disabling UBLA | Admin Activity | Bucket-level configuration changes |
| `GCP_SERVICE_ACCOUNT_KEY_CREATED` | `HIGH` | `google.iam.admin.v1.CreateServiceAccountKey` | Admin Activity | Detects creation even on non-user SAs |
| `GCP_SERVICE_ACCOUNT_KEY_DELETED` | `MEDIUM` | `google.iam.admin.v1.DeleteServiceAccountKey` | Admin Activity | Informational security hygiene signal |
| `GCP_SERVICE_ACCOUNT_IMPERSONATION` | `HIGH` / `MEDIUM` | `GenerateAccessToken`, `GenerateIdToken`, `SignBlob`, `SignJwt`, or `serviceAccountDelegationInfo` | Data Access / Admin Activity | Token minting (`iamcredentials.googleapis.com`) typically emits **Data Access** logs unless caller also triggers delegation in Admin Activity |
| `GCP_AUDIT_LOGGING_TAMPERED` | `CRITICAL` / `MEDIUM` | `DeleteSink`, `UpdateSink`, exclusion rules, or `auditConfigs` changes in `SetIamPolicy` | Admin Activity | Detects sink/exclusion/auditConfig modification |
| `GCP_FIREWALL_OPEN_TO_INTERNET` | `CRITICAL` / `HIGH` | `compute.firewalls.insert/patch/update` allowing `0.0.0.0/0` or `::/0` (`CRITICAL` on ports `22`, `3389`, `0-65535`, or `all`) | Admin Activity | Does not evaluate GCP organization firewall hierarchies separately |
| `GCP_SECRET_MANAGER_IAM_CHANGE` | `HIGH` | `secretmanager.*.SetIamPolicy`, `DestroySecretVersion`, `DisableSecretVersion`, `DeleteSecret` | Admin Activity | `AccessSecretVersion` data reads require Data Access logs |
| `GCP_SECURITY_API_DISABLED` | `HIGH` / `MEDIUM` | `ServiceUsage.DisableService` (especially logging, KMS, SCC, IAM, Secret Manager) | Admin Activity | Project-level service disablement |
| `GCP_SENSITIVE_RESOURCE_DELETED` | `HIGH` | `DeleteProject`, `storage.buckets.delete`, `DestroyCryptoKeyVersion`, `sql.instances.delete`, `compute.firewalls.delete` | Admin Activity | Immediate deletion event |
| `GCP_REPEATED_PERMISSION_DENIED` | `HIGH` | 5+ denied requests (`status.code` 7/16, `POLICY_DENIED`, or failure) by same scoped actor within window | Policy Denied / Admin Activity | Requires scoped actor identity |
| `GCP_SA_CREATED_THEN_KEY_CREATED` | `HIGH` | `CreateServiceAccount` followed by `CreateServiceAccountKey` by same actor | Admin Activity | Within correlation window |
| `GCP_PRIV_OR_IAM_THEN_SENSITIVE_ACTIVITY` | `HIGH` | IAM mutation followed by sink/firewall/secret/key/bucket/project sensitive op | Admin Activity | Within correlation window |
| `GCP_LOGGING_CHANGE_THEN_SENSITIVE_OP` | `CRITICAL` | Logging sink/exclusion change followed by sensitive operation | Admin Activity | Within correlation window |
| `GCP_MULTIPLE_SUSPICIOUS_OPS` | `HIGH` | Threshold count of suspicious non-read-only operations by same scoped actor | Admin Activity / Policy Denied | Excludes routine read-only discovery |
| `MULTIPLE_PROVIDER_LOGIN` | `HIGH` | `LOGIN_SUCCESS` across >=2 providers only when `linked_identity_id` / `federated_identity` matches | Cross-Cloud | Never joins AWS/GCP merely on username or IP |

---

## 5. Multi-Cloud API & UI Additions

### Backend Endpoints (Authenticated `ADMIN` / `ANALYST`)
- `GET /events/search` and `GET /events/stats`: accept optional `provider`, `project_id`, `service_name`.
- `GET /incidents/search`: accepts optional `provider` and `project_id`.
- `GET /dashboard/summary`, `/dashboard/risk-distribution`, `/dashboard/recent-incidents`: accept optional `provider`.
- `GET /dashboard/service-stats?provider=...`: top active services by provider.
- `GET /dashboard/threat-categories?provider=...`: alert category breakdown by provider.
- `GET /dashboard/collectors`: non-secret runtime health for AWS (S3/SQS) and GCP collectors.
- `GET /health/`: adds non-secret `collectors` summary (`aws_sqs_enabled`, `aws_s3_enabled`, `gcp_enabled`, `gcp_status`).

### OpenSearch Index Mappings
Non-destructive `put_mapping` updates add `project_id`, `service_name`, `resource`, `log_name`, `log_category`, `action_status`, and `provider_severity` to `events`, and `project_id`, `service_name`, `resource`, `event_name`, `region`, `source_ip`, `action_status` to `incidents`. Existing indices and historical AWS documents are preserved.

### Docker & ADC Credentials Strategy (No Key Copies)
Do **not** `COPY` credentials into Docker images. If running the backend in Docker with live GCP collection, mount your read-only host `gcloud` ADC directory into the container and set `GOOGLE_APPLICATION_CREDENTIALS` inside container runtime environment (note: host ADC impersonation refreshes via `gcloud` / OAuth refresh token; if using containerized `gcloud`, test ADC token minting from inside the container first). For local Windows development, run Uvicorn natively in `backend\venv` where your Windows `gcloud` ADC impersonation is already active.

---

## 6. Running & Testing on Windows (PowerShell)

### Offline Automated Regression & GCP Tests (Safe — Mocked / Isolated `tmp_path`)
```powershell
Set-Location backend
.\venv\Scripts\python.exe -m pytest `
  test_alert_engine_uuid.py test_auth.py test_aws_normalizer.py `
  test_azure_normalizer.py test_cloudtrail_s3_ingestion.py test_dashboard_stats.py `
  test_factory.py test_gcp_normalizer.py test_incident_repository.py `
  test_jwt_secret_validation.py test_opensearch_client_config.py test_redaction.py `
  test_security_hardening.py test_security_hardening_batch3.py test_websocket.py `
  tests/ -q --tb=short
```

### Frontend Lint & Production Build
```powershell
Set-Location frontend
npm run lint
npm run build
```

### Running Full Stack Locally (When Live Infrastructure Is Started)
```powershell
# Terminal 1: Infrastructure
docker compose up -d

# Terminal 2: Backend (PowerShell)
Set-Location backend
.\venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 3: Frontend (PowerShell)
Set-Location frontend
npm run dev
```

---

## 7. Known Limitations & Rollback

### Known Limitations
- **Data Access Audit Logs:** Disabled by default (`GCP_COLLECT_DATA_ACCESS=False`). Methods logged only under Data Access (e.g., GCS object reads, Secret Manager `AccessSecretVersion`, many `GenerateAccessToken` calls) will not appear unless Data Access logging is enabled both in GCP IAM Audit Configs and in `backend/.env`.
- **Historical Data vs. Additive Mapping Fields:** Pre-existing AWS documents indexed before this update do not automatically gain `service_name` or `project_id`; provider-level filtering on `provider.keyword` continues to work across all historical AWS records.

### Safe Rollback
1. **Disable GCP Immediately (No Data Loss):** Set `GCP_ENABLED=False` in `backend/.env` and restart FastAPI. AWS SQS/S3 ingestion, Kafka, OpenSearch, and React continue in AWS-only mode.
2. **Code Rollback:** Switch back to `main` (`git checkout main`) without deleting OpenSearch indices or Kafka topics. Any additive OpenSearch mapping fields (`project_id`, `service_name`, etc.) are backward-compatible and ignored by older queries; `cloudguardian_gcp_checkpoints` and `cloudguardian_gcp_processed_events` can remain untouched or be archived safely.
