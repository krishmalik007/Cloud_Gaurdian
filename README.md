# Cloud Guardian

**Multi-Cloud Security Monitoring, Threat Detection and Incident Management Platform**

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Problem Statement](#problem-statement)
3. [Project Objectives](#project-objectives)
4. [Key Features](#key-features)
5. [Technology Stack](#technology-stack)
6. [System Architecture](#system-architecture)
7. [End-to-End Workflow](#end-to-end-workflow)
8. [AWS Integration](#aws-integration)
9. [GCP Integration](#gcp-integration)
10. [Security Detection and Risk Scoring](#security-detection-and-risk-scoring)
11. [Repository Structure](#repository-structure)
12. [Prerequisites](#prerequisites)
13. [Installation and Setup](#installation-and-setup)
14. [AWS Cloud Setup](#aws-cloud-setup)
15. [GCP Cloud Setup](#gcp-cloud-setup)
16. [Running Cloud Guardian](#running-cloud-guardian)
17. [Live Testing and Demonstration](#live-testing-and-demonstration)
18. [Dashboard Features](#dashboard-features)
19. [API Documentation](#api-documentation)
20. [Testing and Validation](#testing-and-validation)
21. [Security Considerations](#security-considerations)
22. [Cost Considerations](#cost-considerations)
23. [Known Limitations](#known-limitations)
24. [Troubleshooting](#troubleshooting)
25. [Project Status](#project-status)
26. [Author and License](#author-and-license)

---

## Project Overview

Cloud Guardian is a multi-cloud security monitoring, threat detection, event correlation, risk scoring, and incident management platform that monitors **Amazon Web Services (AWS)** and **Google Cloud Platform (GCP)** from a unified Security Operations Center (SOC) dashboard.

It independently collects **AWS CloudTrail** logs (via S3 archives and EventBridge-to-SQS queues) and **GCP Cloud Audit Logs** (via the Cloud Logging API using keyless Application Default Credentials impersonation), streams them through **Apache Kafka**, normalizes events into a unified security schema, evaluates threat intelligence, correlation rules, and quantitative risk scores (`0–100`), persists telemetry and incidents in **OpenSearch**, and delivers searchable analytics and live incident updates through a **FastAPI** backend and **React** dashboard.

---

## Problem Statement

Security teams operating across multiple cloud providers face recurring operational challenges:

- **Fragmented cloud security logs:** AWS CloudTrail and GCP Cloud Audit Logs reside in separate consoles, buckets, queues, and APIs.
- **Incompatible log schemas:** AWS (`userIdentity`, `eventSource`, `eventName`, `awsRegion`) and GCP (`protoPayload`, `serviceName`, `methodName`, `authorizationInfo`) represent actors, actions, and targets differently.
- **Manual security monitoring:** Reviewing raw audit streams manually across accounts and projects delays detection of high-risk changes such as IAM privilege escalation or audit-trail tampering.
- **Duplicate security events:** Overlapping delivery channels (e.g., AWS EventBridge/SQS plus CloudTrail S3) or collector restarts can re-ingest identical records without checkpointing and event-level deduplication.
- **Lack of centralized visibility:** Teams need a single dashboard capable of filtering across all clouds or isolating a specific provider, project, or cloud service.
- **Cross-provider correlation complexity:** Correlating sequences of suspicious actions requires provider- and account/project-scoped state to detect real attack chains without mixing unrelated users across clouds.

---

## Project Objectives

- **Centralized multi-cloud monitoring:** Monitor AWS and GCP independently or simultaneously within a single platform.
- **Near-real-time cloud log ingestion:** Poll EventBridge-fed SQS queues, CloudTrail S3 archives, and the GCP Cloud Logging API continuously.
- **Unified security event normalization:** Transform provider-specific audit payloads into a consistent schema while preserving redacted raw logs.
- **Security threat identification:** Match indicators of compromise (IPs, domains, watchlisted users) and evaluate suspicious API activity.
- **Risk-based event classification:** Compute quantitative risk scores (`0–100`) and severity levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Security event correlation:** Detect multi-step sequences within bounded time windows scoped by `(provider, account/project, identity)`.
- **Automated incident generation:** Separate routine informational telemetry (`events` index) from actionable security incidents (`incidents` index) to reduce alert fatigue.
- **Centralized security visualization:** Present executive metrics, cloud service activity, risk breakdowns, event drawers, and triage workflows in a React SOC interface.

---

## Key Features

Implemented and verified in the current codebase:

- **AWS CloudTrail monitoring:** Dual ingestion supporting real-time EventBridge → SQS events and periodic S3 `.json.gz` archive polling.
- **AWS S3-based log ingestion:** Multi-region S3 prefix discovery, size-capped gzip decompression (`50 MB` limit), ETag tracking, and configurable polling intervals.
- **AWS SQS-based log ingestion:** 20-second long-polling SQS consumer deleting messages only after Kafka delivery acknowledgment.
- **GCP Cloud Logging API integration:** Keyless Cloud Audit Log polling via Application Default Credentials (ADC) with Service Account impersonation.
- **Simultaneous AWS and GCP monitoring:** Independent collector threads allowing AWS-only, GCP-only, or concurrent AWS + GCP execution with failure isolation between collectors.
- **Kafka-based event processing:** Durable broker decouples collection from processing on the `cloud_logs` topic with manual offset commits after persistence.
- **Unified event normalization:** `AWSNormalizer` and `GCPNormalizer` map provider payloads to consistent fields (`provider`, `service_name`, `project_id`, `event_name`, `event_type`, `username`, `source_ip`, `region`, `resource`, `timestamp`, `action_status`) and redact sensitive fields prior to logging/storage.
- **Threat detection:** Local Threat Intelligence IOC matching (`threat_service`) for malicious IPs, domains, and monitored users.
- **Provider-scoped event correlation:** Sliding-window `EventStore` scopes events by `(provider, account_id/project_id, username)` and runs provider-appropriate rule modules, requiring an explicit `linked_identity_id` or `federated_identity` before correlating identities across clouds.
- **Risk scoring & automated incident generation:** Combines alert severities and IOC weights (`0–100`), routing high-signal detections to OpenSearch `incidents` and routine activity solely to OpenSearch `events`.
- **Duplicate event prevention & persistent checkpointing:** OpenSearch-backed checkpoint and processed-event indices with atomic local JSON fallbacks (`backend/data/s3_checkpoints.json`, `backend/data/gcp_checkpoints.json`) plus bounded retries and historical replay protection (`24h` S3 lookback when backfill is disabled; bounded initial GCP lookback).
- **OpenSearch storage & multi-cloud analytics:** Indexed event/incident search, paginated queries (`from + size <= 10000`), disjoint legacy-compatible AWS/GCP service analytics (`service_name` and historical `raw_log.eventSource`), and `Unclassified` record accounting.
- **Collector health monitoring:** `/health/` and `/dashboard/collectors` expose Kafka, OpenSearch, AWS SQS/S3, and GCP collector status, poll timestamps, error counts, and checkpoint storage mode without leaking secrets.
- **Authentication & Security Hardening:** JWT access/refresh tokens (`HS256`, minimum 32-character secret enforcement), Bcrypt password hashing, role-based access control (`ADMIN`, `ANALYST`), `slowapi` rate limiting on `/auth/*`, and security HTTP headers.
- **Real-time WebSocket updates:** Authenticated `/ws/dashboard` WebSocket pushes newly elevated incidents to connected dashboard clients.
- **Persistence reliability & failed-event quarantine:** Transient OpenSearch errors trigger bounded retries and Kafka partition cursor rewind (`seek()` without committing); permanent indexing errors write durable fsync-backed records to `backend/data/quarantine/failed_events.jsonl` before committing.

---

## Technology Stack

| Layer | Verified Technology |
|---|---|
| Frontend | React 19, Vite 8, Tailwind CSS 4, TanStack React Query 5, React Router 7, Axios, Framer Motion, React Hook Form, Zod |
| Visualization | Chart.js 4 (`react-chartjs-2` 5) |
| Backend | FastAPI, Uvicorn |
| Programming Language | Python 3.13 (3.11+ compatible) |
| Message Streaming | Apache Kafka 3.9.1 (KRaft mode), `confluent-kafka` |
| Search & Storage | OpenSearch 2.11.1 (`opensearch-py`) |
| Authentication & Security | PyJWT, Passlib, Bcrypt, SlowAPI |
| Cloud Integration (AWS) | AWS CloudTrail, Amazon S3, Amazon SQS, Amazon EventBridge, Boto3 |
| Cloud Integration (GCP) | GCP Cloud Audit Logs, Cloud Logging API v2 (`google-cloud-logging`), Google Auth ADC (`google-auth`) |
| Containerization | Docker & Docker Compose |
| Backend Testing | Pytest, AnyIO, HTTPX, Starlette TestClient |
| Frontend Tooling | Oxlint, Vite build |

---

## System Architecture

```mermaid
flowchart TD
    subgraph AWS["Amazon Web Services"]
        CT["AWS CloudTrail"]
        S3["Amazon S3 Bucket (.json.gz)"]
        EB["Amazon EventBridge -> SQS Queue"]
        CT --> S3
        CT --> EB
    end

    subgraph GCP["Google Cloud Platform"]
        CAL["GCP Cloud Audit Logs<br/>(Admin Activity, System Event, Policy Denied)"]
        CLA["Cloud Logging API v2<br/>(ADC + Service Account Impersonation)"]
        CAL --> CLA
    end

    S3 --> S3C["CloudTrailS3IngestionService"]
    EB --> SQSC["AWSSQSConsumer"]
    CLA --> GCPC["GCPLoggingCollectorService"]

    S3CK["S3 Checkpoint Repository<br/>(OpenSearch + s3_checkpoints.json)"]
    GCPCK["GCP Checkpoint Repository<br/>(OpenSearch + gcp_checkpoints.json)"]

    S3C <--> S3CK
    SQSC <--> S3CK
    GCPC <--> GCPCK

    S3C --> KP["Kafka Topic: cloud_logs"]
    SQSC --> KP
    GCPC --> KP

    KP --> KC["KafkaConsumerService<br/>(Manual Commit / Partition Seek Rewind)"]
    KC --> LP["LogProcessor"]
    LP --> NF["NormalizerFactory<br/>(AWSNormalizer / GCPNormalizer)"]
    NF --> US["Unified Event Schema + Sensitive Data Redaction"]
    US --> TI["Threat Intel Service (IOC Lookup)"]
    TI --> CE["Scoped CorrelationEngine<br/>((provider, account/project, user) + linked_identity_id)"]
    CE --> RE["RiskEngine (0-100 Score & Severity)"]
    RE --> IP["IncidentPipeline Decision"]

    IP -->|Routine / Low Risk| OSE["OpenSearch: events index"]
    IP -->|Elevated Security Incident| AE["AlertEngine"]
    AE --> OSI["OpenSearch: incidents index"]
    AE --> WS["WebSocket Manager (/ws/dashboard)"]
    KC -->|Permanent Persistence Error| Q["Local Quarantine<br/>(failed_events.jsonl)"]

    OSE --> API["FastAPI REST API (Port 8000, JWT + RBAC)"]
    OSI --> API
    WS --> UI["React + Chart.js SOC Dashboard (Port 5173)"]
    API --> UI
```

---

## End-to-End Workflow

1. **AWS Ingestion:**
   - **EventBridge → SQS path (`AWSSQSConsumer`):** Long-polls SQS (`WaitTimeSeconds=20`), validates and sanitizes each event, publishes to Kafka `cloud_logs`, flushes with delivery callback verification (`flush(timeout=10)`), records deduplication checkpoints, and only then deletes the SQS message.
   - **S3 Archive path (`CloudTrailS3IngestionService`):** Scans configured CloudTrail S3 prefixes, skips already checkpointed files and historical files older than `CLOUDTRAIL_S3_LOOKBACK_HOURS` when backfill is disabled, streams `.json.gz` records safely, deduplicates overlapping SQS events by `eventID`, publishes unrecorded events to Kafka, and updates `s3_checkpoint_repository` after delivery confirmation.
2. **GCP Ingestion (`GCPLoggingCollectorService`):**
   - Authenticates via `google.auth.default()` (ADC with Service Account impersonation), queries Cloud Logging API v2 using configured category filters and monotonic checkpoint timestamps (with bounded overlap for delayed log arrival), verifies deterministic `gcp-<sha256>` event IDs against `GCPCheckpointRepository`, publishes to Kafka `cloud_logs`, flushes with callback verification, and advances checkpoints **only** up to the last contiguous confirmed event.
3. **Shared Processing Pipeline (`KafkaConsumerService` → `LogProcessor` → `IncidentPipeline`):**
   - Consumes messages from `cloud_logs` and routes each payload through `NormalizerFactory` (`AWSNormalizer` or `GCPNormalizer`), extracting normalized fields (`service_name`, `project_id`, `event_name`, `username`, `source_ip`, `region`, `resource`, `timestamp`) and redacting secrets.
   - Runs IOC matching (`threat_service`), scoped correlation (`CorrelationEngine`), and risk calculation (`RiskEngine`, capped at `100`).
   - Stores every processed telemetry event in OpenSearch `events`. If elevated to an incident (`_should_generate_incident`), generates an incident via `AlertEngine`, persists it in OpenSearch `incidents`, and broadcasts a notification over `/ws/dashboard`.
   - Commits the Kafka offset only after required OpenSearch writes succeed (or after durable local quarantine on permanent failure); transient persistence failures rewind the partition offset (`seek()`) without committing.
4. **Visualization & Investigation:**
   - Analysts authenticate via JWT and inspect global or provider-filtered metrics, active cloud services, threat categories, events, and incidents in the React UI (`http://localhost:5173`).

---

## AWS Integration

- **Log Source:** AWS CloudTrail management events written to Amazon S3 and optionally streamed in near-real time via Amazon EventBridge to Amazon SQS.
- **Dual Collectors:**
  - `AWSSQSConsumer` (`backend/app/services/aws_sqs_consumer.py`): Long-polling consumer using `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, and `AWS_SQS_QUEUE_URL`.
  - `CloudTrailS3IngestionService` (`backend/app/services/cloudtrail_s3_service.py`): Supports dedicated S3 credentials, a named AWS CLI profile (`CLOUDTRAIL_S3_AWS_PROFILE`), or the standard `boto3` credential chain.
- **Checkpoints & Historical Replay Protection:**
  - Processed S3 object keys/ETags and CloudTrail `eventID`s are persisted in OpenSearch (`cloudguardian_s3_checkpoints`, `cloudguardian_processed_events`) and cached atomically in `backend/data/s3_checkpoints.json`.
  - With `CLOUDTRAIL_S3_BACKFILL_ENABLED=False` (default), scans inspect only objects modified within the last `CLOUDTRAIL_S3_LOOKBACK_HOURS` (`24` hours by default), preventing old log floods.
- **S3 / SQS Overlap Deduplication:** If SQS delivers an event before its CloudTrail `.json.gz` batch archive arrives in S3, the S3 poller checks `eventID` against processed checkpoints and skips duplicate publishing.
- **AWS Service Analytics:** `AWSNormalizer` extracts `service_name` directly from CloudTrail `eventSource` (`sts.amazonaws.com`, `s3.amazonaws.com`, `iam.amazonaws.com`, etc.), while `EventRepository.get_event_stats()` also aggregates legacy historical events containing `raw_log.eventSource` without double-counting records that have both fields.

---

## GCP Integration

- **Log Source:** Google Cloud Audit Logs read from the **Cloud Logging API v2** via `google-cloud-logging`.
- **Keyless Authentication:** Uses Application Default Credentials (`google.auth.default()`) paired with Service Account impersonation (`gcloud auth application-default login --impersonate-service-account=...`). Static service account JSON keys are neither required nor recommended.
- **Permissions Required:** `roles/logging.viewer` on the target GCP project for the collector service account, and `roles/iam.serviceAccountTokenCreator` for the authorized developer account on that service account.
- **Polling & Normalization:** `GCPLoggingCollectorService` polls at `GCP_POLL_INTERVAL_SECONDS` (default `30s`) with bounded exponential backoff + jitter retries on `429`/transient errors. `GCPNormalizer` maps `protoPayload.serviceName`, `methodName`, `authenticationInfo.principalEmail`, `requestMetadata.callerIp`, `resourceName`, `authorizationInfo`, and original Cloud Audit UTC timestamps into the unified schema.
- **Independent Checkpointing & Deduplication:** `GCPCheckpointRepository` stores project watermarks (`cloudguardian_gcp_checkpoints`) and processed `gcp-<sha256>` event IDs (`cloudguardian_gcp_processed_events`) in OpenSearch, backed by an atomic local fallback cache at `backend/data/gcp_checkpoints.json` with startup reconciliation.

### Supported GCP Audit Log Categories

| Audit Log Category | Default State | Environment Flag | Notes |
|---|---|---|---|
| **Admin Activity** | Enabled | `GCP_COLLECT_ADMIN_ACTIVITY=True` | Captures configuration/admin writes (project labels, IAM changes, service accounts) with zero extra Cloud Logging ingestion charge |
| **System Event** | Enabled | `GCP_COLLECT_SYSTEM_EVENT=True` | Captures GCP-initiated infrastructure/system administrative actions |
| **Policy Denied** | Enabled | `GCP_COLLECT_POLICY_DENIED=True` | Captures VPC Service Controls / IAM policy denial audit records |
| **Data Access** | Disabled | `GCP_COLLECT_DATA_ACCESS=False` | Disabled by default to prevent high-volume ingestion and unexpected GCP Cloud Logging billing |

> **Scope Note:** Because GCP Data Access logs are disabled by default and Google Cloud Console UI search-bar queries or non-audited console browsing do not emit Admin Activity logs, the current GCP integration monitors control-plane Admin Activity, System Events, and Policy Denied logs rather than every console click or search query.

---

## Security Detection and Risk Scoring

### Implemented Detection & Correlation Rules

Rules are configured in [backend/app/correlation/rule_config.py](backend/app/correlation/rule_config.py) and scoped strictly by `(provider, account_id/project_id, username)` via `EventStore`:

- **Authentication Rules (`authentication_rules.py` — AWS & shared identity linkage):**
  - `MULTIPLE_FAILED_LOGINS` (`MEDIUM`: 5 within 5 min), `BRUTE_FORCE` (`HIGH`: 10 within 2 min), `MULTIPLE_IP_LOGIN` (`HIGH`: 3 IPs within 10 min), `BUSINESS_HOURS_LOGIN` (`MEDIUM`: outside 09:00–18:00), `CONCURRENT_LOGIN` (`HIGH`: 1 min), `DISABLED_USER_LOGIN` (`CRITICAL`), `SERVICE_ACCOUNT_LOGIN` (`HIGH`), and `MULTIPLE_PROVIDER_LOGIN` (`HIGH`: ≥2 providers within 5 min, **triggered only when an explicit `linked_identity_id` / `federated_identity` links identities across clouds**).
- **AWS IAM, Resource, Data & Configuration Rules:**
  - **IAM (`iam_rules.py`):** `IAM_PRIVILEGE_ESCALATION` (`CRITICAL`), `NEW_ADMIN_USER` (`HIGH`), `ROOT_ACCOUNT_USAGE` (`CRITICAL` on interactive root `ConsoleLogin`), `MFA_DISABLED` (`HIGH`), `IAM_POLICY_CHANGED` (`MEDIUM`), `ACCESS_KEY_CREATED` (`MEDIUM`), `ACCESS_KEY_REACTIVATED` (`HIGH`, ≥90 inactive days), `MULTIPLE_IAM_CHANGES` (`CRITICAL`: 4 within 10 min).
  - **Resource (`resource_rules.py`):** `PUBLIC_BUCKET` (`CRITICAL`), `SECURITY_GROUP_OPEN` (`CRITICAL`), `INSTANCE_CREATED` (`MEDIUM`), `INSTANCE_TERMINATED` (`MEDIUM`), `UNUSUAL_REGION_RESOURCE` (`HIGH`, outside `["us-east-1", "ap-south-1"]`), `LOAD_BALANCER_DELETED` (`HIGH`), `PUBLIC_SNAPSHOT` (`HIGH`), `MULTIPLE_RESOURCE_DELETIONS` (`CRITICAL`: 4 within 10 min).
  - **Data (`data_rules.py`):** `DATA_DOWNLOAD` (`HIGH`, 500 MB), `SENSITIVE_FILE_ACCESS` (`HIGH`), `MULTIPLE_STORAGE_READS` (`MEDIUM`: 20 within 5 min), `DATA_EXFILTRATION` (`CRITICAL`, 1000 MB), `PUBLIC_DATABASE_SNAPSHOT` (`CRITICAL`), `MASS_OBJECT_DELETION` (`HIGH`: 25 within 10 min), `CROSS_REGION_COPY` (`HIGH`), `MULTIPLE_DATA_EVENTS` (`CRITICAL`: 4 within 10 min).
  - **Configuration (`config_rules.py`):** `AUDIT_LOGGING_DISABLED` (`CRITICAL`), `ENCRYPTION_DISABLED` (`CRITICAL`), `MFA_ENFORCEMENT_DISABLED` (`HIGH`), `WEAK_PASSWORD_POLICY` (`HIGH`), `SECURITY_SERVICE_DISABLED` (`HIGH`), `BACKUP_DISABLED` (`HIGH`), `RETENTION_POLICY_CHANGED` (`MEDIUM`), `MULTIPLE_CONFIGURATION_CHANGES` (`CRITICAL`: 4 within 10 min).
- **GCP Detection & Correlated Chain Rules (`gcp_rules.py`):**
  - **Single-Event Rules:** `GCP_IAM_PRIVILEGE_ESCALATION` (`CRITICAL` — elevated to `HIGH`/`CRITICAL` based on granted role), `GCP_SENSITIVE_ROLE_ASSIGNMENT` (`MEDIUM` on binding ADD deltas), `GCP_IAM_POLICY_CHANGED` (`MEDIUM`), `GCP_PUBLIC_IAM_ACCESS` (`CRITICAL`, `allUsers`/`allAuthenticatedUsers`), `GCP_PUBLIC_STORAGE_EXPOSURE` (`CRITICAL`), `GCP_SERVICE_ACCOUNT_KEY_CREATED` (`HIGH`), `GCP_SERVICE_ACCOUNT_KEY_DELETED` (`MEDIUM`), `GCP_SERVICE_ACCOUNT_IMPERSONATION` (`HIGH`), `GCP_AUDIT_LOGGING_TAMPERED` (`CRITICAL`), `GCP_FIREWALL_OPEN_TO_INTERNET` (`HIGH`, defined in config/normalizer triggers), `GCP_SECRET_MANAGER_IAM_CHANGE` (`HIGH`), `GCP_SECURITY_API_DISABLED` (`HIGH`), `GCP_SENSITIVE_RESOURCE_DELETED` (`HIGH`).
  - **Correlated Multi-Event Chains (10-minute / 5-minute windows within the same GCP project):** `GCP_REPEATED_PERMISSION_DENIED` (`HIGH`: 5 within 5 min), `GCP_SA_CREATED_THEN_KEY_CREATED` (`CRITICAL`), `GCP_PRIV_OR_IAM_THEN_SENSITIVE_ACTIVITY` (`CRITICAL`), `GCP_LOGGING_CHANGE_THEN_SENSITIVE_OP` (`CRITICAL`), and `GCP_MULTIPLE_SUSPICIOUS_OPS` (`HIGH`: 4 within 10 min).

### Quantitative Risk Scoring & Incident Elevation

1. **`RiskEngine.calculate_risk()`** (`backend/app/risk/risk_engine.py`):
   - Adds per-alert points: `CRITICAL` = **90**, `HIGH` = **70**, `MEDIUM` = **40**, `LOW` = **15** (fallback `10`).
   - Adds per-IOC match points: `CRITICAL` = **75**, `HIGH` = **50**, `MEDIUM` = **25**, `LOW` = **10**.
   - Adds `threat_score` from threat analysis in `IncidentPipeline`, capped/leveled cleanly.
2. **Incident vs. Informational Classification (`IncidentPipeline._should_generate_incident`):**
   - Generates a Security Incident in OpenSearch `incidents` only if: non-empty `alerts` were triggered, `threat_score > 0` / IOC matches exist, `event_type` is an explicit high-severity category (`BRUTE_FORCE`, `ANOMALY`, `MALWARE_DETECTED`, `PRIVILEGE_ESCALATION`, `UNAUTHORIZED_ACCESS`), or `risk_score >= 40`.
   - Operational health events (`is_operational_health=True`), routine cloud service actions (`is_service_activity=True`), and zero-alert administrative actions (`UpdateProject`, `GetCallerIdentity`, `CreateServiceAccount`) remain **informational events** in OpenSearch `events` (`risk_score=0`, `LOW`, `is_incident=False`).
   - **Triage Note:** An elevated incident indicates rule-detected security risk requiring analyst review—not automatically a confirmed malicious breach (for example, an authorized administrator granting a privileged IAM role triggers `GCP_IAM_PRIVILEGE_ESCALATION` or `IAM_POLICY_CHANGED` for audit verification).

---

## Repository Structure

```text
CloudGuardian/
├── .env.example                        # Root Docker OpenSearch password template
├── .gitignore                          # Excludes .env, venv, node_modules, logs, checkpoints, certs
├── docker-compose.yml                  # Apache Kafka (KRaft), kafka-setup topic init, OpenSearch 2.11.1
├── README.md                           # Project documentation
├── docs/
│   ├── gcp_integration.md              # Detailed GCP integration & least-privilege setup notes
│   └── log_schema.md                   # Unified normalized event & OpenSearch schema notes
├── backend/
│   ├── .env.example                    # Complete 13-section backend environment template
│   ├── requirements.txt                # Pinned minimum Python dependencies (FastAPI, Kafka, AWS, GCP, pytest)
│   ├── conftest.py                     # Offline OpenSearch & checkpoint isolation for pytest
│   ├── app/
│   │   ├── main.py                     # FastAPI app, lifespan collectors, CORS, security headers, /ws/dashboard
│   │   ├── config.py                   # Pydantic Settings & multi-cloud validation
│   │   ├── alerts/                     # Incident model & AlertEngine deterministic ID generator
│   │   ├── auth/                       # JWT creation/verification, password hashing, RBAC dependencies
│   │   ├── correlation/                # EventStore, RULE_CONFIG, AWS & GCP correlation rule modules
│   │   ├── kafka/                      # KafkaProducerService & thread-safe KafkaConsumerService
│   │   ├── models/                     # Domain models
│   │   ├── normalizer/                 # BaseNormalizer, NormalizerFactory, AWSNormalizer, GCPNormalizer
│   │   ├── parser/                     # Raw cloud log parser
│   │   ├── pipeline/                   # IncidentPipeline (normalization -> threat -> correlation -> risk)
│   │   ├── risk/                       # RiskEngine (0-100 scoring)
│   │   ├── routes/                     # FastAPI REST routers (auth, dashboard, events, incidents, logs, threat, iocs, audit, users, health)
│   │   ├── schemas/                    # Request/response Pydantic schemas
│   │   ├── services/                   # AWSSQSConsumer, CloudTrailS3IngestionService, GCPLoggingCollectorService, LogProcessor, WebSocketManager
│   │   ├── storage/                    # OpenSearch repositories, S3 & GCP checkpoint repositories, persistence reliability & quarantine
│   │   ├── threat_intelligence/        # Local IOC matching engine
│   │   └── utils/                      # Sensitive data redaction helpers
│   ├── scripts/
│   │   └── apply_gcp_opensearch_role.py # Helper to grant backend role permissions on GCP checkpoint indices
│   ├── tests/                          # Multi-cloud, Stage 2.5 reliability, Stage 4 analytics & lifecycle, separation suites
│   └── test_*.py                       # Core unit/integration test suites
└── frontend/
    ├── .env.example                    # Frontend VITE_API_URL template
    ├── package.json                    # React 19, Vite 8, Chart.js, Tailwind 4, oxlint config
    ├── .oxlintrc.json                  # Oxlint rules configuration
    └── src/
        ├── components/                 # Charts (ActiveServicesChart, ThreatCategoriesChart, RiskDistributionChart, SystemHealth), drawers, tables, layout
        ├── constants/                  # Route & severity constants
        ├── context/                    # Auth & theme providers
        ├── hooks/                      # TanStack Query dashboard/events/incidents & WebSocket hooks
        ├── layouts/                    # App shell & auth layouts
        ├── pages/                      # Dashboard, EventsPage, IncidentPage, ThreatCenter, IOCManagement, Users, AuditLogsPage, Settings, Profile
        └── services/                   # Axios API client & domain service wrappers
```

---

## Prerequisites

Verified against the current development environment:

- **Git**
- **Python:** 3.11+ (verified on Python `3.13.3`)
- **Node.js & npm:** Node.js `20+` and npm `10+` (verified on Node `v20.19.5`, npm `11.6.4`)
- **Docker Desktop & Docker Compose:** Running Linux containers (Apache Kafka `3.9.1`, OpenSearch `2.11.1`)
- **AWS CLI v2** (optional, required for named AWS CLI S3 profiles; verified `aws-cli/2.36.39`)
- **Google Cloud CLI (`gcloud`)** (optional, required for GCP ADC impersonation; verified `Google Cloud SDK 594.0.1`)
- **Cloud Accounts:** An AWS account (with CloudTrail + S3/SQS) and/or a GCP project with Cloud Logging enabled (collectors default to `False` until configured)

---

## Installation and Setup

### Windows PowerShell (Primary Setup)

1. **Clone the repository:**
   ```powershell
   git clone <repository-url>
   cd CloudGuardian
   ```
2. **Create and activate a Python virtual environment:**
   ```powershell
   cd backend
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
3. **Install backend dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
4. **Install frontend dependencies:**
   ```powershell
   cd ..\frontend
   npm install
   ```
5. **Create local environment files from templates:**
   ```powershell
   cd ..
   Copy-Item .env.example .env
   Copy-Item backend\.env.example backend\.env
   Copy-Item frontend\.env.example frontend\.env
   ```
6. **Generate a strong `JWT_SECRET_KEY` (minimum 32 characters):**
   ```powershell
   .\backend\venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"
   ```
   Update `.env` (`OPENSEARCH_ADMIN_PASSWORD`) and `backend/.env` (`JWT_SECRET_KEY`, `OPENSEARCH_USERNAME`, `OPENSEARCH_PASSWORD`, OpenSearch TLS certificate paths, and desired AWS/GCP flags).
7. **Configure OpenSearch TLS certificates** (under `certs/opensearch/`, referenced by `docker-compose.yml` and `backend/.env`) and ensure `OPENSEARCH_HOST`, `OPENSEARCH_PORT`, `KAFKA_BOOTSTRAP_SERVERS=localhost:9092`, and `KAFKA_TOPIC=cloud_logs` match your setup.
8. **Start Docker infrastructure (Kafka + topic setup + OpenSearch):**
   ```powershell
   docker compose up -d
   ```
9. **Verify container health and Kafka topic initialization:**
   ```powershell
   docker ps --format "table {{.Names}}\t{{.Status}}"
   docker exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --list
   ```
10. **Configure AWS authentication (if enabling AWS collectors):** Configure `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` for SQS and optionally `aws configure --profile cloudguardian-s3` for S3 (see [AWS Cloud Setup](#aws-cloud-setup)).
11. **Configure GCP authentication (if enabling GCP collector):** Authenticate `gcloud` and set up ADC impersonation (see [GCP Cloud Setup](#gcp-cloud-setup)).
12. **If using OpenSearch Security RBAC on `cloudguardian_backend`**, run `backend/scripts/apply_gcp_opensearch_role.py` with admin credentials to grant least-privilege index permissions on `cloudguardian_gcp_checkpoints` and `cloudguardian_gcp_processed_events`.
13. **Start the FastAPI backend** (in Terminal 1, without `--reload` when running background pollers):
    ```powershell
    cd backend
    .\venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
    ```
14. **Start the React frontend** (in Terminal 2):
    ```powershell
    cd frontend
    npm run dev
    ```
15. **Access & verify:** Open `http://localhost:5173`, register/sign in (`ADMIN` or `ANALYST`), and verify `GET http://127.0.0.1:8000/health/` and **System Health** on the dashboard.

### Linux / macOS Equivalent Setup

Replace virtual environment activation and Python invocation with:

```bash
cd backend && python3 -m venv venv && source venv/bin/activate && pip install -r requirements.txt
cd ../frontend && npm install
cd .. && cp .env.example .env && cp backend/.env.example backend/.env && cp frontend/.env.example frontend/.env
docker compose up -d
cd backend && ./venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
# In a second terminal:
cd frontend && npm run dev
```

---

## AWS Cloud Setup

Use generic least-privilege resources in your own AWS account (placeholders shown):

1. **CloudTrail Trail & S3 Bucket:** Ensure an active CloudTrail trail delivers management logs to `<your-cloudtrail-s3-bucket>` under prefix `AWSLogs/<your-aws-account-id>/CloudTrail/`.
2. **EventBridge → SQS (Real-Time Path):** Create a standard SQS queue `<your-sqs-queue-name>` in your target region and an EventBridge rule forwarding AWS API Call via CloudTrail events to that SQS queue.
3. **Least-Privilege SQS IAM User/Role:** Grant only `sqs:ReceiveMessage`, `sqs:DeleteMessage`, and `sqs:GetQueueAttributes` on `arn:aws:sqs:<region>:<your-aws-account-id>:<your-sqs-queue-name>`. Configure `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION`, and `AWS_SQS_QUEUE_URL` in `backend/.env`, then set `AWS_SQS_ENABLED=True`.
4. **Least-Privilege S3 IAM User/Profile (Batch Path):** Grant `s3:ListBucket` scoped to `Condition: { "StringLike": { "s3:prefix": ["AWSLogs/<your-aws-account-id>/CloudTrail/*"] } }` and `s3:GetObject` on `arn:aws:s3:::<your-cloudtrail-s3-bucket>/AWSLogs/<your-aws-account-id>/CloudTrail/*`. Configure profile `cloudguardian-s3` (`aws configure --profile cloudguardian-s3`) or dedicated env credentials, then set `CLOUDTRAIL_S3_INGESTION_ENABLED=True`, `CLOUDTRAIL_S3_BUCKET=<your-cloudtrail-s3-bucket>`, `CLOUDTRAIL_S3_PREFIX=AWSLogs/<your-aws-account-id>/CloudTrail/`, and `CLOUDTRAIL_S3_SCAN_INTERVAL_SECONDS=30`.

---

## GCP Cloud Setup

Configure GCP Cloud Audit Log collection without downloadable private JSON keys:

1. **Create or select a GCP project** (`<your-gcp-project-id>`).
2. **Enable required Google Cloud APIs:**
   - Cloud Logging API (`logging.googleapis.com`)
   - IAM Service Account Credentials API (`iamcredentials.googleapis.com`)
3. **Create a dedicated collector Service Account:** e.g. `cloudguardian-gcp-collector@<your-gcp-project-id>.iam.gserviceaccount.com`.
4. **Assign Logs Viewer role** (`roles/logging.viewer`) to the collector service account on project `<your-gcp-project-id>`.
5. **Grant impersonation permission** (`roles/iam.serviceAccountTokenCreator`) to your operator Google account on `cloudguardian-gcp-collector@<your-gcp-project-id>.iam.gserviceaccount.com`.
6. **Install Google Cloud CLI (`gcloud`)**.
7. **Authenticate your Google operator account:**
   ```powershell
   gcloud auth login
   gcloud config set project <your-gcp-project-id>
   ```
8. **Configure Application Default Credentials (ADC) via impersonation:**
   ```powershell
   gcloud auth application-default login --impersonate-service-account="cloudguardian-gcp-collector@<your-gcp-project-id>.iam.gserviceaccount.com"
   ```
9. **Configure `backend/.env`:**
   ```env
   GCP_ENABLED=True
   GCP_PROJECT_ID=<your-gcp-project-id>
   GCP_POLL_INTERVAL_SECONDS=30
   GCP_INITIAL_LOOKBACK_MINUTES=5
   GCP_COLLECT_DATA_ACCESS=False
   ```
10. **Verify live ingestion:** Start the backend and inspect `/health/` (`"gcp_status": "HEALTHY"`, `"gcp_checkpoint_mode": "opensearch"`) and `/dashboard/collectors`.

---

## Running Cloud Guardian

- **Start Docker Infrastructure:**
  ```powershell
  docker compose up -d
  ```
- **Start FastAPI Backend (from `backend/`):**
  ```powershell
  .\venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
  ```
- **Start React Frontend (from `frontend/`):**
  ```powershell
  npm run dev
  ```
- **Access Endpoints:**
  - Dashboard UI: `http://localhost:5173`
  - Health Check: `http://127.0.0.1:8000/health/`
  - Collector Status API (JWT required): `http://127.0.0.1:8000/dashboard/collectors`
  - Swagger UI & OpenAPI Spec (only when `DEBUG=True` in `backend/.env`): `http://127.0.0.1:8000/docs` and `http://127.0.0.1:8000/openapi.json`
- **Safely Stop Services (preserves Docker volumes and OpenSearch data):**
  - Press `Ctrl + C` in the Uvicorn and Vite terminals.
  - Stop Docker containers without deleting volumes:
    ```powershell
    docker compose stop
    ```
    *(Never run `docker compose down -v` unless you intend to wipe persistent OpenSearch volumes.)*

---

## Live Testing and Demonstration

### Safe AWS Demonstration Operations

Trigger non-destructive read-only API calls (no EC2/RDS resource creation) using your AWS CLI:

```powershell
aws sts get-caller-identity
aws s3 ls s3://<your-cloudtrail-s3-bucket>/AWSLogs/<your-aws-account-id>/CloudTrail/
```

Expected result: `GetCallerIdentity` (`sts.amazonaws.com`) arrives quickly via EventBridge/SQS (if configured) and in the next CloudTrail `.json.gz` batch archive, classified as `INFORMATIONAL` (`risk_score=0`, `LOW`).

### Safe GCP Demonstration Operations

> **WARNING:** Never disable or delete your active collector service account (`cloudguardian-gcp-collector@...`). Create and manipulate only a dedicated temporary demo service account.

1. **Update a GCP project label via the Google Cloud Console** (IAM & Admin → Settings, add/remove a harmless label such as `cloudguardian-demo: stage`) → emits **`UpdateProject`** (`cloudresourcemanager.googleapis.com`, `ADMIN_ACTIVITY`, `INFORMATIONAL`, `risk_score=0`, `LOW`).
2. **Create a temporary demo Service Account:**
   ```powershell
   gcloud iam service-accounts create cg-demo-sa --project="<your-gcp-project-id>" --display-name="CloudGuardian Demo SA"
   ```
   → emits `google.iam.admin.v1.CreateServiceAccount` (`iam.googleapis.com`, `INFORMATIONAL`, `risk_score=0`, `LOW`).
3. **Disable the temporary Service Account:**
   ```powershell
   gcloud iam service-accounts disable "cg-demo-sa@<your-gcp-project-id>.iam.gserviceaccount.com" --project="<your-gcp-project-id>" --quiet
   ```
   → emits `google.iam.admin.v1.DisableServiceAccount`.
4. **Re-enable the temporary Service Account:**
   ```powershell
   gcloud iam service-accounts enable "cg-demo-sa@<your-gcp-project-id>.iam.gserviceaccount.com" --project="<your-gcp-project-id>" --quiet
   ```
   → emits `google.iam.admin.v1.EnableServiceAccount`.
5. **Delete the temporary Service Account (cleanup):**
   ```powershell
   gcloud iam service-accounts delete "cg-demo-sa@<your-gcp-project-id>.iam.gserviceaccount.com" --project="<your-gcp-project-id>" --quiet
   ```
   → emits `google.iam.admin.v1.DeleteServiceAccount`.

Verify within 30–90 seconds in the React UI under **Events** (`provider=GCP`, `project_id=<your-gcp-project-id>`) and inspect the **Event Detail Drawer** (`event_id`, original UTC `event_time`, principal email, caller IP, resource, `service_name`, and raw audit JSON).

---

## Dashboard Features

Implemented across `frontend/src/pages/` and `frontend/src/components/`:

- **Security Overview (`/dashboard` / `/`):** Cloud scope tabs (`All Clouds`, `AWS`, `Google Cloud`), total events/incidents/unclassified-event reconciliation strip, KPI stat cards, risk distribution chart (`RiskDistributionChart.jsx`), provider distribution chart (`ProviderChart.jsx`), most active cloud services chart (`ActiveServicesChart.jsx`), threat categories breakdown (`ThreatCategoriesChart.jsx`), recent incidents list (`RecentIncidents.jsx`), and threat feed (`ThreatFeed.jsx`).
- **System Health Panel (`SystemHealth.jsx`):** Live infrastructure connectivity (`OpenSearch`, `Kafka`) plus AWS (`SQS`, `S3`, last ingestion time, failures) and GCP (`status`, `project_id`, `checkpoint_storage.mode`, poll/publish timestamps, duplicates skipped, API errors).
- **Cloud Events Explorer (`/events`):** Multi-cloud pagination (`Pagination.jsx`), provider filter, service filter (`service_name`), GCP project ID filter (`project_id`), status/risk/event type filters, free-text search, and slide-out **EventDetailDrawer** displaying normalized fields alongside the sanitized raw audit log JSON.
- **Incident Management (`/incidents`, `/incidents/:id`):** Provider and project filters, risk/severity badges, status triage updates (`OPEN`, `INVESTIGATING`, `RESOLVED`), analyst investigation notes, correlated alerts summary, and real-time `/ws/dashboard` incident alerts.
- **Additional Operational Views:** Manual Log Upload (`/operations/upload`), Threat Center (`/threat/search`), IOC Management (`/threat/iocs`), Admin Users (`/admin/users`), and System Audit Logs (`/admin/audit`).

---

## API Documentation

FastAPI serves all REST endpoints on port `8000` (with interactive Swagger UI at `http://127.0.0.1:8000/docs` and OpenAPI JSON at `http://127.0.0.1:8000/openapi.json` when `DEBUG=True`).

| Method | Endpoint | Purpose | Auth | Supported Parameters |
|---|---|---|---|---|
| `GET` | `/` | Root status summary | None | — |
| `GET` | `/health/` | OpenSearch, Kafka, and collector health summary | None | — |
| `POST` | `/auth/register` | Register a user (`5/minute` rate limit) | None | JSON body (`UserRegister`) |
| `POST` | `/auth/login` | Authenticate user and obtain JWT tokens (`10/minute`) | None | JSON body (`UserLogin`) |
| `POST` | `/auth/refresh` | Refresh access token (`30/minute`) | Refresh token | JSON body (`RefreshTokenRequest`) |
| `POST` | `/auth/logout` | Revoke active session (`10/minute`) | Bearer JWT | — |
| `GET` | `/auth/me` | Current user profile | Bearer JWT | — |
| `GET` | `/dashboard/summary` | Total & provider-scoped event/incident KPIs | `ADMIN`, `ANALYST` | `provider` |
| `GET` | `/dashboard/provider-stats` | Incident counts grouped by provider | `ADMIN`, `ANALYST` | — |
| `GET` | `/dashboard/risk-distribution` | Incident counts by severity level | `ADMIN`, `ANALYST` | `provider` |
| `GET` | `/dashboard/recent-incidents` | Most recent incidents | `ADMIN`, `ANALYST` | `limit` (1–100), `provider` |
| `GET` | `/dashboard/service-stats` | Top 10 active cloud services (`service_name` + historical AWS `eventSource`) | `ADMIN`, `ANALYST` | `provider` |
| `GET` | `/dashboard/threat-categories` | Top alert/threat categories | `ADMIN`, `ANALYST` | `provider` |
| `GET` | `/dashboard/collectors` | Detailed AWS & GCP collector status & checkpoint mode | `ADMIN`, `ANALYST` | — |
| `GET` | `/dashboard/active-analysts` | Active analyst session count | `ADMIN`, `ANALYST` | — |
| `GET` | `/events/` , `/events/search` | Search & paginate cloud telemetry events | `ADMIN`, `ANALYST` | `provider`, `risk_level`, `status`, `username`, `event_name`, `event_type`, `region`, `project_id`, `service_name`, `is_incident`, `search`, `start_date`, `end_date`, `page`, `size` (1–500), `sort_by`, `sort_order` |
| `GET` | `/events/stats` | Aggregated event distribution stats | `ADMIN`, `ANALYST` | `provider` |
| `GET` | `/incidents/` | Retrieve all incidents | `ADMIN`, `ANALYST` | — |
| `GET` | `/incidents/search` | Search & filter security incidents | `ADMIN`, `ANALYST` | `provider`, `risk_level`, `status`, `username`, `project_id`, `page`, `size` (1–100), `sort_by`, `sort_order` |
| `GET` | `/incidents/{incident_id}` | Fetch single incident details | `ADMIN`, `ANALYST` | `incident_id` |
| `PUT` | `/incidents/{incident_id}/status` | Update triage status (`OPEN`, `INVESTIGATING`, `RESOLVED`) | `ADMIN`, `ANALYST` | JSON body (`IncidentStatusUpdate`) |
| `POST` | `/incidents/{incident_id}/notes` | Add analyst investigation note | `ADMIN`, `ANALYST` | JSON body (`IncidentNoteCreate`) |
| `DELETE` | `/incidents/{incident_id}` | Delete incident | `ADMIN` | `incident_id` |
| `POST` | `/logs/` | Ingest manual cloud log payload | `ADMIN`, `ANALYST` | JSON body (`IncidentCreate`) |
| `GET` | `/logs/` , `/logs/search` | Search processed cloud events (legacy alias) | `ADMIN`, `ANALYST` | `provider`, `risk_level`, `status`, `username`, `event_name`, `region`, `is_incident`, `search`, `start_date`, `end_date`, `page`, `size`, `sort_by`, `sort_order` |
| `GET` | `/threat/iocs`, `/threat/ip/{ip}`, `/threat/domain/{domain}`, `/threat/user/{username}` | Threat intelligence lookups | `ADMIN`, `ANALYST` | Path parameters |
| `GET` / `POST` / `PUT` / `DELETE` | `/iocs/...` | CRUD management of IOC entries | Read: `ADMIN`/`ANALYST`; Write: `ADMIN` | `ioc_id`, IOC payload |
| `GET` | `/audit/`, `/audit/{audit_id}` | Retrieve platform admin audit trail | `ADMIN` | `audit_id` |
| `GET` / `PUT` / `DELETE` | `/users/...` | Manage platform users, roles, status | `ADMIN` | `user_id`, role/status payload |
| `WS` | `/ws/dashboard` | Real-time dashboard incident broadcast stream | First JSON message `{"token": "<JWT>"}` (`ADMIN`/`ANALYST`) | — |

---

## Testing and Validation

### Automated Test Commands

```powershell
# Backend full regression suite (offline isolation via backend/conftest.py)
cd backend
.\venv\Scripts\python.exe -m pytest

# Targeted Stage 4 analytics & Kafka lifecycle suite
.\venv\Scripts\python.exe -m pytest tests/test_stage4_analytics_and_lifecycle.py tests/test_gcp_multicloud_integration.py tests/test_stage25_reliability_and_iam.py

# Frontend linting & production build
cd ..\frontend
npm run lint
npm run build
```

### Dated Stage 4 Live Multi-Cloud Verification Snapshot (2026-12-05)

The following snapshot records the verified Stage 4 simultaneous multi-cloud validation state on branch `feature/gcp-integration` (live runtime totals naturally increase as new AWS or GCP events arrive):

| Component | Verified Stage 4 Result (2026-12-05) |
|---|---|
| Total security events in OpenSearch | 6,574 |
| AWS events (`AWSNormalizer`) | 6,543 |
| GCP events (`GCPNormalizer`) | 12 (12 unique, 0 duplicates, 50 re-polls skipped) |
| Historical unclassified events (`2026-10` artifacts) | 19 (reconciled in dashboard total, preserved untouched) |
| Total security incidents | 3 (AWS: 1, GCP: 2) |
| Kafka consumer group lag (`cloudguardian-consumer-group`) | 0 |
| AWS SQS + S3 collectors & GCP collector | Healthy simultaneously (`opensearch` checkpoint mode) |
| OpenSearch & Apache Kafka connectivity | Connected |
| Backend automated test suite | 244 passed (`PYTEST_EXIT=0`) |
| Frontend `oxlint` / `vite build` | 0 lint errors (45 pre-existing warnings) / build succeeded |
| Simultaneous live AWS + GCP ingestion & UI verification | Verified (`UpdateProject`, `CreateServiceAccount`, `SetIamPolicy`, `DeleteServiceAccount`, AWS S3 & SQS) |

---

## Security Considerations

- **Least-Privilege Cloud Access:** Dedicated SQS and prefix-scoped S3 IAM permissions on AWS; `roles/logging.viewer` + scoped `roles/iam.serviceAccountTokenCreator` on GCP.
- **No Static GCP JSON Keys:** Uses `google.auth.default()` with Service Account impersonation rather than downloadable JSON private key files.
- **Secret Protection & Validation:** `backend/.env` and `.env` are excluded from Git; `backend/.env.example` uses placeholders; `JWT_SECRET_KEY` enforces a minimum length of 32 characters on startup.
- **Sensitive Log Redaction:** `app/utils/redaction.py` strips AWS keys, session credentials, passwords, and tokens before logging or OpenSearch persistence.
- **Provider-Scoped Correlation:** `EventStore` isolates correlation windows by `(provider, account_id/project_id, username)` so identical usernames across AWS and GCP never auto-correlate without an explicit verified identity link.
- **Safe OpenSearch Indexing:** `events` and `incidents` enforce `dynamic: false` mappings on `raw_log` and compacted `alerts` to prevent field-explosion denial-of-service errors.

---

## Cost Considerations

- Kafka, OpenSearch, FastAPI, and React execute locally via Docker and localhost processes, incurring no cloud compute cost.
- **Cloud Provider Usage Charges Apply:** AWS CloudTrail, S3 `ListObjectsV2`/`GetObject`, SQS requests, EventBridge events, and GCP Cloud Logging volumes may incur usage-based charges depending on tier limits and account activity. No cloud infrastructure is guaranteed free.
- **Recommended Intervals:** Keep `CLOUDTRAIL_S3_SCAN_INTERVAL_SECONDS=30` (rather than `1s`) and `GCP_POLL_INTERVAL_SECONDS=30` (or `60`) for local demonstrations to cut unnecessary S3 LIST API calls substantially while keeping SQS near-real-time.
- **GCP Data Access Disabled by Default:** `GCP_COLLECT_DATA_ACCESS=False` avoids high-volume `DATA_READ`/`DATA_WRITE` Cloud Logging ingestion costs.
- **Idle Control:** Disable unused collectors (`AWS_SQS_ENABLED=False`, `CLOUDTRAIL_S3_INGESTION_ENABLED=False`, `GCP_ENABLED=False`) or stop the backend/frontend processes when not actively monitoring.

---

## Known Limitations

- GCP Data Access audit logs (`DATA_READ` / `DATA_WRITE`) are disabled by default and not collected unless `GCP_COLLECT_DATA_ACCESS=True` is explicitly configured in GCP and Cloud Guardian.
- Google Cloud Console UI search-bar queries and un-audited console reads do not emit Admin Activity events and are therefore not visible through Cloud Logging API Admin Activity collection.
- Ingestion latency depends on upstream CloudTrail delivery intervals (for S3 `.json.gz` batches) and collector polling intervals (`30s` defaults).
- In the current `docker-compose.yml`, Kafka stores KRaft data at `/tmp/kraft-combined-logs` inside the container layer without a dedicated named Docker volume; container recreation (`docker compose down && up`) can lose Kafka topic logs and consumer offsets until migrated to a named volume.
- Failed-event quarantine storage (`backend/data/quarantine/failed_events.jsonl`) is local to the single application host rather than centralized object storage.
- Under certain restricted Windows sandbox environments that block localhost TCP sockets, unmocked `librdkafka` native C background threads in full-suite runs can intermittently emit `0xc0000008` (`STATUS_INVALID_HANDLE`), whereas standard Windows Python execution passes `244/244` tests cleanly.
- OpenSearch retains `19` historical unclassified test/stub documents from earlier development (`2026-10`) without a `provider` field; these are preserved untouched and surfaced via `unclassified_events` in combined dashboard summaries.
- Security incidents reflect rule-based risk detection (`AlertEngine` + `RiskEngine`) and require analyst validation rather than automatically proving malicious intent.

---

## Troubleshooting

- **Docker containers fail to start:** Ensure Docker Desktop is running, `.env` exists at the repository root with `OPENSEARCH_ADMIN_PASSWORD`, and run `docker compose up -d`.
- **Kafka connection errors (`localhost:9092`):** Check `docker ps` for `kafka`, confirm `KAFKA_BOOTSTRAP_SERVERS=localhost:9092` and `KAFKA_TOPIC=cloud_logs` in `backend/.env`, and verify the `cloud_logs` topic exists via `docker exec kafka /opt/kafka/bin/kafka-topics.sh --bootstrap-server localhost:9092 --list`.
- **OpenSearch connection or TLS errors:** Verify `opensearch` container health (`docker logs opensearch`), check `OPENSEARCH_HOST`, `OPENSEARCH_PORT=9200`, credentials, and `OPENSEARCH_CA_CERTS=../certs/opensearch/root-ca.pem`.
- **AWS invalid/inactive credentials or `AccessDenied`:** Verify IAM user keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) and named S3 profile (`CLOUDTRAIL_S3_AWS_PROFILE=cloudguardian-s3`) are active and scoped properly (`sts get-caller-identity`, prefix-scoped `s3 ls`). Notice `HeadBucket` may return `403` intentionally under prefix-scoped IAM policies—the S3 collector only uses `ListObjectsV2` and `GetObject`.
- **SQS / S3 not ingesting events:** Confirm `AWS_SQS_ENABLED=True` or `CLOUDTRAIL_S3_INGESTION_ENABLED=True` in `backend/.env`, verify queue URL / S3 bucket & prefix, and confirm `CLOUDTRAIL_S3_BACKFILL_ENABLED=False` is intentionally skipping files older than `CLOUDTRAIL_S3_LOOKBACK_HOURS`.
- **GCP ADC or impersonation permission errors:** Re-run `gcloud auth application-default login --impersonate-service-account="<collector-sa>"` and confirm your Google user holds `roles/iam.serviceAccountTokenCreator` on the collector service account and the service account holds `roles/logging.viewer` on `GCP_PROJECT_ID`.
- **GCP collector reports healthy but sees 0 new events:** Cloud Logging Admin Activity polls only new entries after the persisted checkpoint watermark (`last_event_timestamp`). Trigger an Admin Activity event (e.g., project label update or temporary service account create/delete) and wait one poll cycle (`30s`).
- **Missing Python packages:** Confirm `backend\venv` is activated (`.\venv\Scripts\python.exe`) and run `pip install -r backend/requirements.txt`.
- **Frontend API connectivity or CORS errors:** Verify FastAPI is listening on `http://127.0.0.1:8000`, `frontend/.env` sets `VITE_API_URL=http://localhost:8000`, and `CORS_ORIGINS` in `backend/.env` includes `http://localhost:5173,http://127.0.0.1:5173`.
- **Port conflicts (`8000`, `5173`, `9092`, `9200`):** Stop existing duplicate dev servers cleanly before launching a new instance, or check active listeners (`Get-NetTCPConnection -LocalPort 8000`).
- **Dashboard metrics or WebSocket not updating:** Confirm JWT access token validity, inspect `/dashboard/collectors`, verify `/ws/dashboard` connects in DevTools Network tab, and restart the backend cleanly (without `--reload`) after editing `backend/.env`.

---

## Project Status

Cloud Guardian is a **functional multi-cloud security monitoring platform supporting AWS and GCP**, verified across offline automated tests and live simultaneous AWS CloudTrail + GCP Cloud Audit Log ingestion. It is intended for college evaluation, cybersecurity research, portfolio demonstration, and supervised developer deployments rather than a certified enterprise production SaaS product.

---

## Author and License

### Project Team

- **Krish Malik** ([@krishmalik007](https://github.com/krishmalik007))
- **Armaan**
- **Amanpreet**
- **Lovepreet**

### License

No standalone `LICENSE` file is currently included in the repository. Cloud Guardian is developed for educational, academic evaluation, and cloud security research purposes.
