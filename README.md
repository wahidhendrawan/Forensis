# Forensis 🔍

[![CI](https://github.com/wahidhendrawan/Forensis/actions/workflows/ci.yml/badge.svg)](https://github.com/wahidhendrawan/Forensis/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wahidhendrawan/Forensis?sort=semver)](https://github.com/wahidhendrawan/Forensis/releases/latest)
[![License](https://img.shields.io/github/license/wahidhendrawan/Forensis)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wahidhendrawan/Forensis/badge)](https://scorecard.dev/viewer/?uri=github.com/wahidhendrawan/Forensis)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-compose%20ready-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![Pages](https://img.shields.io/badge/docs-🌐-orange.svg)](https://wahidhendrawan.github.io/Forensis/)
[![Last Commit](https://img.shields.io/github/last-commit/wahidhendrawan/Forensis)](https://github.com/wahidhendrawan/Forensis/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/wahidhendrawan/Forensis?style=social)](https://github.com/wahidhendrawan/Forensis/stargazers)

Forensis is an open-source web platform for threat analysis and digital forensics operations.
It provides a unified workflow for log analysis, network packet inspection, memory triage,
multi-engine detection correlation, and secure user administration.

## DFIR Service Architecture

Forensis now uses a service-oriented internal architecture (modular monolith baseline) that maps directly to production microservice boundaries:

- **api-service** responsibilities:
  - auth, users, case registry, artifact registry, job submission, job status APIs.
  - endpoints: `/api/cases`, `/api/jobs`, `/api/jobs/<id>`, `/api/jobs/<task_id>/status`, plus the case workspace under `/api/v1/cases`.
- **analysis-workers** responsibilities:
  - dedicated Celery workers for `logs`, `network`, and `memory` analysis jobs.
  - queue-separated workers (`logs`, `network`, `memory`, `rules`) ready for queue-depth autoscaling.
  - staged pipeline: `queued -> parse -> enrich -> persist -> post_rule_match -> complete/failed`.
- **rule-service** responsibilities:
  - Sigma/YARA enrichment orchestration and correlation limits.
  - asynchronous Sigma post-processing for large datasets.
- **ui-service** responsibilities:
  - frontend pages consume job status and show real-time progress during analysis.

The current repository keeps these services in one deployable unit for compatibility, while the domain/service boundaries are ready to be extracted into separate runtime services.

### Investigation Data Model

Core normalized entities (internal ECS-style schema version `forensis-ecs-0.1`):

- `Case`
- `Artifact`
- `AnalysisJob`
- `Finding`
- `RuleMatch`
- `RuleDraft` (proposed YARA/Sigma rules attached to a case, separate from rule matches)
- `TimelineEvent`

These entities are persisted and linked per investigation to support reliable cross-source correlation and case-level auditability.

### Recommended Production Database

- **Primary recommendation**: PostgreSQL 16+ (`postgresql+psycopg` driver).
- Why:
  - stronger concurrent write behavior than SQLite under multi-worker load,
  - better indexing, query planning, and operational tooling,
  - safer growth path for case/finding/timeline scale.
- SQLite remains supported for lightweight deployments and development.

### Migration Versioning

- Alembic is included for DB schema versioning.
- Migration sources:
  - `alembic.ini`
  - `migrations/`
- CI drift guard:
  - `scripts/check_migration_drift.py`
  - `.github/workflows/ci.yml`

## Key Capabilities

### 1. Log Parser and Analyzer
- Parse Apache, Syslog, CSV, JSON, Elastic-like, and Splunk-like log inputs.
- Detect anomalies from suspicious patterns and status behavior.
- Correlate parsed events with Sigma, YARA, Threat Intel, and baseline profiling.
- Display threat score, TI matches, YARA hits, and baseline drift in one view.
- Export results to JSON and CSV.

### 2. Network Traffic Analyzer
- Analyze PCAP and PCAPNG files.
- Build flow summaries (source, destination, ports, protocol, bytes, packets, duration).
- Highlight suspicious communication patterns.
- Run Sigma + YARA + Threat Intel + baseline correlation against network events.
- Include timeline fields (`first_seen`, `last_seen`) in flows and anomaly output.
- Apply packet/flow guardrails to keep large capture processing responsive.
- Export results to JSON and CSV.

### 3. Memory
- Dedicated triage page separate from Helper.
- Accept raw paste or uploads in: TXT, LOG, JSON, NDJSON/JSONL, CSV, TSV, XML, YAML, ZIP, VMEM, MEM, RAW, DMP, IMG, BIN.
- Parse mixed memory tool output and surface suspicious indicators with severity.
- Run enrichment for YARA/TI/baseline on parsed memory artifacts.
- Provide follow-up recommendations and export to JSON/CSV.

### 4. Helper
- Plan Generator for memory, network, and log investigation playbooks.
- Operational Cheatsheets for common DFIR commands.
- Optimized for fast triage handoff and repeatable analyst workflow.

### 5. Sigma Engine and Rule Management
- Built-in SigmaHQ baseline ruleset from repository `SigmaHQ/sigma`, pinned to commit `994da16651194500b607a3007186c29779e1f961` (`rules/` path).
- Automatic local baseline cache bootstrap on startup (no manual sync required for core rules).
- Local Sigma rule correlation for logs, network, and memory artifacts.
- Dashboard actions (admins only) to sync Sigma rules from remote URLs; every redirect hop is re-checked against private/link-local addresses and downloads are size-capped.
- Rule reload support without restarting the full stack.

### 6. Fast Malicious Detection Stack (Beyond Sigma)
- **YARA Engine** for memory/log/network text artifacts (`yara_rules/`).
- **Threat Intel Enrichment** for IP/domain/hash with local feed + local cache + scoring (`threat_intel/ioc_feed.json`).
- **OTX Public IP Enrichment** for external reputation lookup on public IP indicators from log analysis (configured in Users & Administration).
- **Cross-Source Correlation** (log + network + memory) by time window and shared identity (IP/host).
- **Entity Baseline & Allowlist** per environment (`config/entity_baseline.json`, `config/entity_allowlist.json`).
- **Rule QA Pipeline** with benign/malicious datasets and automated regression checks (`scripts/rule_qa.py`).

### 7. Event Search and Analytics Storage
- **OpenSearch** sink for indexed event search at scale.
- **ClickHouse** sink for high-volume event analytics and timeline aggregations.
- Search API supports OpenSearch backend + database fallback.

### 8. Users and Administration
- Role-based access control (Admin and Analyst).
- User CRUD and group administration.
- Built-in MFA (TOTP) setup, disable, and reset flows.
- Dedicated Users and Security area for account governance.
- OTX API key management in admin panel with masked display and clear/rotate controls.
- CSRF protection for sensitive POST operations (administration and analyzer actions).

### 9. History and Reporting
- Persist analysis history for logs, network, memory playbooks, and memory triage.
- View, delete, and review previous sessions.
- Export JSON/CSV per analysis (`/export/<logs|network|memory>/<history_id>/<json|csv>`), scoped like the history views.
- Export report bundle with the latest analysis of each type you are allowed to see.

### 10. Case Investigation Workspace
- Unified cross-source timeline per case (`/api/v1/cases/<id>/timeline`) merging artifact registration, job lifecycle, findings, Sigma rule matches and analysis markers.
- Analyzers accept an optional `case_id` so log, network and memory analyses can be grouped under one investigation.
- Evidence chain-of-custody manifest (`/api/v1/cases/<id>/evidence`) with live SHA-256 re-verification of stored artifacts.
- Finding/evidence export as a `security-findings` v0.1 bundle (`/api/v1/cases/<id>/export/security-findings`), also available offline through `scripts/export_case.py`.
- Cases workspace in the SPA for browsing timelines, evidence integrity and findings.

### 11. Finding Triage Lifecycle
- Per-finding lifecycle status (`open`, `triaged`, `in_progress`, `resolved`, `accepted`, `false_positive`), assignee, remediation text, triage note and remediation deadline (`due_at`).
- `GET /api/v1/findings`, `GET /api/v1/findings/<id>`, `PATCH /api/v1/findings/<id>` (plus `POST .../triage`) and `POST /api/v1/findings/bulk-triage` with viewer read / editor update roles.
- Derived SLA state (`none`, `on_track`, `due_soon`, `overdue`, `closed`), overdue filters and due-date sorting for triage queues.
- Every change is written to the audit log (`finding.triage_updated`) and exposed through `GET /api/v1/findings/<id>/history`; bulk updates tag each audit event with batch context.
- Triage fields flow into the case timeline, case detail and the `security-findings` export (status, remediation, `updated_at`, assignee/due date/triage attributes).
- Findings tab in the Cases workspace has inline status, assignee, due date, remediation and note controls plus checkbox-driven bulk triage and SLA counters.

### 12. Velociraptor VQL Ingestion, ThreatDock Handoff and Malware Package Ingestion
- Import Velociraptor VQL results as JSON, JSONL/NDJSON or CSV through `POST /api/v1/integrations/velociraptor/ingest` or `scripts/ingest_velociraptor.py`.
- Run live Velociraptor API operations through the official CLI API client (gRPC + mTLS): ad-hoc VQL query, hunt creation and hunt-result ingestion via `POST /api/v1/integrations/velociraptor/live/{query,hunts,hunt-results}` or `scripts/velociraptor_live.py`.
- The file adapter creates/reuses a case, stores the raw payload as a SHA-256-verified artifact, records a completed analysis job, turns suspicious rows into findings and adds a bounded row timeline.
- Strict validation and limits: UTF-8 only, 5 MiB payload cap, 5,000 rows, 200 columns, bounded field/row storage and clear 400/413 errors (no silent truncation of rows).
- `POST /api/v1/integrations/threatdock/handoff` receives ThreatDock `threatdock.case.handoff` envelopes (bearer token), validates the `security-findings` v0.1 bundle and imports it as a triageable case with the original envelope stored as evidence.
- `POST /api/v1/integrations/malware-package/ingest` (or `scripts/ingest_malware_package.py`) ingests a FLARE VM `malware.analysis.package` v1.0: idempotent case by `case_key`, three hashed artifacts, sample/TTP/YARA findings, timeline events, YARA/Sigma `RuleDraft` rows and a Markdown case report.
- VQL Ingest page in the SPA for uploading/pasting results and choosing an existing or new case.

## Stack
- Flask
- SQLAlchemy (PostgreSQL recommended, SQLite fallback)
- Flask-Login and Flask-Bcrypt
- PyOTP (MFA)
- Celery + Redis (async processing)
- YARA (via `yara-python`)
- Gunicorn (WSGI runtime)
- Alembic (schema migrations)
- Bootstrap 5 frontend

## Quick Start

### Docker (recommended)
1. Ensure Docker and Docker Compose are installed.
2. Create or edit `.env` in project root:

```env
# Required by docker-compose.yml
FORENSIS_POSTGRES_PASSWORD=replace_with_strong_db_password
FORENSIS_MINIO_ROOT_PASSWORD=replace_with_strong_minio_password
# Optional: unset -> generated once and stored in instance/secret_key (0600)
FORENSIS_SECRET_KEY=replace_with_strong_secret
FORENSIS_ADMIN_USER=admin
# Optional: unset -> random password, printed once in the forensis container log
# FORENSIS_ADMIN_PASSWORD=
# Set to 1 when Forensis is served over HTTPS (marks the session cookie Secure)
# FORENSIS_SESSION_COOKIE_SECURE=0
# Failed-login throttle per client IP (shared through Redis, defaults to CELERY_BROKER_URL)
# FORENSIS_LOGIN_MAX_FAILURES=10
# FORENSIS_LOGIN_WINDOW_SECONDS=300
# FORENSIS_RATELIMIT_REDIS_URL=redis://redis:6379/0
# Upload limits (request body cap never goes below the largest per-type cap)
# FORENSIS_LOG_MAX_UPLOAD_BYTES=52428800
# FORENSIS_MAX_CONTENT_LENGTH=
CELERY_BROKER_URL=redis://redis:6379/0
CELERY_RESULT_BACKEND=redis://redis:6379/0
# Optional SigmaHQ baseline controls
# FORENSIS_SIGMAHQ_REPO=SigmaHQ/sigma
# FORENSIS_SIGMAHQ_COMMIT=994da16651194500b607a3007186c29779e1f961
# FORENSIS_SIGMAHQ_RULES_SUBDIR=rules
# FORENSIS_SIGMAHQ_REFRESH=0
# Optional detection tuning
# FORENSIS_CORRELATION_WINDOW_MINUTES=60
# FORENSIS_TI_CACHE_TTL=43200
# FORENSIS_TI_CACHE_MAX_ENTRIES=50000
# FORENSIS_TI_MAX_HITS=500
# FORENSIS_OTX_TIMEOUT_SECONDS=4
# FORENSIS_OTX_MAX_LOOKUPS=30
# FORENSIS_OTX_MAX_SECONDS=12
# Async post-rule correlation for faster first result render
# FORENSIS_ASYNC_SIGMA_POSTPROCESS=1
# Optional Sigma correlation performance guardrails
# FORENSIS_SIGMA_MAX_EVENTS=3000
# FORENSIS_SIGMA_MAX_EVENTS_NETWORK=1000
# FORENSIS_SIGMA_MAX_EVENTS_LOGS=3000
# FORENSIS_SIGMA_MAX_EVENTS_MEMORY=3000
# FORENSIS_SIGMA_MAX_MATCHES=1500
# FORENSIS_NETWORK_EVENTS_STORE_LIMIT=900
# FORENSIS_NETWORK_ANOMALIES_STORE_LIMIT=500
# FORENSIS_PCAP_MAX_UPLOAD_BYTES=314572800
# FORENSIS_PCAP_MAX_PACKETS=350000
# FORENSIS_PCAP_MAX_TRACKED_FLOWS=250000
# Optional DB backend (example PostgreSQL)
# FORENSIS_DB_URI=postgresql+psycopg://forensis:<FORENSIS_POSTGRES_PASSWORD>@postgres:5432/forensis
# Optional OpenSearch sink/search
# FORENSIS_OPENSEARCH_URL=http://opensearch:9200
# FORENSIS_OPENSEARCH_INDEX=forensis-events
# FORENSIS_OPENSEARCH_USERNAME=
# FORENSIS_OPENSEARCH_PASSWORD=
# FORENSIS_OPENSEARCH_VERIFY_TLS=false
# Optional ClickHouse sink/analytics
# FORENSIS_CLICKHOUSE_URL=http://clickhouse:8123
# FORENSIS_CLICKHOUSE_DB=forensis
# FORENSIS_CLICKHOUSE_TABLE=events
# FORENSIS_CLICKHOUSE_USERNAME=
# FORENSIS_CLICKHOUSE_PASSWORD=
# Optional SQLAlchemy pool tuning for PostgreSQL
# FORENSIS_DB_POOL_SIZE=20
# FORENSIS_DB_POOL_MAX_OVERFLOW=40
# FORENSIS_DB_POOL_TIMEOUT=30
# FORENSIS_DB_POOL_RECYCLE=1800
# Optional display timezone (default: Asia/Jakarta / GMT+7)
# FORENSIS_DISPLAY_TZ=Asia/Jakarta
# Optional Velociraptor live API bridge (mount the binary + API config into the container first)
# FORENSIS_VELOCIRAPTOR_BIN=/opt/velociraptor/velociraptor
# FORENSIS_VELOCIRAPTOR_API_CONFIG=/opt/velociraptor/api.config.yaml
# FORENSIS_VELOCIRAPTOR_TIMEOUT_SECONDS=60
```

3. The image runs as non-root uid `10001`. On Linux hosts, make the bind-mounted data directories writable for it:

```bash
mkdir -p uploads instance && sudo chown 10001:10001 uploads instance
```

4. Build and run:

```bash
docker compose up -d --build
```

5. Open:
- `http://localhost:5000`

Login as `FORENSIS_ADMIN_USER` (default `admin`). If `FORENSIS_ADMIN_PASSWORD` was not set, read the generated password once from the log:

```bash
docker compose logs forensis | grep "generated password"
```

For development with the source tree live-mounted into the containers, add the opt-in override:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

### Local run
1. Create virtual environment and install dependencies:

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

2. Start app:

```bash
python app.py
```

3. Open:
- `http://127.0.0.1:5000`

Run the tests:

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest
```

Dependencies: edit `requirements.in`, then regenerate the pinned lockfile with `pip-compile --strip-extras --no-emit-index-url --output-file=requirements.txt requirements.in` (pip-tools, run on the Dockerfile's Python).

### Native engines (optional)

`forensis_core/` is a small Rust extension (PyO3 + maturin, no `unsafe`) with four engines. `analyze_pcap` parses PCAP/PCAPNG uploads and builds the network flow results with the GIL released; `forensis/analyzers/network_analyzer.py` uses it when it can be imported and otherwise runs the pure-Python dpkt implementation, which stays the reference: both return identical results (`tests/test_pcap_engine.py` checks parity and fuzzes malformed captures). `classify_events` does the per-event scanning of the log analyzer (text assembly, URL decoding, the malicious-pattern regexes) in batches with the GIL released; `forensis/analyzers/log_analyzer.py` keeps parsing and correlation in Python and `_classify_event` as the reference (`tests/test_log_engine.py` checks parity and fuzzes payloads). `correlate_sigma` matches compiled Sigma rules against flattened events with the GIL released; rules with regex, numeric or bracket-glob values stay on the Python matcher in `forensis/analyzers/sigma_engine.py`, which is the reference for all of them (`tests/test_sigma_native.py` checks parity with random rules and events). `extract_indicators` pulls the IP, domain and hash indicators out of each event (the direct fields plus the IOC regexes over the event text) in batches with the GIL released; the lookups, cache and OTX calls stay in `forensis/analyzers/threat_intel.py`, whose `extract_indicators` method is the reference (`tests/test_ti_engine.py` checks parity and fuzzes events). The worker log lines `PCAP engine: rust|python`, `Log engine: rust|python`, `Sigma engine: rust|python` and `Threat intel engine: rust|python` show which one ran. The Docker image always builds it; locally it needs a Rust toolchain (https://rustup.rs):

```bash
pip install ./forensis_core   # builds and installs the wheel; rerun after changing the Rust code
```

## Main Routes
- `/` (redirects to `/login`)
- `/login`
- `/dashboard`
- `/log-analyzer`
- `/network-analyzer`
- `/memory-triage`
- `/helper`
- `/history`
- `/users`

Additional APIs:
- `/api/search/events`
- `/api/analytics/overview`
- `/api/v1/cases`, `/api/v1/cases/<id>`, `/api/v1/cases/<id>/timeline`, `/api/v1/cases/<id>/evidence`, `/api/v1/cases/<id>/export/security-findings`
- `/api/v1/findings`, `/api/v1/findings/<id>`, `/api/v1/findings/<id>/history`, `PATCH /api/v1/findings/<id>` (triage lifecycle)
- `POST /api/v1/integrations/velociraptor/ingest` (VQL results import)
- `POST /api/v1/integrations/threatdock/handoff` (ThreatDock case-handoff receiver, bearer token)
- `POST /api/v1/integrations/malware-package/ingest` (FLARE VM malware analysis package receiver; bearer token or editor/admin session)
- `GET /api/v1/cases/<id>/rule-drafts`, `GET /api/v1/cases/<id>/report` (rule drafts and rendered DFIR case report)

## Case Investigation and Evidence Export

Cases group artifacts and analysis jobs under one investigation. The API v1
workspace endpoints are tenant-scoped and follow the same ownership rules as
the rest of the API (admins see every case in their tenant, analysts see their
own cases, super-admins see all tenants):

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/cases` | List accessible cases with artifact/job/finding/rule/timeline counters |
| `GET /api/v1/cases/<id>` | Case detail: artifacts, jobs, findings, rule matches and workspace links |
| `GET /api/v1/cases/<id>/timeline` | Unified timeline across log, network, memory, artifact and rule sources |
| `GET /api/v1/cases/<id>/evidence` | Artifact chain of custody with live SHA-256 verification |
| `GET /api/v1/cases/<id>/rule-drafts` | YARA/Sigma rule drafts attached to the case (content included) |
| `GET /api/v1/cases/<id>/report` | Rendered DFIR case report as JSON (`?format=markdown` for a `.md` download) |
| `GET /api/v1/cases/<id>/export/security-findings` | Download a `security-findings` v0.1 bundle |

### Unified timeline

`GET /api/v1/cases/<id>/timeline` merges these sources into one chronological
list: `artifact.registered`, `job.queued`, `job.started`, `job.completed` /
`job.failed` / `job.partial`, `finding.detected`, `<engine>.match` and the
analysis markers stored in `TimelineEvent`. Say `source=logs`, `kind=finding`,
`severity=high`, `q=powershell`, `since=...`, `until=...`, `limit=200`,
`order=desc` to narrow it down. A completed job that already wrote an
`*.analysis.complete` marker is not duplicated by a second `job.completed`
event.

Log, network and memory analyzers accept an optional `case_id` (form field or
query parameter, also offered as an "Add to Case" selector in the classic
forms). A case can therefore hold artifacts and analyses from several sources,
and one timeline covers all of them; submissions without `case_id` keep the
existing behaviour of auto-creating a per-type daily case.

Every item carries `id`, `timestamp`, `kind`, `source`, `event_type`, `title`,
`severity`, `refs`, `details` and an `integrity_hash` (SHA-256 over a canonical
serialization of the event). Re-reading an unchanged case yields the same
hashes, so a timeline excerpt can be checked against a later export.

### Evidence chain of custody

`GET /api/v1/cases/<id>/evidence` lists every artifact in the case together
with its ingestion SHA-256, size, storage reference, uploader, related analysis
jobs and an ordered custody trail (`artifact.registered`, `job.submitted`,
`job.<state>`). With the default `verify=1`, the stored file is read again and
hashed:

- `verified`: recomputed SHA-256 matches the recorded hash;
- `mismatch`: the file changed after ingestion;
- `unavailable`: a recorded hash exists but the stored file is missing;
- `unhashed`: the artifact has no recorded hash (for example an inline paste);
- `skipped`: `verify=0` was requested.

The response never exposes the server-side storage path. Verification is also
written to the audit log (`case.evidence.verify` / `case.evidence.view`).

### security-findings export

`GET /api/v1/cases/<id>/export/security-findings` returns a bundle following the
shared `security-findings` v0.1 format (`Finding`, `Evidence` and `Bundle`
documents with `schema_version: "0.1"`, fixed status/severity buckets and
referential integrity between findings and evidence). Forensis findings and
Sigma rule matches are mapped as follows:

| Forensis record | security-findings mapping |
| --- | --- |
| `Finding` | finding; `title`/`description`/`created_at` kept, severity normalized to the five-level scale, category mapped to the shared enum, status from the triage lifecycle (default `open`) |
| Sigma `RuleMatch` | finding with category `alert` and `identifiers.rule_id` |
| `RuleMatch` with `finding_id` set | attached to the linked finding as supporting evidence instead of a duplicate finding |
| Finding / rule match record | evidence `kind: "match"`; the serialized record is `content`, and `hash`/`size_bytes` describe that exact UTF-8 content |
| `Artifact` | evidence `kind: "artifact"` with the ingestion SHA-256; shared by every finding produced from that artifact |
| `Case` / `Artifact` | `asset` (`type: "case"` or `type: "artifact"`, id, name, `case:<case_key>` location) |

Finding IDs are deterministic per case (`forensis:finding:<digest>` and
`forensis:rule:<digest>`), evidence IDs are derived from their finding, and
duplicate detections get a numeric suffix. Detection evidence content is capped
at 16,384 characters; when truncated, the hash and size describe the stored
content and `metadata.content_truncated` / `metadata.original_content_chars`
record what happened. Triage state is exported as-is: `status` and
`remediation` are top-level finding fields, `updated_at` is set when a finding
has been triaged, and `assignee`, `triage_note`, `triaged_by` and `triaged_at`
live in `attributes`. Untriaged findings stay `open` and omit those optional
fields rather than inventing values. Standalone Sigma rule matches do not have
a `Finding` lifecycle row and therefore export as `open`. Artifact hashes are
the values recorded at ingestion; run the evidence endpoint to re-verify stored
files.

The same exports are available offline through the CLI, which talks directly to
the database and does not need a running web server or Celery worker:

```bash
python scripts/export_case.py --list
python scripts/export_case.py --case-key CASE-20261224-A1B2C3 \
    --format security-findings --output bundle.json
python scripts/export_case.py --case-id 7 --format timeline --source logs \
    --since 2026-12-24T00:00:00Z
python scripts/export_case.py --case-id 7 --format evidence --no-verify
```

Use `--db-uri` or `FORENSIS_DB_URI` to point at a specific database (default:
`instance/forensis.db`), and `--tenant` to refuse cases outside a tenant.

Known limits: the timeline endpoint builds a case's events in memory before
filtering and slicing, so very large cases should use `since`/`until` or the
CLI; live evidence verification reads each stored artifact in full; standalone
Sigma rule matches have no triage row (see [Finding Triage Lifecycle](#finding-triage-lifecycle));
and analyses started without a `case_id` remain in separate auto-created
per-type cases.

## Finding Triage Lifecycle

Findings start in the `open` status and move through the same vocabulary as the
shared `security-findings` v0.1 format:

| Status | Meaning |
| --- | --- |
| `open` | Detection is current and not yet triaged (default) |
| `triaged` | Reviewed and classified, work not started |
| `in_progress` | Investigation or remediation is underway |
| `resolved` | Fixed or otherwise closed as handled |
| `accepted` | Risk accepted without remediation |
| `false_positive` | Investigated and dismissed |

Each `Finding` row carries `status`, `assignee`, `remediation`, `triage_note`,
`triaged_at`, `triaged_by` and `updated_at` (migration
`20261224_0001_finding_triage`) plus `due_at` (migration
`20261225_0001_finding_sla`). Updates are validated and strict: unknown fields,
unknown statuses, non-string values, ambiguous dates and over-long text are
rejected with `400` instead of being silently ignored. `assignee`,
`remediation`, `note` and `due_at` accept an empty string or `null` to clear
the value; `note` is an alias for `triage_note`. Status aliases such as
`false positive`, `in-progress` or `closed` are normalized for reads and
exports.

### Due date and SLA

`due_at` is the remediation deadline. A datetime value must carry a timezone
(`Z` or an offset) and is stored as the equivalent UTC instant; a date-only
value (`2026-12-31`) means the end of that day in UTC
(`2026-12-31T23:59:59.999999Z`). Naive datetimes are rejected so the deadline
is never ambiguous.

SLA state is derived on read from `status`, `due_at` and the current time; it
is never persisted, so no stale SLA flag can be left behind:

| State | Condition |
| --- | --- |
| `none` | no `due_at` |
| `overdue` | open finding with `due_at` in the past |
| `due_soon` | open finding due within the next 24 hours |
| `on_track` | open finding due more than 24 hours from now |
| `closed` | finding in `resolved`, `accepted` or `false_positive`; the SLA clock stops, even if the deadline passed |

Every finding payload includes `due_at` and `sla` (`state`, `is_overdue`,
`due_soon`, `remaining_seconds`, `due_soon_hours`). List and case summaries
include SLA counts (`by_state`, `with_due`, `overdue`, `due_soon`,
`unassigned_overdue`). The list filters `sla=<state>[,<state>]` and
`overdue=1` use the same rules, and `sort=due` orders findings with a deadline
first (earliest first) with no-deadline findings last.

### Triage API

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/findings` | viewer | List accessible findings; filters: `case_id`, `status`, `severity`, `assignee`, `source_type`, `q`, `unassigned`, `limit` (1–500), `offset` |
| `GET` | `/api/v1/findings/<id>` | viewer | Finding detail with raw detection record and triage audit history |
| `GET` | `/api/v1/findings/<id>/history` | viewer | `finding.triage_updated` audit events, newest first |
| `PATCH` | `/api/v1/findings/<id>` | editor/admin | Update `status`, `assignee`, `remediation` and/or `note` |
| `POST` | `/api/v1/findings/<id>/triage` | editor/admin | Same payload as `PATCH` |
| `POST` | `/api/v1/findings/bulk-triage` | editor/admin | Apply one triage payload (including `due_at`) to up to 200 findings |

`GET /api/v1/findings` also accepts `sla` (comma-separated states), `overdue=1`
and `sort` (`updated` default, `created`, `due`). The response `triage` object
carries `total`, `by_status`, `assigned`, `unassigned` and `sla`.

Access follows the existing case ownership rules: admins see every finding in
their tenant, analysts see findings in cases they own (or jobs they submitted),
super-admins see all tenants, and viewers can read but cannot update. A `PATCH`
with the same values as the current state returns `changed: false` and writes no
audit event.

```bash
curl -X PATCH http://localhost:5000/api/v1/findings/42 \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"status":"in_progress","assignee":"alice@example.com","remediation":"Isolate host and rotate credentials.","note":"Escalated to IR."}'
```

Response:

```json
{
  "id": 42,
  "status": "in_progress",
  "assignee": "alice@example.com",
  "remediation": "Isolate host and rotate credentials.",
  "triage_note": "Escalated to IR.",
  "changed": true,
  "updated_fields": ["assignee", "remediation", "status", "triage_note"],
  "triaged_at": "2026-12-24T10:15:00.000000Z",
  "triaged_by": "analyst",
  "due_at": null,
  "sla": {"due_at": null, "state": "none", "is_overdue": false, "due_soon": false, "remaining_seconds": null, "due_soon_hours": 24},
  "links": {"self": "...", "history": "...", "case": "..."}
}
```

Successful changes write a `finding.triage_updated` audit event with
`resource_type: "finding"`, `resource_id: <finding id>` and metadata containing
the case id/key, new status/assignee, `due_at`, derived `sla_state` and a
per-field change set (remediation and note are recorded as before/after
presence, length and a short preview; `due_at` as before/after RFC 3339
timestamps). Rejected updates write no audit event and change nothing.

### Bulk triage

`POST /api/v1/findings/bulk-triage` applies one validated triage payload to a
set of findings:

```bash
curl -X POST http://localhost:5000/api/v1/findings/bulk-triage \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"ids":[42,43,44],"updates":{"status":"in_progress","assignee":"alice@example.com","due_at":"2026-12-31"}}'
```

- `ids` is a non-empty array of unique positive integer ids (numeric strings
  are accepted) up to 200 entries. `updates` accepts the same fields as
  `PATCH /api/v1/findings/<id>` and must contain at least one change.
- Access is checked for every id before anything is written. The batch is
  all-or-nothing: any missing id returns `404` (`missing_ids`), any inaccessible
  id returns `403` (`forbidden_ids`), and in both cases nothing is updated and
  no audit event is written.
- Findings whose values already match are reported as unchanged and write no
  audit event. Changed findings are committed in one transaction and each gets
  its own `finding.triage_updated` audit event tagged with `bulk: true`,
  `bulk_size` and `bulk_requested_ids`.
- The response contains `requested`, `updated`, `unchanged`, `updated_ids`,
  `updated_fields` and a `results` array with each finding summary, `changed`
  and `updated_fields`.

Clear deadlines for a batch with
`{"ids":[42,43],"updates":{"due_at":""}}`; clearing `assignee`, `remediation` or
`note` works the same way with an empty string.

### Triage in the workspace and export

- `GET /api/v1/cases/<id>` returns triage fields on each finding and a
  `finding_triage` summary (`total`, `by_status`, `assigned`, `unassigned`,
  `with_remediation`).
- Timeline `finding.detected` events include the current `status` and
  `assignee` in `details`.
- The `security-findings` export maps triage state to `status`, `remediation`,
  `updated_at` (when triaged) and `attributes.assignee` / `triage_note` /
  `triaged_by` / `triaged_at`; `summary.by_status` reflects the stored
  lifecycle.
- The Cases workspace Findings tab exposes inline status, assignee,
  remediation and note controls and shows the triage summary.

Limitations: triage and SLA fields are stored on `Finding` rows only.
Standalone Sigma `RuleMatch` rows are exported as `open` findings without a due
date and are not triageable until a finding row is linked to them. `closed`
means the SLA clock has stopped; it does not record whether a finding was
closed before or after its deadline, and closed findings are never counted as
overdue. Bulk triage applies the same payload to every selected finding (no
per-finding overrides), is limited to 200 findings per request and is
all-or-nothing on access failures.

## Velociraptor VQL Ingestion

Forensis ingests VQL results through a file adapter and, when configured, live
Velociraptor API operations (see
[Velociraptor Live API Bridge](#velociraptor-live-api-bridge)). Export results
with `velociraptor query --format json`, `velociraptor artifacts collect
<Artifact> --format json`, or a VQL drilldown download, then import the
JSON/JSONL/CSV through the API or CLI.

### Accepted input shapes

| Format | Accepted documents |
| --- | --- |
| `json` | Row array (`[{"Pid": 1}]`); envelope with `rows` / `items` / `results` / `data` / `records`; columnar `{"columns": [...], "rows": [[...]]}`; multi-artifact `{"artifacts": [{"name": "...", "rows": [...]}]}`; a bare single row object |
| `jsonl` / `ndjson` | One JSON object per non-empty line |
| `csv` | Header row plus data rows; short rows are padded with empty strings, wider rows are rejected, header names must be non-empty and unique |

Envelope metadata is understood when present: `artifact` / `artifact_name`
(plus per-entry `name` for multi-artifact envelopes) and `client` (string or an
object carrying `hostname`, `client_id`, `fqdn`, `id` or `name`). Explicit
`artifact` / `client` arguments override the envelope. Format is taken from the
`format` argument, the filename extension (`.json`, `.jsonl`, `.ndjson`,
`.csv`), the content type, or auto-detected from the body.

### Limits and validation

| Limit | Value | Behaviour |
| --- | --- | --- |
| Payload size | 5 MiB | `413 payload_too_large` |
| Rows | 5,000 | `413 too_many_rows` |
| Columns per row | 200 | `413 too_many_columns` |
| Field length | 1,024 chars | Value truncated with `...`; counter reported as `truncated_fields` |
| Stored row preview | 4 KiB | Full rows stay in the stored artifact; DB copies (finding `raw_json`, row timeline details) are bounded (`row_truncated: true`) |
| Findings per import | 500 | First 500 detections stored; `detections_truncated: true` |
| Row timeline events | 300 | First 300 rows become `velociraptor.vql.row` events; the rest stay in the artifact |
| Artifact name / client | 128 chars | Truncated with `...` |

Empty payloads, invalid UTF-8, malformed JSON/JSONL/CSV, non-object rows,
missing column headers and envelope objects without rows are rejected with
`400` and a machine-readable `error` plus `details`. Validation runs before any
database or file write, and a failed import removes any artifact file it
created.

### Detection mapping

Every row is stored in the artifact and (up to the caps above) on the case
timeline. A row becomes a `Finding` when any of these signals applies:

1. An explicit severity field (`severity`, `Severity`, `level`, `risk`,
   `risk_level`, `alert_level`, `severity_level`) maps to `medium`, `high` or
   `critical` (`low`/`info` alone is not a detection).
2. An explicit truthy flag (`suspicious`, `is_suspicious`, `malicious`,
   `detected`, `hit`, ...) is present; this yields at least `high`.
3. Row text matches a documented behavioural indicator: malware/credential
   tooling (mimikatz, sekurlsa, lsass dump, ransom/vssadmin shadow deletion,
   Cobalt Strike/beacon/webshell), suspicious command execution (encoded or
   hidden PowerShell, mshta, regsvr32, rundll32, wscript), persistence
   (schtasks, new-service, Run keys, startup folder, crontab), defense evasion
   (Defender/AMSI tampering, `net user /add`, event-log clearing), lateral
   movement (psexec, wmic /node, winrs, smbexec) and exfiltration (rclone, curl
   upload).

The highest matching severity wins, the first matching category is used, and
`raw_json` records the row index, matched rules, explicit severity/flag and the
artifact SHA-256. Titles prefer explicit title/name/summary/message fields and
fall back to the matched indicator plus artifact name. These heuristics are
triage aids, not a replacement for Sigma/YARA or Velociraptor's own artifact
logic.

### Import result

An import creates (or attaches to) a case and writes:

- `Case`: existing case, or a new `VR-YYYYMMDD-XXXXXX` case with metadata
  (`source: "velociraptor_ingest"`, artifact/client/format/rows/findings and
  `last_velociraptor_ingest`);
- `Artifact`: `artifact_type: "velociraptor_vql"`, the original payload bytes
  stored under the upload directory with the ingestion SHA-256 and size;
- `AnalysisJob`: `job_type: "velociraptor"`, state `succeeded`, stage
  `complete`, progress 100 and a result summary;
- `Finding` rows (`source_type: "velociraptor"`, status `open`, linked to the
  job) and `TimelineEvent` rows (`velociraptor.ingest` summary plus bounded
  `velociraptor.vql.row` events);
- an audit event `velociraptor.ingest` with counts, SHA-256 and ingest source.

### API

`POST /api/v1/integrations/velociraptor/ingest` requires a logged-in
editor/admin session and accepts:

- JSON body with `content` (string or JSON value) plus optional `case_id`,
  `artifact`, `client`, `title`, `format`, `filename`;
- a raw JSON VQL document (`application/json` body that is not a `content`
  wrapper), with options in query parameters (`?case_id=7&format=jsonl`) or
  envelope metadata;
- `multipart/form-data` with a `file` field (or form `content`) plus the same
  options as form fields.

```bash
curl -X POST http://localhost:5000/api/v1/integrations/velociraptor/ingest \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"case_id":7,"artifact":"Windows.System.Processes","client":"WS-042","content":"[{\"Pid\":1,\"Name\":\"explorer.exe\"}]"}'

curl -X POST http://localhost:5000/api/v1/integrations/velociraptor/ingest \
  -b cookies.txt -F case_id=7 -F artifact=Windows.System.Processes \
  -F file=@processes.json
```

The response is `201` with `case`, `artifact`, `job`, `rows`, `findings`,
`by_severity`, `timeline_events`, `detections_truncated`, `input_sha256` and
`links` (`case`, `timeline`, `evidence`, `export_security_findings`).

### CLI

```bash
# Validate and preview detections without writing
python scripts/ingest_velociraptor.py --file processes.json --dry-run \
    --artifact Windows.System.Processes

# Create a new case
python scripts/ingest_velociraptor.py --file processes.json \
    --artifact Windows.System.Processes --client WS-042 \
    --owner analyst --upload-dir uploads

# Attach to an existing case (by id or key); JSONL/CSV and stdin also work
python scripts/ingest_velociraptor.py --file results.jsonl --format jsonl \
    --case-key CASE-20261224-A1B2C3
```

`--db-uri` or `FORENSIS_DB_URI` selects the database (default
`instance/forensis.db`), `--tenant` overrides the tenant check, `--owner`
assigns an auto-created case to an existing user and records the audit actor,
and `--output` writes the JSON summary to a file.

## Velociraptor Live API Bridge

Velociraptor's automation API is a streaming gRPC service protected by mutual
TLS. The official `velociraptor` binary ships a built-in API client, so
Forensis drives that client headlessly instead of vendoring the protobuf
definitions and a gRPC stack:

```text
velociraptor --api_config api.config.yaml query <VQL> --format jsonl --timeout 60 --env Key=Value
```

The client certificate, key and CA live in the API client config created on
the Velociraptor server:

```bash
velociraptor --config server.config.yaml config api_client --name forensis --role api,investigator api.config.yaml
```

The Forensis API user needs the `api` role for queries plus the permissions for
the operations you intend to allow (`investigator`/`reader` for reads,
`start_hunt` for hunts; see Velociraptor's API and artifact security docs).
Forensis admins can run ad-hoc VQL, so the certificate is the real permission
boundary; grant the least privilege that covers your workflows.

### Configuration

| Environment variable | Default | Purpose |
| --- | --- | --- |
| `FORENSIS_VELOCIRAPTOR_BIN` | `velociraptor` | Binary name on `PATH` or absolute path to the Velociraptor CLI |
| `FORENSIS_VELOCIRAPTOR_API_CONFIG` | unset | Path to the API client config (mTLS certificate + connection string). Unset disables live operations (`503 velociraptor_not_configured`); the file adapter keeps working. |
| `FORENSIS_VELOCIRAPTOR_TIMEOUT_SECONDS` | `60` | Default per-query timeout, clamped to 1–300 seconds |

The binary runs without a shell, in a temporary working directory, with a
minimal passthrough environment, a hard process timeout, a 5 MiB stdout cap and
stderr kept out of HTTP responses. In Docker deployments, mount the
`velociraptor` binary and the API config into the container and set these
variables in `.env` (the compose `forensis` service loads `.env`).

`GET /api/v1/integrations/velociraptor/live/status` (editor/admin) reports
`ready`, `binary_found`, `api_config_found`, `api_config_valid`, the effective
timeout, the supported operations and the known limitations without exposing
filesystem paths. Live action endpoints require the Forensis `admin` role.
The API config must be a client config carrying `api_connection_string` and
`name`; anything else (for example a server config) is rejected with
`503 velociraptor_config_invalid` so the Velociraptor CLI can never fall back
to running a query locally on the Forensis host.

### Live operations

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/v1/integrations/velociraptor/live/status` | editor/admin | Bridge readiness and limitations |
| `POST` | `/api/v1/integrations/velociraptor/live/query` | admin | Run ad-hoc VQL through the API and ingest the rows |
| `POST` | `/api/v1/integrations/velociraptor/live/hunts` | admin | Create a hunt through VQL `hunt()` |
| `POST` | `/api/v1/integrations/velociraptor/live/hunt-results` | admin | Read one hunt artifact's results through `hunt_results()` and ingest them |

#### Query

```bash
curl -X POST http://localhost:5000/api/v1/integrations/velociraptor/live/query \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"vql":"SELECT * FROM info()","env":{"Host":"WS-042"},"artifact":"Windows.System.Processes","client":"WS-042","case_id":7}'
```

- `vql` (required) is the VQL text. `env` is an optional map of VQL environment
  variables (strings, numbers or booleans; structured values should be
  JSON-encoded and decoded with `parse_json()` in VQL). Variable values are
  passed as `--env` flags and are **not** written to the audit log; only the
  variable names are. The audit event stores a SHA-256, length and 200-character
  preview of the VQL, so do not embed secrets in VQL text.
- Optional: `case_id`, `artifact` (default `Velociraptor.LiveQuery`), `client`,
  `title` (new cases only) and `timeout_seconds` (1–300, overriding the
  configured default).
- Output is streamed as JSONL and ingested with the same parser, limits,
  detection heuristics, artifact storage and timeline rules as the file
  adapter. A query that returns zero rows still records the case, the empty
  artifact, a succeeded job and the ingest timeline event.
- The response is `201` with the ingest summary plus a `live` object
  (`operation`, `transport`, `vql_sha256`, `vql_chars`, `env_keys`,
  `timeout_seconds`, `duration_ms`, `stdout_bytes`) and `links`.
- Malformed upstream output returns `502 velociraptor_invalid_output`; a
  Velociraptor exit failure returns `502 velociraptor_query_failed`; timeouts
  return `504 velociraptor_timeout`. Upstream stderr is recorded in the failed
  audit event (`stderr_preview`, 500 chars) but is not returned to the client.

#### Hunt creation

```bash
curl -X POST http://localhost:5000/api/v1/integrations/velociraptor/live/hunts \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"artifacts":["Windows.System.Pslist"],"description":"Triage WS-042","spec":{"Windows.System.Pslist":{"Pid":4}},"tags":["forensis"],"case_id":7}'
```

- `artifacts` (required, 1–32 validated artifact names) is the hunt target;
  `spec` optionally maps artifact names (must be listed in `artifacts`) to
  parameter dicts; optional `description` (≤1024 chars), `tags`,
  `include_labels`, `exclude_labels` (≤32 entries each), `expires_hours` (1–720,
  default 24), `pause` (default `true`) and `case_id`.
- **Hunts are created paused by default** so nothing runs on endpoints until an
  operator starts the hunt in Velociraptor. Pass `"pause": false` to start
  collection immediately.
- Artifacts, spec, labels and tags are serialised to one JSON environment
  variable (`HuntParams`) and decoded by a constant VQL query with
  `parse_json(data=HuntParams)`; request values are never interpolated into VQL
  text.
- With `case_id`, Forensis records a `velociraptor.hunt.created` timeline event
  and `last_velociraptor_hunt` case metadata; the response `links` point at the
  case. Without `case_id` the hunt is only audited (`velociraptor.live.hunt`),
  with `resource_type: "velociraptor"` and `resource_id: <hunt id>`.
- The response is `201` with `hunt` (`hunt_id`, `paused`, artifacts,
  description, labels, `expires_hours`, `case_id`), `case`, `case_key`, a
  bounded `rows` preview of the raw `hunt()` result, `row_count` and `live`.
  Missing/invalid `HuntId` from Velociraptor returns
  `502 velociraptor_hunt_failed` and leaves the case unchanged.

#### Hunt results

```bash
curl -X POST http://localhost:5000/api/v1/integrations/velociraptor/live/hunt-results \
  -H "Content-Type: application/json" -b cookies.txt \
  -d '{"hunt_id":"H.ABC123DEF","artifact":"Windows.System.Pslist","source":"BasicInformation","case_id":7}'
```

- `hunt_id` is required. Optional `artifact` and `source` select one hunt
  artifact/source; when `artifact` is omitted Velociraptor's `hunt_results()`
  defaults to the first artifact in the hunt. `source` requires `artifact`.
  Optional `case_id`, `title` (new cases only) and `timeout_seconds`.
- The constant query is `SELECT * FROM hunt_results(hunt_id=HuntId, ...)` with
  validated values passed as environment variables. Results are ingested like
  a live query with `ingest_source: "live_hunt"`; the default artifact label is
  the requested artifact or `Velociraptor.Hunt.<hunt_id>`.
- There is no automatic polling or wait: call `hunt-results` again after the
  hunt has run. The response is `201` with the ingest summary plus `live`.

#### Audit and CLI

Successful operations write `velociraptor.live.query`, `velociraptor.live.hunt`
or `velociraptor.live.hunt_results` audit events in addition to the
`velociraptor.ingest` event written by the shared ingestion pipeline. Failed
operations are audited with `status: "failed"`, the error code and any stderr
preview.

The same operations are available headlessly without a web session:

```bash
python scripts/velociraptor_live.py status

python scripts/velociraptor_live.py query \
  --vql "SELECT * FROM info()" --artifact Windows.System.Processes \
  --env Host=WS-042 --owner analyst

# Hunts are paused unless --no-pause is passed
python scripts/velociraptor_live.py hunt \
  --artifact Windows.System.Pslist --description "Triage WS-042" \
  --case-key CASE-20261224-A1B2C3

python scripts/velociraptor_live.py hunt-results --hunt-id H.ABC123DEF \
  --artifact Windows.System.Pslist --case-key CASE-20261224-A1B2C3
```

`--velociraptor-bin`, `--api-config` and `--timeout` override the environment;
`--db-uri`/`FORENSIS_DB_URI`, `--tenant`, `--owner` and `--output` work like
the file-ingest CLI. Exit codes: `2` invalid input or rejected request, `3`
configuration/database/case not found, `4` forbidden, `5` upstream
Velociraptor failure or timeout. `--verbose` prints the captured Velociraptor
stderr excerpt on failure.

### Limitations and gaps

- The bridge depends on the `velociraptor` binary and an API client config on
  the Forensis host; it does not implement a native Python gRPC client and
  cannot run live operations without that binary.
- Only `query`, `hunt` creation and `hunt_results` ingestion are exposed. VFS
  file downloads, `PushEvents` streaming and `LSP` query validation are not
  bridged.
- Hunts are not auto-started, awaited or polled by Forensis; starting a paused
  hunt and deciding when to fetch results stays an operator decision.
- `hunt_results` reads one artifact/source per call; reading every artifact in
  a multi-artifact hunt requires one call per artifact.
- A per-client collection wait (`collect_client()` + `source()`) is possible
  through the live query endpoint as raw VQL, but has no dedicated endpoint or
  result waiting UI.
- Velociraptor's built-in API client exits `0` when a server-side query
  timeout cancels the stream; the bridge treats known timeout markers in
  stderr (`Collection timed out`, `Query API timeout reached`, `Timeout Error`)
  as `504`. A hang in the client process itself is caught by the hard process
  timeout.
- Live actions are admin-only in Forensis and the policy is checked before the
  Velociraptor binary is executed; access to the Velociraptor server itself is
  governed by the API certificate roles.
- CI exercises the bridge through a stub CLI (real subprocess boundary, argv,
  environment, timeout, output caps, endpoints and audit), not against a live
  Velociraptor server. Run `live/status` and a benign query in your environment
  before enabling hunts. The `hunt()` result shape varies across Velociraptor
  versions; the bridge accepts `HuntId` at the top level, as `hunt_id`, or
  nested under `Request`.

## ThreatDock Case Handoff Receiver

`POST /api/v1/integrations/threatdock/handoff` is the receiving end of
ThreatDock's case handoff. ThreatDock wraps a `security-findings` v0.1 bundle in
an envelope (`event: "threatdock.case.handoff"`, `handoff`, `bundle`) and sends
it with `Authorization: Bearer <token>` plus optional `X-ThreatDock-Event:
case.handoff` and `X-ThreatDock-Case: <case_key>` headers.

### Configuration

| Environment / app config | Default | Purpose |
| --- | --- | --- |
| `FORENSIS_HANDOFF_TOKEN` | unset | Shared bearer token. The endpoint returns `503 handoff_not_configured` while unset and `401` for a missing/invalid token. |
| `FORENSIS_HANDOFF_TENANT_ID` | `default` | Tenant that owns cases created by handoffs |
| `FORENSIS_HANDOFF_OWNER` | unset | Existing Forensis username in the handoff tenant that owns imported cases. Without it handoff cases have no owner and are visible to admins/super-admins only. |

Configure ThreatDock with destination `forensis`:
`FORENSIS_HANDOFF_URL=https://forensis.example/api/v1/integrations/threatdock/handoff`
and the same bearer secret in `FORENSIS_HANDOFF_TOKEN`. Terminate TLS at your
reverse proxy; the receiver itself does not enforce HTTPS, and the bearer token
is compared in constant time and never logged or echoed. Failed authentication
writes `handoff.auth_failed` audit events (reason only, never the token).

### Validation and contract

The receiver validates the envelope and the embedded `security-findings` v0.1
bundle before writing anything:

- `event` must be `threatdock.case.handoff`; `handoff` and `bundle` are objects;
- `handoff.case_key` must match `^[A-Za-z0-9][A-Za-z0-9._:-]*$` (max 64 chars)
  and title/notes/severity/timestamps/alert ids are type- and length-checked;
- `bundle.schema_version` must be `0.1`; findings and evidence must satisfy the
  shared v0.1 required fields, enums, ID/asset/source/timestamp shapes and
  referential integrity (finding evidence references exist, no duplicate IDs,
  no orphan evidence, `evidence.finding_id` points at a referencing finding);
- `bundle.summary.total`, `by_status` and `by_severity` must match the findings;
- limits: at most 500 findings, 1,000 evidence records and 10 MiB request body
  (`413` when exceeded; `400 invalid_handoff` with `details` for contract
  violations; `409 case_exists` when the `case_key` is already known).

Unknown fields on a finding or evidence record are rejected. Additional fields
on the handoff block and bundle attributes are ignored for forward
compatibility, so newer ThreatDock versions can add context without breaking
older receivers.

### Imported records

| Handoff / bundle | Forensis record |
| --- | --- |
| `handoff.case_key` | `Case.case_key` (kept verbatim; duplicate keys are rejected) |
| `handoff.title`, `handoff.notes`, `handoff.severity` | Case title (fallback `ThreatDock handoff <key>`), description and severity (`info` maps to `low`) |
| Original envelope bytes | `Artifact` (`artifact_type: "threatdock_handoff"`, stored file + SHA-256) and case metadata (`source: "threatdock_handoff"`, handoff context, bundle summary) |
| Bundle findings | `Finding` rows (`source_type: "threatdock"`) with severity, category, title, description, status, assignee (`attributes.assignee`), remediation, indicator (`identifiers.alert_id`/`rule_id`/asset id), event reference (bundle finding id) and the full finding plus referenced evidence in `raw_json` |
| Triaged bundle findings | `triaged_at` from `updated_at`, `triaged_by: "ThreatDock"`; `open` findings stay untriaged |
| Handoff receipt | `TimelineEvent` (`threatdock.handoff.received`) and `AnalysisJob` (`job_type: "threatdock_handoff"`, succeeded) plus `audit_log` action `handoff.received` |

Imported findings are immediately triageable through the triage API/UI and
exportable again as a `security-findings` bundle; the imported envelope stays in
the artifact so the evidence manifest re-verifies it.

```bash
curl -X POST http://localhost:5000/api/v1/integrations/threatdock/handoff \
  -H "Authorization: Bearer $FORENSIS_HANDOFF_TOKEN" \
  -H "X-ThreatDock-Event: case.handoff" \
  -H "Content-Type: application/json" \
  --data @handoff.json
```

Response `201`:

```json
{
  "event": "threatdock.case.handoff",
  "case": {"id": 9, "case_key": "TD-20261224-A1B2C3", "title": "...", "severity": "critical", "created": true},
  "artifact": {"id": 12, "sha256": "...", "size_bytes": 4096},
  "job": {"id": 15, "state": "succeeded"},
  "imported": {"findings": 2, "evidence": 2, "by_status": {"open": 1, "resolved": 1, "...": 0}},
  "links": {"case": "...", "timeline": "...", "evidence": "...", "export_security_findings": "..."}
}
```

Limitations: one shared bearer token per Forensis instance (no per-tenant
tokens or HMAC signatures); evidence records are validated and preserved inside
the raw finding/artifact but are not materialised as separate rows because
Forensis has no `Evidence` table; duplicate delivery is rejected by `case_key`
rather than merged; owner assignment requires `FORENSIS_HANDOFF_OWNER`.

## Malware Analysis Package Ingestion (flare-vm-mcp → Forensis)

The private `flare-vm-mcp` repository runs the malware analysis on an isolated
FLARE VM and builds a `malware.analysis.package` v1.0 document: sample hashes,
normalized IOCs and detection indicators, ATT&CK techniques, existing YARA
matches, **draft YARA and Sigma rules**, a summary and a Markdown report. This
receiver turns that package into a triageable case.

```bash
# HTTP receiver (machine token)
curl -X POST https://forensis.example/api/v1/integrations/malware-package/ingest \
  -H "Authorization: Bearer $FORENSIS_MALWARE_PACKAGE_TOKEN" \
  -H "Content-Type: application/json" \
  --data @malware_package.json

# offline CLI on the Forensis host
python scripts/ingest_malware_package.py --file malware_package.json --owner analyst

# attach to an existing triage/workspace case instead of creating one
python scripts/ingest_malware_package.py --file malware_package.json --case-key CASE-20261225-A1B2C3
```

### Configuration

| Environment / app config | Default | Purpose |
| --- | --- | --- |
| `FORENSIS_MALWARE_PACKAGE_TOKEN` | unset | Shared bearer token for the automated pipeline. When set, the ingest route requires `Authorization: Bearer <token>`; when unset it accepts an authenticated editor/admin session. |
| `FORENSIS_MALWARE_PACKAGE_TENANT_ID` | `default` | Tenant that owns token-authenticated package cases |
| `FORENSIS_MALWARE_PACKAGE_OWNER` | unset | Existing Forensis username in that tenant that owns auto-created cases |

### Validation and limits

The package is validated before anything is written: `kind`, `schema_version`,
`source`, `case_key`, `sample`/`hashes` digest agreement, `summary` enums,
`iocs`/`indicators`/`ttps` shape, unknown fields, `report_markdown`, provenance,
and the rule drafts. YARA drafts are compiled with `yara-python` and Sigma
drafts are parsed with `yaml.safe_load`; a malformed draft rejects the whole
package with `400 invalid_package` and a `details` list. Limits: 2 MiB body,
500 IOCs, 600 indicators, 60 TTPs, 30 YARA matches, 4 YARA drafts, 20 Sigma
drafts, 60 imports, 100 findings per package (`413 payload_too_large` /
`413 package_limit_exceeded` when exceeded). Errors: `400 invalid_json` /
`invalid_package` / `invalid_target`, `401 unauthorized`, `403 forbidden`,
`404 case_not_found`, `409 case_exists`.

### Idempotency and case attachment

- Without a target, the package `case_key` (`MAL-<sha256[:16]>`) becomes the
  Forensis case key. Replaying the same package bytes returns `200` with
  `idempotent: true` and the stored artifact/job/finding counts; no rows or
  files are duplicated. The same `case_key` with different package bytes returns
  `409 case_exists`.
- `?case_id=<id>` or `?case_key=<key>` (CLI `--case-id` / `--case-key`) attaches
  the package to an existing triage/workspace case. Findings are deduplicated by
  `event_ref` (`malware_package:<sha256>`, `ttp:<id>`, `yara:<rule>`) and rule
  drafts by `(rule_engine, rule_id)`; a second package can add new findings and
  drafts to the same case without duplicating existing ones.

### Imported records

| Package content | Forensis record |
| --- | --- |
| Raw package bytes | `Artifact` (`malware_package`, SHA-256) |
| `report_markdown` | `Artifact` (`malware_report`, `.md`, SHA-256) |
| Rendered case report | `Artifact` (`case_report`, `.md`, SHA-256) |
| Ingest | `AnalysisJob` (`job_type: "malware_package"`, succeeded) + `TimelineEvent` `malware.package.ingested` + audit `malware_package.ingest` |
| `sample` + `summary` | `Finding` (`source_type: "malware_package"`, category `malware`, event_ref `malware_package:<sha256>`, severity `summary.severity`, remediation from recommendations) |
| `ttps[]` | `Finding` per technique (event_ref `ttp:<id>`, severity from the package technique severity / ATT&CK tactic fallback) |
| `yara_matches[]` | `Finding` per match (event_ref `yara:<rule>`, severity from `meta.severity`, default `high`) |
| `yara_drafts[]`, `sigma_drafts[]` | `RuleDraft` rows (`rule_engine` `yara`/`sigma`, content, level, validation status, linked finding); stored separately from `RuleMatch` so a draft is not reported as a detection hit |
| `iocs[]`, `ttps[]`, summary | Case metadata (`malware_package`) plus IOC/TTP/YARA/rule-draft timeline events and a linked finding for each TTP/YARA entry |

Imported findings start in `open` and are triaged through the existing lifecycle
(`PATCH /api/v1/findings/<id>`, bulk triage, due date/SLA), appear in the case
workspace (`GET /api/v1/cases/<id>` includes `rule_drafts` and
`links.rule_drafts` / `links.report`), the timeline, the evidence manifest and
the `security-findings` v0.1 export. Rule drafts are readable through
`GET /api/v1/cases/<id>/rule-drafts` and embedded in
`GET /api/v1/cases/<id>/report`.

### Response and report

Response `201` (fresh ingest) or `200` (idempotent replay) includes `case`,
`package`, `artifact`, `report`, `case_report`, `job`, `findings` counts,
`rule_drafts` counts, `timeline_events`, `evidence` hashes, `input_sha256` and
`links` (case, timeline, evidence, rule drafts, report, export). The fresh
ingest also returns `report_markdown`, the rendered DFIR case report
(executive summary, sample/hashes, findings + triage state, ATT&CK techniques,
IOCs, YARA matches, rule drafts with full content, timeline, chain-of-custody
with integrity status, recommendations, limitations). The same report is stored
as the `case_report` artifact and can be re-rendered at any time with
`GET /api/v1/cases/<id>/report`.

The end-to-end walkthrough, full contract table, mapping, error matrix and
limitations are documented in [docs/malware-pipeline.md](docs/malware-pipeline.md).
The committed round-trip fixture is `tests/fixtures/malware_package_flare.json`
(the FLARE VM example package) and is exercised by
`tests/test_malware_package_ingest.py`.

## Production Profile (Optional)

Enable optional production-oriented stack components:

```bash
docker compose --profile dfir-prod up -d --build
```

This profile enables:
- `minio` (object storage for artifact expansion)
- `rabbitmq` (alternate queue backend option)
- dedicated queue workers: `worker_logs`, `worker_network`, `worker_memory`, `worker_rules`
- `opensearch` + `opensearch_dashboards`

`postgres` runs in the default compose stack.

Internal services (Redis, MinIO, RabbitMQ, OpenSearch, ClickHouse) are not published to the host; PostgreSQL (`5432`, for the cutover script below) and OpenSearch Dashboards (`5601`) are bound to `127.0.0.1` only.

**OpenSearch security:** the bundled single-node OpenSearch runs with `DISABLE_SECURITY_PLUGIN=true` (no authentication, no TLS) and is reachable only on the internal compose network. Do not publish port `9200`/`5601` beyond localhost. For shared or production use, enable the security plugin (set `OPENSEARCH_INITIAL_ADMIN_PASSWORD`, configure TLS certificates) and point Forensis at it with `FORENSIS_OPENSEARCH_URL=https://...`, `FORENSIS_OPENSEARCH_USERNAME`, `FORENSIS_OPENSEARCH_PASSWORD` and `FORENSIS_OPENSEARCH_VERIFY_TLS`.

Enable ClickHouse analytics profile:

```bash
docker compose --profile dfir-analytics up -d --build
```

## SQLite to PostgreSQL Cutover

1. Start PostgreSQL target and set `FORENSIS_DB_URI` to PostgreSQL.
2. Start Forensis once so schema/tables are created.
3. Run migration script:

```bash
python scripts/migrate_sqlite_to_postgres.py \
  --sqlite-path instance/forensis.db \
  --postgres-uri postgresql+psycopg://forensis:forensis_change_me@localhost:5432/forensis
```

The migration script truncates destination tables, copies rows, and realigns PostgreSQL ID sequences to prevent duplicate primary-key inserts.

Alembic upgrade/drift check:

```bash
alembic upgrade head
python scripts/check_migration_drift.py
```

## Job Pipeline (Event-Driven)

For every uploaded artifact, Forensis creates:

1. `Case` (auto-open case if no active case for same analyst/day)
2. `Artifact` (hash + metadata)
3. `AnalysisJob` (state machine tracked)

Execution flow:

1. Upload artifact
2. Create queued job
3. Worker runs parse + enrich
4. Persist normalized results
5. Async Sigma correlation (configurable)
6. Finalize findings/rule matches/timeline and update job state

Job state machine:

- `queued`
- `running`
- `partial` (core result ready, post-rule correlation still running)
- `succeeded`
- `failed`

Job stage examples:

- `artifact_received`
- `parse`
- `enrich`
- `rule_match`
- `post_rule_match`
- `complete`

## Rule QA Regression

Run automated benign/malicious regression checks:

```bash
python scripts/rule_qa.py
```

Machine-readable output:

```bash
python scripts/rule_qa.py --json
```

Expectations file:
- `qa_datasets/regression_expectations.json`

## Queue-Depth Worker Autoscaling (KEDA)

Kubernetes manifests for separated queue workers and autoscaling:

- `deploy/k8s/workers-keda.yaml`
- `deploy/k8s/README.md`

## Project Structure

```text
Forensis/
├── app.py
├── forensis/
│   ├── models.py
│   ├── analyzers/
│   │   ├── log_analyzer.py
│   │   ├── network_analyzer.py
│   │   ├── playbook_engine.py
│   │   ├── sigma_engine.py
│   │   ├── yara_engine.py
│   │   ├── threat_intel.py
│   │   ├── entity_profile.py
│   │   ├── correlation_engine.py
│   │   └── detection_pipeline.py
│   ├── services/
│   │   ├── event_search_service.py
│   │   ├── analytics_service.py
│   │   ├── job_service.py
│   │   ├── rule_service.py
│   │   ├── case_investigation_service.py
│   │   ├── finding_triage_service.py
│   │   ├── velociraptor_ingest.py
│   │   ├── velociraptor_live.py
│   │   ├── threatdock_handoff.py
│   │   └── malware_package_ingest.py
│   └── integrations/
│       └── elk_loki.py
├── forensis_core/          # optional Rust PCAP engine (PyO3 + maturin)
├── migrations/
│   └── versions/
├── deploy/
│   ├── clickhouse/
│   └── k8s/
├── docs/
│   └── malware-pipeline.md
├── .github/workflows/ci.yml
├── templates/
├── static/
├── sigma_rules/
├── yara_rules/
├── threat_intel/
├── config/
├── qa_datasets/
├── scripts/
│   ├── check_migration_drift.py
│   ├── export_case.py
│   ├── ingest_malware_package.py
│   ├── ingest_velociraptor.py
│   ├── migrate_sqlite_to_postgres.py
│   ├── rule_qa.py
│   └── velociraptor_live.py
├── instance/
├── uploads/
├── Dockerfile
├── alembic.ini
├── docker-compose.yml
├── docker-compose.dev.yml
├── requirements.in
└── requirements.txt
```

## Velociraptor Integration

Forensis supports both file-based [Velociraptor](https://docs.velociraptor.app/)
VQL result ingestion (no live server required) and live API operations through
the official Velociraptor CLI API client. Export results or query a live server
and import them through the API, CLI or the VQL Ingest page:

- **Evidence ingestion**: JSON, JSONL/NDJSON and CSV VQL results become a hashed
  `velociraptor_vql` artifact, a completed `velociraptor` analysis job, findings
  for suspicious rows and bounded timeline events (see
  [Velociraptor VQL Ingestion](#velociraptor-vql-ingestion)).
- **Case grouping**: attach an import to an existing case with `case_id` /
  `--case-id` / `--case-key`, or let Forensis create a `VR-...` case.
- **ThreatDock handoff**: cases handed off from ThreatDock are received through
  `POST /api/v1/integrations/threatdock/handoff` (see
  [ThreatDock Case Handoff Receiver](#threatdock-case-handoff-receiver)).
- **Live API bridge**: run ad-hoc VQL, create hunts (paused by default) and
  ingest hunt results through the official CLI API client (gRPC + mTLS). See
  [Velociraptor Live API Bridge](#velociraptor-live-api-bridge) for
  configuration, endpoints, safety defaults and the documented gaps.

## GRR Rapid Response (Planned)

[GRR](https://github.com/google/grr) integration for live remote forensic investigation:

- Agent listing and live flow execution from within Forensis.
- GRR hunt results ingested as structured timeline events.
- Cross-reference GRR findings with Sigma/YARA correlation engine.

## 📸 Screenshots

| Screen | Description |
|--------|-------------|
| Dashboard | Overview of active cases, job queue, and detection summary |
| Log Analyzer | Log parsing results with Sigma matches, threat scores, and enrichment |
| Network Analyzer | PCAP flow analysis with highlighted suspicious communication |
| Memory Triage | Memory dump analysis with YARA detection and indicator extraction |
| History | Past analysis sessions with export and review controls |

---

## Security Notes
- Set `FORENSIS_ADMIN_PASSWORD` or rotate the generated admin password after first login.
- Use a strong `FORENSIS_SECRET_KEY` (or keep the generated `instance/secret_key` private).
- Serve over HTTPS and set `FORENSIS_SESSION_COOKIE_SECURE=1`.
- Enable MFA for privileged users.
- Keep TI feed, baseline allowlist, and custom YARA rules under version control.
- Review uploaded artifact handling and storage policy before production use.
- Set a strong `FORENSIS_HANDOFF_TOKEN` before enabling the ThreatDock handoff receiver and serve it behind HTTPS; rotate the token like any other credential.
- Treat the Velociraptor API client config (`api.config.yaml`, containing a private key and certificate) as a secret: mount it read-only, restrict file permissions and rotate the API client certificate before expiry. Use a least-privilege Velociraptor API user and keep Forensis live actions limited to admins.
- Live hunts are created paused by default; review `artifacts`, `spec` and label targets before starting a hunt or passing `pause: false`.
- VQL imports accept untrusted content: rows are stored as evidence, detection heuristics are advisory, and the payload is never executed.

## License
See [LICENSE](LICENSE).
