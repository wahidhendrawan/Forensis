"""Case investigation workspace: timeline, evidence integrity and security-findings export."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy import create_engine

from forensis.models import (
    AnalysisJob,
    Artifact,
    AuditLog,
    Case,
    Finding,
    RuleMatch,
    TimelineEvent,
    User,
    db,
)
from forensis.services.case_investigation_service import (
    CATEGORIES,
    MAX_EVIDENCE_CONTENT_CHARS,
    SEVERITIES,
    STATUSES,
    build_security_findings_bundle,
    normalize_category,
    normalize_severity,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = REPO_ROOT / "scripts" / "export_case.py"

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
ASSET_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
HASH_RE = re.compile(r"^(sha256|sha512|sha1|md5):[0-9a-f]+$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
CWE_RE = re.compile(r"^CWE-[0-9]+$")
GHSA_RE = re.compile(r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$")

ALLOWED_BUNDLE_KEYS = {
    "schema_version",
    "generated_at",
    "source",
    "findings",
    "evidence",
    "summary",
    "attributes",
}
ALLOWED_FINDING_KEYS = {
    "schema_version",
    "id",
    "source",
    "title",
    "description",
    "severity",
    "status",
    "category",
    "created_at",
    "updated_at",
    "asset",
    "identifiers",
    "evidence",
    "remediation",
    "references",
    "attributes",
}
ALLOWED_EVIDENCE_KEYS = {
    "schema_version",
    "id",
    "finding_id",
    "kind",
    "source_tool",
    "collected_at",
    "summary",
    "content",
    "asset",
    "reference",
    "hash",
    "size_bytes",
    "metadata",
}
ALLOWED_ASSET_KEYS = {"type", "id", "name", "location"}
ALLOWED_SOURCE_KEYS = {"tool", "version", "url"}
ALLOWED_IDENTIFIER_KEYS = {
    "cve",
    "cwe",
    "ghsa",
    "advisory",
    "control_id",
    "rule_id",
    "signature_id",
    "alert_id",
    "package",
}
EVIDENCE_KINDS = {
    "snippet",
    "match",
    "log",
    "file",
    "config",
    "http_exchange",
    "screenshot",
    "artifact",
    "command_output",
    "scan_output",
    "reference",
    "other",
}


# ---------------------------------------------------------------------------
# security-findings v0.1 contract assertions
# ---------------------------------------------------------------------------


def _assert_rfc3339(value):
    assert isinstance(value, str) and "T" in value, value
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    assert parsed.tzinfo is not None, value


def _assert_asset(asset):
    assert isinstance(asset, dict)
    assert set(asset) <= ALLOWED_ASSET_KEYS
    assert {"type", "id"} <= set(asset)
    assert ASSET_TYPE_RE.match(asset["type"]), asset["type"]
    assert 1 <= len(asset["id"]) <= 1024
    if "name" in asset:
        assert 1 <= len(asset["name"]) <= 512
    if "location" in asset:
        assert 1 <= len(asset["location"]) <= 1024


def _assert_source(source, *, allow_version=True):
    assert isinstance(source, dict)
    assert set(source) <= ALLOWED_SOURCE_KEYS
    assert 1 <= len(source["tool"]) <= 128
    if allow_version and "version" in source:
        assert 1 <= len(source["version"]) <= 64
    if "url" in source:
        assert source["url"].startswith(("http://", "https://"))


def _assert_identifiers(identifiers):
    assert isinstance(identifiers, dict)
    assert set(identifiers) <= ALLOWED_IDENTIFIER_KEYS
    for value in identifiers.get("cve", []):
        assert CVE_RE.match(value)
    for value in identifiers.get("cwe", []):
        assert CWE_RE.match(value)
    for value in identifiers.get("ghsa", []):
        assert GHSA_RE.match(value)
    for key in ("control_id", "rule_id", "signature_id", "alert_id", "package"):
        if key in identifiers:
            assert isinstance(identifiers[key], str) and identifiers[key]


def assert_valid_security_findings_bundle(bundle):
    """Assert the parts of the security-findings v0.1 contract Forensis emits."""
    assert isinstance(bundle, dict)
    assert set(bundle) <= ALLOWED_BUNDLE_KEYS
    assert {"schema_version", "generated_at", "source", "findings", "evidence", "summary"} <= set(bundle)
    assert bundle["schema_version"] == "0.1"
    _assert_rfc3339(bundle["generated_at"])
    _assert_source(bundle["source"])
    assert isinstance(bundle["findings"], list)
    assert isinstance(bundle["evidence"], list)
    if "attributes" in bundle:
        assert isinstance(bundle["attributes"], dict)

    evidence_ids = set()
    for evidence in bundle["evidence"]:
        assert set(evidence) <= ALLOWED_EVIDENCE_KEYS
        required = {"schema_version", "id", "kind", "source_tool", "collected_at", "summary", "asset"}
        assert required <= set(evidence)
        assert evidence["schema_version"] == "0.1"
        assert ID_RE.match(evidence["id"]) and len(evidence["id"]) <= 256
        assert evidence["id"] not in evidence_ids, "duplicate evidence id"
        evidence_ids.add(evidence["id"])
        assert evidence["kind"] in EVIDENCE_KINDS
        assert 1 <= len(evidence["source_tool"]) <= 128
        _assert_rfc3339(evidence["collected_at"])
        assert 1 <= len(evidence["summary"]) <= 2048
        _assert_asset(evidence["asset"])
        if "finding_id" in evidence:
            assert ID_RE.match(evidence["finding_id"])
        if "reference" in evidence:
            assert 1 <= len(evidence["reference"]) <= 2048
        if "hash" in evidence:
            assert HASH_RE.match(evidence["hash"])
        if "size_bytes" in evidence:
            assert isinstance(evidence["size_bytes"], int) and evidence["size_bytes"] >= 0
        if "metadata" in evidence:
            assert isinstance(evidence["metadata"], dict)
        if "content" in evidence:
            assert isinstance(evidence["content"], str)
            expected_hash = "sha256:" + hashlib.sha256(evidence["content"].encode("utf-8")).hexdigest()
            assert evidence["hash"] == expected_hash
            assert evidence["size_bytes"] == len(evidence["content"].encode("utf-8"))

    finding_ids = set()
    references_by_finding = {}
    for finding in bundle["findings"]:
        assert set(finding) <= ALLOWED_FINDING_KEYS
        required = {
            "schema_version",
            "id",
            "source",
            "title",
            "severity",
            "status",
            "category",
            "created_at",
            "asset",
            "evidence",
        }
        assert required <= set(finding)
        assert finding["schema_version"] == "0.1"
        assert ID_RE.match(finding["id"]) and len(finding["id"]) <= 256
        assert finding["id"] not in finding_ids, "duplicate finding id"
        finding_ids.add(finding["id"])
        _assert_source(finding["source"])
        assert 1 <= len(finding["title"]) <= 512
        if "description" in finding:
            assert 1 <= len(finding["description"]) <= 8192
        assert finding["severity"] in SEVERITIES
        assert finding["status"] in STATUSES
        assert finding["category"] in CATEGORIES
        _assert_rfc3339(finding["created_at"])
        if "updated_at" in finding:
            _assert_rfc3339(finding["updated_at"])
        _assert_asset(finding["asset"])
        if "identifiers" in finding:
            _assert_identifiers(finding["identifiers"])
        assert isinstance(finding["evidence"], list) and finding["evidence"]
        assert len(set(finding["evidence"])) == len(finding["evidence"]), "duplicate evidence ref"
        for evidence_id in finding["evidence"]:
            assert evidence_id in evidence_ids, f"unknown evidence {evidence_id}"
        references_by_finding[finding["id"]] = set(finding["evidence"])
        if "remediation" in finding:
            assert 1 <= len(finding["remediation"]) <= 8192
        if "references" in finding:
            for ref in finding["references"]:
                assert isinstance(ref, str) and ref.startswith(("http://", "https://"))
        if "attributes" in finding:
            assert isinstance(finding["attributes"], dict)

    referenced = set().union(*references_by_finding.values()) if references_by_finding else set()
    assert referenced == evidence_ids, "evidence must be referenced by at least one finding"
    for evidence in bundle["evidence"]:
        if "finding_id" in evidence:
            assert evidence["finding_id"] in finding_ids
            assert evidence["id"] in references_by_finding[evidence["finding_id"]]

    expected_by_status = {status: 0 for status in STATUSES}
    expected_by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in bundle["findings"]:
        expected_by_status[finding["status"]] += 1
        expected_by_severity[finding["severity"]] += 1
    assert bundle["summary"] == {
        "total": len(bundle["findings"]),
        "by_status": expected_by_status,
        "by_severity": expected_by_severity,
    }


# ---------------------------------------------------------------------------
# Data helpers
# ---------------------------------------------------------------------------


def _add_case(app, username, *, case_key=None, tenant_id=None, title="Test case", status="open"):
    with app.app_context():
        user = User.query.filter_by(username=username).one()
        case = Case(
            case_key=case_key or f"CASE-{uuid.uuid4().hex[:8].upper()}",
            tenant_id=tenant_id or user.tenant_id,
            title=title,
            status=status,
            severity="high",
            owner_user_id=user.id,
        )
        db.session.add(case)
        db.session.commit()
        return case.id


def _seed_investigation(app, username="analyst_test", tmp_path=None):
    """Create a case with an artifact, two jobs, a finding, a rule match and a timeline marker."""
    with app.app_context():
        user = User.query.filter_by(username=username).one()
        base = datetime(2026, 12, 24, 9, 0, 0)
        case_key = "CASE-20261224-TEST01"
        case = Case(
            case_key=case_key,
            tenant_id=user.tenant_id,
            title="Ransomware triage",
            description="Endpoint triage for a suspected ransomware incident.",
            status="open",
            severity="high",
            owner_user_id=user.id,
        )
        db.session.add(case)
        db.session.flush()

        log_text = "Sep 12 10:00:01 workstation sudo: suspicious powershell -enc AAAA\n"
        log_bytes = log_text.encode("utf-8")
        artifact_path = None
        if tmp_path is not None:
            artifact_path = Path(tmp_path) / "evidence.log"
            artifact_path.write_bytes(log_bytes)
        artifact = Artifact(
            tenant_id=user.tenant_id,
            case_id=case.id,
            uploaded_by_user_id=user.id,
            artifact_type="logs",
            filename="evidence.log",
            storage_backend="local" if artifact_path else "inline",
            storage_path=str(artifact_path) if artifact_path else None,
            mime_type="text/plain",
            size_bytes=len(log_bytes),
            sha256=hashlib.sha256(log_bytes).hexdigest(),
            created_at=base,
        )
        artifact.set_metadata({"ingest_mode": "upload"})
        db.session.add(artifact)
        db.session.flush()

        job_ok = AnalysisJob(
            tenant_id=user.tenant_id,
            case_id=case.id,
            artifact_id=artifact.id,
            submitted_by_user_id=user.id,
            job_type="logs",
            queue_name="logs",
            state="succeeded",
            stage="complete",
            progress=100,
            created_at=base.replace(second=5),
            started_at=base.replace(second=6),
            finished_at=base.replace(second=20),
            result_summary_json=json.dumps({"event_count": 1, "anomaly_count": 1}),
        )
        db.session.add(job_ok)
        db.session.flush()

        timeline_row = TimelineEvent(
            tenant_id=user.tenant_id,
            case_id=case.id,
            analysis_job_id=job_ok.id,
            event_type="logs.analysis.complete",
            source="logs",
            title="LOGS analysis SUCCEEDED",
            event_ts=base.replace(second=20),
            created_at=base.replace(second=20),
        )
        timeline_row.set_details({"history_id": 42, "findings_written": 1})
        db.session.add(timeline_row)

        raw_finding = {
            "reason": "Suspicious PowerShell encoded command",
            "severity": "high",
            "category": "execution",
            "indicator": "suspicious_powershell",
            "event": {"message": "powershell -enc AAAA"},
        }
        finding = Finding(
            tenant_id=user.tenant_id,
            case_id=case.id,
            analysis_job_id=job_ok.id,
            source_type="logs",
            category="execution",
            severity="high",
            indicator="suspicious_powershell",
            title="Suspicious PowerShell encoded command",
            description="Suspicious PowerShell encoded command",
            score=42,
            event_ref="message",
            created_at=base.replace(second=25),
        )
        finding.set_raw(raw_finding)
        db.session.add(finding)

        rule_match = RuleMatch(
            tenant_id=user.tenant_id,
            case_id=case.id,
            analysis_job_id=job_ok.id,
            rule_engine="sigma",
            rule_id="ps-encoded-command",
            rule_title="PowerShell Encoded Command",
            rule_level="high",
            event_index=2,
            created_at=base.replace(second=26),
        )
        rule_match.set_match({"rule_id": "ps-encoded-command", "event": {"message": "powershell -enc AAAA"}})
        db.session.add(rule_match)

        job_failed = AnalysisJob(
            tenant_id=user.tenant_id,
            case_id=case.id,
            artifact_id=None,
            submitted_by_user_id=user.id,
            job_type="network",
            queue_name="network",
            state="failed",
            stage="failed",
            progress=100,
            error_message="pcap parse error",
            created_at=base.replace(minute=5, second=0),
            started_at=base.replace(minute=5, second=2),
            finished_at=base.replace(minute=5, second=10),
        )
        db.session.add(job_failed)
        db.session.commit()

        return {
            "case_id": case.id,
            "case_key": case_key,
            "artifact_id": artifact.id,
            "artifact_path": str(artifact_path) if artifact_path else None,
            "job_ok_id": job_ok.id,
            "job_failed_id": job_failed.id,
            "finding_id": finding.id,
            "rule_match_id": rule_match.id,
            "timeline_id": timeline_row.id,
        }


def _add_artifact(
    app,
    case_id,
    *,
    filename,
    storage_path=None,
    storage_backend="local",
    content=None,
    recorded_sha=None,
    uploaded_by=None,
):
    with app.app_context():
        case = db.session.get(Case, case_id)
        uploader = User.query.filter_by(username=uploaded_by).first() if uploaded_by else None
        artifact = Artifact(
            tenant_id=case.tenant_id,
            case_id=case.id,
            uploaded_by_user_id=uploader.id if uploader else None,
            artifact_type="logs",
            filename=filename,
            storage_backend=storage_backend,
            storage_path=str(storage_path) if storage_path else None,
            size_bytes=len(content.encode("utf-8")) if content is not None else None,
            sha256=recorded_sha if recorded_sha is not None else (
                hashlib.sha256(content.encode("utf-8")).hexdigest() if content is not None else None
            ),
        )
        db.session.add(artifact)
        db.session.commit()
        return artifact.id


# ---------------------------------------------------------------------------
# Case workspace API
# ---------------------------------------------------------------------------


class TestCaseListAndDetail:
    def test_list_scopes_to_tenant_and_owner(self, app, analyst_client, analyst_user, admin_user):
        own_case = _add_case(app, analyst_user, case_key="CASE-ALPHA-0001", title="Own case")
        _add_case(app, analyst_user, case_key="CASE-FOREIGN-0001", tenant_id="foreign_tenant_xyz", title="Foreign case")
        _add_case(app, admin_user, case_key="CASE-ADMIN-0001", title="Admin case")

        response = analyst_client.get("/api/v1/cases")
        assert response.status_code == 200
        payload = response.get_json()
        keys = [item["case_key"] for item in payload["items"]]
        assert "CASE-ALPHA-0001" in keys
        assert "CASE-FOREIGN-0001" not in keys
        assert "CASE-ADMIN-0001" not in keys
        item = next(item for item in payload["items"] if item["case_key"] == "CASE-ALPHA-0001")
        assert item["id"] == own_case
        assert item["counts"] == {
            "artifacts": 0,
            "jobs": 0,
            "findings": 0,
            "rule_matches": 0,
            "timeline_events": 0,
        }

    def test_list_visible_to_admin_and_status_filter(self, app, admin_client, admin_user, analyst_user):
        _add_case(app, admin_user, case_key="CASE-ADMIN-OPEN", status="open")
        _add_case(app, admin_user, case_key="CASE-ADMIN-CLOSED", status="closed")
        _add_case(app, analyst_user, case_key="CASE-ANALYST-OPEN", status="open")

        response = admin_client.get("/api/v1/cases?status=closed")
        assert response.status_code == 200
        payload = response.get_json()
        assert [item["case_key"] for item in payload["items"]] == ["CASE-ADMIN-CLOSED"]
        assert payload["total"] == 1

    def test_detail_returns_workspace_links_and_records(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        response = analyst_client.get(f"/api/v1/cases/{seed['case_id']}")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["case"]["case_key"] == seed["case_key"]
        assert payload["owner"]["username"] == analyst_user
        assert payload["counts"] == {
            "artifacts": 1,
            "jobs": 2,
            "findings": 1,
            "rule_matches": 1,
            "timeline_events": 1,
        }
        assert payload["artifacts"][0]["sha256"] == hashlib.sha256(
            Path(seed["artifact_path"]).read_bytes()
        ).hexdigest()
        assert payload["findings"][0]["severity"] == "high"
        assert payload["rule_matches"][0]["rule_id"] == "ps-encoded-command"
        assert payload["links"]["timeline"] == f"/api/v1/cases/{seed['case_id']}/timeline"
        assert payload["links"]["evidence"] == f"/api/v1/cases/{seed['case_id']}/evidence"
        assert payload["links"]["export_security_findings"] == (
            f"/api/v1/cases/{seed['case_id']}/export/security-findings"
        )

    def test_detail_cross_tenant_and_cross_owner_denied(self, app, analyst_client, analyst_user, admin_user):
        foreign_case = _add_case(app, analyst_user, tenant_id="foreign_tenant_xyz", case_key="CASE-FOREIGN-DETAIL")
        admin_case = _add_case(app, admin_user, case_key="CASE-ADMIN-DETAIL")

        foreign = analyst_client.get(f"/api/v1/cases/{foreign_case}")
        assert foreign.status_code == 403
        assert foreign.get_json() == {"error": "forbidden"}

        other_owner = analyst_client.get(f"/api/v1/cases/{admin_case}")
        assert other_owner.status_code == 403
        assert other_owner.get_json() == {"error": "forbidden"}

        missing = analyst_client.get("/api/v1/cases/999999")
        assert missing.status_code == 404
        assert missing.get_json() == {"error": "not_found"}

    def test_unauthenticated_request_is_rejected(self, app, client, analyst_user):
        case_id = _add_case(app, analyst_user)
        response = client.get(f"/api/v1/cases/{case_id}")
        assert response.status_code in {302, 401}

    def test_spa_exposes_cases_workspace(self, app, analyst_client, analyst_user):
        response = analyst_client.get("/app")
        assert response.status_code == 200
        html = response.get_data(as_text=True)
        assert "Cases" in html
        assert "Export security-findings" in html
        assert "/api/v1/cases/" in html


class TestAnalysisCaseGrouping:
    def test_log_and_memory_analyses_can_share_one_case(self, app, admin_client, admin_user, temp_upload_dir, monkeypatch):
        import app as app_module

        case_id = _add_case(app, admin_user, case_key="CASE-GROUP-0001", title="Grouped incident")

        task_counter = {"n": 0}

        class DummyTask:
            def __init__(self):
                task_counter["n"] += 1
                self.id = f"task-group-{task_counter['n']}"

        monkeypatch.setattr(app_module.process_logs_task, "apply_async", lambda *a, **k: DummyTask())
        monkeypatch.setattr(app_module.process_memory_task, "apply_async", lambda *a, **k: DummyTask())
        with admin_client.session_transaction() as sess:
            sess["_csrf_token"] = "tok"

        log_response = admin_client.post(
            "/log-analyzer",
            data={
                "csrf_token": "tok",
                "log_text": "GET /shell.php 200\n",
                "log_type": "generic",
                "case_id": str(case_id),
            },
            follow_redirects=False,
        )
        assert log_response.status_code == 302

        memory_response = admin_client.post(
            "/memory-triage",
            data={"csrf_token": "tok", "raw_output": "malfind output\n", "case_id": str(case_id)},
            follow_redirects=False,
        )
        assert memory_response.status_code == 302

        with app.app_context():
            jobs = AnalysisJob.query.filter_by(case_id=case_id).order_by(AnalysisJob.id.asc()).all()
            assert [job.job_type for job in jobs] == ["logs", "memory"]
            assert all(job.artifact_id for job in jobs)
            assert Case.query.filter_by(case_key="CASE-GROUP-0001").count() == 1
            assert Case.query.count() == 1

        timeline = admin_client.get(f"/api/v1/cases/{case_id}/timeline").get_json()
        assert {item["source"] for item in timeline["items"]} == {"artifact", "logs", "memory"}
        event_types = [item["event_type"] for item in timeline["items"]]
        assert event_types.count("artifact.registered") == 2
        assert event_types.count("job.queued") == 2
        assert event_types.count("job.started") == 2
        assert timeline["total"] == 6

    def test_analyzer_forms_offer_existing_cases(self, app, admin_client, admin_user):
        case_id = _add_case(app, admin_user, case_key="CASE-GROUP-FORM", title="Form case")
        for path in ("/log-analyzer", "/network-analyzer", "/memory-triage"):
            html = admin_client.get(path).get_data(as_text=True)
            assert "CASE-GROUP-FORM" in html, path
            assert f'value="{case_id}"' in html, path
            assert "Create a new case automatically" in html, path

    def test_inaccessible_or_invalid_case_is_rejected(self, app, admin_client, admin_user, monkeypatch):
        import app as app_module

        foreign_id = _add_case(
            app, admin_user, tenant_id="foreign_tenant_xyz", case_key="CASE-GROUP-FOREIGN"
        )
        queued = []
        monkeypatch.setattr(
            app_module.process_logs_task, "apply_async", lambda *a, **k: queued.append(a)
        )
        with admin_client.session_transaction() as sess:
            sess["_csrf_token"] = "tok"

        for raw_case_id in (str(foreign_id), "not-a-number", "999999"):
            response = admin_client.post(
                "/log-analyzer",
                data={
                    "csrf_token": "tok",
                    "log_text": "GET / 200\n",
                    "case_id": raw_case_id,
                },
                follow_redirects=True,
            )
            assert response.status_code == 200
            html = response.get_data(as_text=True)
            assert "analysis was not started" in html
        assert queued == []

        with app.app_context():
            assert AnalysisJob.query.count() == 0
            assert Artifact.query.count() == 0
            assert Case.query.count() == 1


class TestCaseTimeline:
    def test_unified_timeline_merges_all_sources_in_order(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        response = analyst_client.get(f"/api/v1/cases/{seed['case_id']}/timeline")
        assert response.status_code == 200
        payload = response.get_json()
        items = payload["items"]

        assert payload["count"] == payload["total"] == 9
        assert payload["order"] == "asc"
        kinds = [item["kind"] for item in items]
        assert kinds.count("artifact") == 1
        assert kinds.count("job") == 5
        assert kinds.count("analysis") == 1
        assert kinds.count("finding") == 1
        assert kinds.count("rule_match") == 1
        assert [item["event_type"] for item in items] == [
            "artifact.registered",
            "job.queued",
            "job.started",
            "logs.analysis.complete",
            "finding.detected",
            "sigma.match",
            "job.queued",
            "job.started",
            "job.failed",
        ]
        timestamps = [item["timestamp"] for item in items]
        assert timestamps == sorted(timestamps)
        for item in items:
            assert item["integrity_hash"].startswith("sha256:")
            assert re.match(r"^[0-9a-f]{64}$", item["integrity_hash"].split(":", 1)[1])
        artifact_event = next(item for item in items if item["kind"] == "artifact")
        assert artifact_event["details"]["sha256"] == "sha256:" + hashlib.sha256(
            Path(seed["artifact_path"]).read_bytes()
        ).hexdigest()
        failed_event = next(item for item in items if item["event_type"] == "job.failed")
        assert failed_event["details"]["error_message"] == "pcap parse error"
        assert failed_event["details"]["state"] == "failed"

        # Re-reading the same unchanged case yields identical integrity hashes.
        again = analyst_client.get(f"/api/v1/cases/{seed['case_id']}/timeline").get_json()
        assert [item["integrity_hash"] for item in again["items"]] == [
            item["integrity_hash"] for item in items
        ]

    def test_timeline_filters_and_order(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        base = f"/api/v1/cases/{seed['case_id']}/timeline"

        findings = analyst_client.get(base + "?kind=finding").get_json()
        assert [item["kind"] for item in findings["items"]] == ["finding"]
        assert findings["total"] == 1

        sigma = analyst_client.get(base + "?source=sigma").get_json()
        assert [item["event_type"] for item in sigma["items"]] == ["sigma.match"]

        network = analyst_client.get(base + "?source=network").get_json()
        assert [item["event_type"] for item in network["items"]] == [
            "job.queued",
            "job.started",
            "job.failed",
        ]

        high = analyst_client.get(base + "?severity=high").get_json()
        assert {item["kind"] for item in high["items"]} == {"finding", "rule_match"}

        search = analyst_client.get(base + "?q=powershell").get_json()
        assert {item["id"] for item in search["items"]} == {
            f"finding:{seed['finding_id']}",
            f"rule_match:{seed['rule_match_id']}",
        }

        since = analyst_client.get(base + "?since=2026-12-24T09:00:21Z").get_json()
        assert since["total"] == 5
        assert all(item["timestamp"] >= "2026-12-24T09:00:21" for item in since["items"])

        until = analyst_client.get(base + "?until=2026-12-24T09:00:20Z").get_json()
        assert until["total"] == 4

        limited = analyst_client.get(base + "?limit=2&order=desc").get_json()
        assert limited["count"] == 2
        assert limited["total"] == 9
        assert [item["event_type"] for item in limited["items"]] == ["job.failed", "job.started"]

    def test_timeline_rejects_invalid_filters(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user)
        base = f"/api/v1/cases/{case_id}/timeline"

        for query in ("?since=not-a-date", "?until=2026-13-40T00:00:00Z", "?order=sideways"):
            response = analyst_client.get(base + query)
            assert response.status_code == 400, query
            assert response.get_json()["error"] == "invalid_filter"
            # The raw filter value must not be echoed back in the error response.
            assert "not-a-date" not in response.get_data(as_text=True)
            assert "2026-13-40" not in response.get_data(as_text=True)
            assert "sideways" not in response.get_data(as_text=True)

        response = analyst_client.get(
            base + "?since=2026-12-24T10:00:00Z&until=2026-12-24T09:00:00Z"
        )
        assert response.status_code == 400
        assert response.get_json()["error"] == "invalid_filter"

    def test_timeline_is_tenant_scoped(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user, tenant_id="foreign_tenant_xyz", case_key="CASE-TIMELINE-FOREIGN")
        response = analyst_client.get(f"/api/v1/cases/{case_id}/timeline")
        assert response.status_code == 403

    def test_empty_case_timeline(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user)
        payload = analyst_client.get(f"/api/v1/cases/{case_id}/timeline").get_json()
        assert payload["items"] == []
        assert payload["count"] == payload["total"] == 0


class TestCaseEvidence:
    def test_evidence_manifest_verifies_hashes_and_reports_tampering(self, app, analyst_client, analyst_user, tmp_path):
        case_id = _add_case(app, analyst_user, case_key="CASE-EVIDENCE-0001")

        intact_file = Path(tmp_path) / "intact.log"
        intact_content = b"evidence line one\n"
        intact_file.write_bytes(intact_content)
        intact_id = _add_artifact(
            app,
            case_id,
            filename="intact.log",
            storage_path=intact_file,
            content=intact_content.decode(),
            uploaded_by=analyst_user,
        )

        tampered_file = Path(tmp_path) / "tampered.log"
        tampered_file.write_bytes(b"original bytes\n")
        tampered_id = _add_artifact(
            app,
            case_id,
            filename="tampered.log",
            storage_path=tampered_file,
            content="original bytes\n",
        )
        tampered_file.write_bytes(b"tampered bytes\n")

        missing_id = _add_artifact(
            app,
            case_id,
            filename="missing.log",
            storage_path=Path(tmp_path) / "does-not-exist.log",
            recorded_sha="a" * 64,
        )
        inline_id = _add_artifact(
            app, case_id, filename="pasted.txt", storage_backend="inline", content=None
        )

        response = analyst_client.get(f"/api/v1/cases/{case_id}/evidence")
        assert response.status_code == 200
        payload = response.get_json()
        items = {item["artifact_id"]: item for item in payload["items"]}
        assert payload["count"] == 4
        assert items[intact_id]["integrity"]["status"] == "verified"
        assert items[intact_id]["integrity"]["verified"] is True
        assert items[tampered_id]["integrity"]["status"] == "mismatch"
        assert items[tampered_id]["integrity"]["verified"] is False
        assert items[tampered_id]["integrity"]["computed_sha256"] != items[tampered_id]["integrity"]["recorded_sha256"]
        assert items[missing_id]["integrity"]["status"] == "unavailable"
        assert items[missing_id]["integrity"]["stored_file_present"] is False
        assert items[inline_id]["integrity"]["status"] == "unhashed"
        assert payload["summary"] == {
            "artifacts": 4,
            "verified": 1,
            "mismatch": 1,
            "unavailable": 1,
            "unhashed": 1,
            "skipped": 0,
            "all_verified": False,
            "tamper_detected": True,
        }
        assert items[intact_id]["custody"][0]["event"] == "artifact.registered"
        assert items[intact_id]["custody"][0]["actor_username"] == analyst_user
        assert "storage_path" not in items[intact_id]["storage"]
        assert "sha256" in items[intact_id]["sha256"] or len(items[intact_id]["sha256"]) == 64

        with app.app_context():
            audit = AuditLog.query.filter_by(action="case.evidence.verify").first()
            assert audit is not None
            assert audit.resource_id == "CASE-EVIDENCE-0001"
            assert audit.get_metadata()["mismatch"] == 1

    def test_evidence_manifest_can_skip_verification(self, app, analyst_client, analyst_user, tmp_path):
        case_id = _add_case(app, analyst_user, case_key="CASE-EVIDENCE-0002")
        artifact_file = Path(tmp_path) / "skip.log"
        artifact_file.write_bytes(b"skip verification\n")
        _add_artifact(
            app,
            case_id,
            filename="skip.log",
            storage_path=artifact_file,
            content="skip verification\n",
        )

        payload = analyst_client.get(f"/api/v1/cases/{case_id}/evidence?verify=0").get_json()
        assert payload["verify"] is False
        assert payload["items"][0]["integrity"]["status"] == "skipped"
        assert payload["items"][0]["integrity"]["computed_sha256"] is None
        assert payload["summary"]["skipped"] == 1
        assert payload["summary"]["all_verified"] is False

    def test_evidence_manifest_chains_jobs_to_artifact(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        payload = analyst_client.get(f"/api/v1/cases/{seed['case_id']}/evidence").get_json()
        item = payload["items"][0]
        assert item["artifact_id"] == seed["artifact_id"]
        assert [job["id"] for job in item["jobs"]] == [seed["job_ok_id"]]
        custody_events = [event["event"] for event in item["custody"]]
        assert custody_events == ["artifact.registered", "job.submitted", "job.succeeded"]
        assert item["integrity"]["status"] == "verified"
        assert payload["summary"]["all_verified"] is True
        assert payload["summary"]["tamper_detected"] is False

    def test_evidence_manifest_is_tenant_scoped(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user, tenant_id="foreign_tenant_xyz", case_key="CASE-EVIDENCE-FOREIGN")
        assert analyst_client.get(f"/api/v1/cases/{case_id}/evidence").status_code == 403


# ---------------------------------------------------------------------------
# security-findings export
# ---------------------------------------------------------------------------


class TestSecurityFindingsExport:
    def test_export_endpoint_returns_valid_bundle(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        response = analyst_client.get(
            f"/api/v1/cases/{seed['case_id']}/export/security-findings"
        )
        assert response.status_code == 200
        assert response.headers["Content-Type"].startswith("application/json")
        assert "attachment" in response.headers["Content-Disposition"]
        assert response.headers["Cache-Control"] == "no-store"
        assert f"{seed['case_key']}-security-findings.json" in response.headers["Content-Disposition"]

        bundle = json.loads(response.get_data(as_text=True))
        assert_valid_security_findings_bundle(bundle)
        assert bundle["source"]["tool"] == "Forensis"
        assert bundle["generated_at"].endswith("Z")
        assert bundle["attributes"]["generated_by"] == analyst_user
        assert bundle["attributes"]["case"]["case_key"] == seed["case_key"]
        assert bundle["summary"]["total"] == 2
        assert bundle["summary"]["by_status"]["open"] == 2
        assert bundle["summary"]["by_severity"]["high"] == 2
        assert len(bundle["findings"]) == 2
        # One detection evidence per finding plus one shared artifact evidence record.
        assert len(bundle["evidence"]) == 3

        finding_titles = {finding["title"] for finding in bundle["findings"]}
        assert finding_titles == {
            "Suspicious PowerShell encoded command",
            "PowerShell Encoded Command",
        }
        finding = next(f for f in bundle["findings"] if f["title"] == "Suspicious PowerShell encoded command")
        assert finding["category"] == "alert"
        assert finding["severity"] == "high"
        assert finding["status"] == "open"
        assert finding["asset"]["type"] == "artifact"
        assert finding["asset"]["id"] == hashlib.sha256(Path(seed["artifact_path"]).read_bytes()).hexdigest()
        assert finding["identifiers"] == {"alert_id": "suspicious_powershell"}
        assert finding["attributes"]["original_category"] == "execution"
        assert finding["attributes"]["forensis_finding_id"] == seed["finding_id"]
        assert "description" not in finding  # same as title, so omitted instead of duplicated

        rule_finding = next(f for f in bundle["findings"] if f["title"] == "PowerShell Encoded Command")
        assert rule_finding["category"] == "alert"
        assert rule_finding["identifiers"] == {"rule_id": "ps-encoded-command"}
        assert rule_finding["attributes"]["forensis_rule_match_id"] == seed["rule_match_id"]

        artifact_evidence = [
            evidence
            for evidence in bundle["evidence"]
            if evidence["kind"] == "artifact"
        ]
        assert len(artifact_evidence) == 1
        assert artifact_evidence[0]["hash"] == "sha256:" + hashlib.sha256(
            Path(seed["artifact_path"]).read_bytes()
        ).hexdigest()
        assert artifact_evidence[0]["size_bytes"] == Path(seed["artifact_path"]).stat().st_size
        assert "finding_id" not in artifact_evidence[0]
        for finding in bundle["findings"]:
            assert artifact_evidence[0]["id"] in finding["evidence"]

    def test_export_is_stable_and_has_unique_ids(self, app, client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        with app.app_context():
            case = db.session.get(Case, seed["case_id"])
            first = build_security_findings_bundle(case, generated_by="analyst_test")
            second = build_security_findings_bundle(case, generated_by="analyst_test")
        assert_valid_security_findings_bundle(first)
        assert_valid_security_findings_bundle(second)
        assert [f["id"] for f in first["findings"]] == [f["id"] for f in second["findings"]]
        assert [e["id"] for e in first["evidence"]] == [e["id"] for e in second["evidence"]]
        assert len({f["id"] for f in first["findings"]}) == len(first["findings"])
        assert len({e["id"] for e in first["evidence"]}) == len(first["evidence"])

    def test_export_cross_tenant_is_forbidden(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user, tenant_id="foreign_tenant_xyz", case_key="CASE-EXPORT-FOREIGN")
        response = analyst_client.get(f"/api/v1/cases/{case_id}/export/security-findings")
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}

    def test_export_is_audited(self, app, analyst_client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        analyst_client.get(f"/api/v1/cases/{seed['case_id']}/export/security-findings")
        with app.app_context():
            audit = AuditLog.query.filter_by(action="case.export").first()
            assert audit is not None
            assert audit.resource_id == seed["case_key"]
            assert audit.get_metadata()["format"] == "security-findings"
            assert audit.get_metadata()["findings"] == 2

    def test_empty_case_exports_empty_valid_bundle(self, app, analyst_client, analyst_user):
        case_id = _add_case(app, analyst_user, case_key="CASE-EMPTY-EXPORT")
        response = analyst_client.get(f"/api/v1/cases/{case_id}/export/security-findings")
        assert response.status_code == 200
        bundle = response.get_json()
        assert_valid_security_findings_bundle(bundle)
        assert bundle["findings"] == []
        assert bundle["evidence"] == []
        assert bundle["summary"]["total"] == 0
        assert bundle["summary"]["by_status"] == {status: 0 for status in STATUSES}
        assert bundle["summary"]["by_severity"] == {severity: 0 for severity in SEVERITIES}


class TestSecurityFindingsMapping:
    def test_category_and_severity_normalization(self):
        assert normalize_category("yara_detection") == "malware"
        assert normalize_category("threat_intel") == "alert"
        assert normalize_category("credential_access") == "alert"
        assert normalize_category("execution") == "alert"
        assert normalize_category("baseline_deviation") == "configuration"
        assert normalize_category("injection") == "alert"
        assert normalize_category("totally_new_category") == "other"
        for category in CATEGORIES:
            assert normalize_category(category) == category

        assert normalize_severity("HIGH") == "high"
        assert normalize_severity("informational") == "info"
        assert normalize_severity("warning") == "medium"
        assert normalize_severity("error") == "high"
        assert normalize_severity("severe") == "critical"
        assert normalize_severity("not-a-level") == "medium"
        assert normalize_severity("not-a-level", default="low") == "low"

    def test_finding_mapping_preserves_details_and_evidence_hash(self, app, client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        with app.app_context():
            case = db.session.get(Case, seed["case_id"])
            bundle = build_security_findings_bundle(
                case,
                generated_by="analyst_test",
                generated_at=datetime(2026, 12, 24, 10, 0, 0),
            )
        assert_valid_security_findings_bundle(bundle)
        assert bundle["generated_at"] == "2026-12-24T10:00:00.000000Z"
        finding = next(f for f in bundle["findings"] if f["title"] == "Suspicious PowerShell encoded command")
        detection_evidence = next(
            e for e in bundle["evidence"] if e.get("finding_id") == finding["id"] and e["kind"] == "match"
        )
        assert detection_evidence["source_tool"] == "Forensis"
        assert detection_evidence["kind"] == "match"
        assert detection_evidence["reference"] == f"case:{seed['case_key']} finding:{seed['finding_id']}"
        assert detection_evidence["hash"] == "sha256:" + hashlib.sha256(
            detection_evidence["content"].encode("utf-8")
        ).hexdigest()
        assert detection_evidence["size_bytes"] == len(detection_evidence["content"].encode("utf-8"))
        content_payload = json.loads(detection_evidence["content"])
        assert content_payload["record"] == "forensis_finding"
        assert content_payload["case_key"] == seed["case_key"]
        assert content_payload["finding"]["raw"]["indicator"] == "suspicious_powershell"
        assert detection_evidence["metadata"]["forensis_finding_id"] == seed["finding_id"]
        assert detection_evidence["metadata"]["analysis_job_id"] == seed["job_ok_id"]
        assert detection_evidence["metadata"]["content_truncated"] is False

    def test_large_detection_content_is_truncated_with_consistent_hash(self, app, client, analyst_user):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            case = Case(case_key="CASE-TRUNCATE-0001", tenant_id=user.tenant_id, title="Big event", owner_user_id=user.id)
            db.session.add(case)
            db.session.flush()
            finding = Finding(
                tenant_id=user.tenant_id,
                case_id=case.id,
                source_type="logs",
                category="injection",
                severity="critical",
                indicator="huge_payload",
                title="Huge payload detected",
                description="Huge payload detected",
            )
            finding.set_raw({"reason": "Huge payload detected", "blob": "A" * (MAX_EVIDENCE_CONTENT_CHARS * 2)})
            db.session.add(finding)
            db.session.commit()

            bundle = build_security_findings_bundle(case, generated_by="analyst_test")
        assert_valid_security_findings_bundle(bundle)
        detection = next(e for e in bundle["evidence"] if e.get("finding_id") == bundle["findings"][0]["id"])
        assert len(detection["content"]) == MAX_EVIDENCE_CONTENT_CHARS
        assert detection["metadata"]["content_truncated"] is True
        assert detection["metadata"]["original_content_chars"] > MAX_EVIDENCE_CONTENT_CHARS
        assert detection["hash"] == "sha256:" + hashlib.sha256(detection["content"].encode("utf-8")).hexdigest()

    def test_rule_match_linked_to_finding_becomes_evidence(self, app, client, analyst_user, tmp_path):
        seed = _seed_investigation(app, analyst_user, tmp_path)
        with app.app_context():
            linked = RuleMatch(
                tenant_id="default",
                case_id=seed["case_id"],
                analysis_job_id=seed["job_ok_id"],
                finding_id=seed["finding_id"],
                rule_engine="sigma",
                rule_id="linked-rule",
                rule_title="Linked Sigma Rule",
                rule_level="critical",
                event_index=0,
            )
            linked.set_match({"rule_id": "linked-rule"})
            db.session.add(linked)
            db.session.commit()
            case = db.session.get(Case, seed["case_id"])
            bundle = build_security_findings_bundle(case, generated_by="analyst_test")

        assert_valid_security_findings_bundle(bundle)
        # 1 Forensis finding + 1 standalone rule match; the linked rule match is evidence.
        assert bundle["summary"]["total"] == 2
        finding = next(f for f in bundle["findings"] if f["title"] == "Suspicious PowerShell encoded command")
        link_evidence = [
            e
            for e in bundle["evidence"]
            if e.get("finding_id") == finding["id"] and e["metadata"].get("rule_id") == "linked-rule"
        ]
        assert len(link_evidence) == 1
        assert link_evidence[0]["id"] in finding["evidence"]
        assert link_evidence[0]["kind"] == "match"
        assert link_evidence[0]["metadata"]["forensis_rule_match_id"] == linked.id
        assert link_evidence[0]["asset"]["type"] == "artifact"
        # The linked rule match did not become a separate finding.
        assert all(f["attributes"].get("rule_id") != "linked-rule" for f in bundle["findings"])

    def test_no_findings_no_orphan_evidence(self, app, client, analyst_user):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            case = Case(case_key="CASE-NO-FINDINGS", tenant_id=user.tenant_id, title="Clean", owner_user_id=user.id)
            db.session.add(case)
            db.session.flush()
            artifact = Artifact(
                tenant_id=user.tenant_id,
                case_id=case.id,
                artifact_type="logs",
                filename="clean.log",
                storage_backend="inline",
            )
            db.session.add(artifact)
            db.session.commit()
            bundle = build_security_findings_bundle(case)
        assert_valid_security_findings_bundle(bundle)
        assert bundle["findings"] == []
        assert bundle["evidence"] == []
        assert bundle["attributes"]["counts"]["artifacts"] == 1


# ---------------------------------------------------------------------------
# Offline CLI
# ---------------------------------------------------------------------------


def _seed_sqlite(db_path, artifact_path):
    engine = create_engine(f"sqlite:///{db_path}")
    db.metadata.create_all(engine)
    tables = db.metadata.tables
    base = datetime(2026, 12, 24, 9, 0, 0)
    content = b"cli export evidence\n"
    artifact_path.write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()
    with engine.begin() as connection:
        case_result = connection.execute(
            tables["dfir_case"].insert().values(
                case_key="CASE-CLI-0001",
                tenant_id="default",
                title="CLI export case",
                description="Case seeded for the CLI export test.",
                status="open",
                severity="high",
                owner_user_id=None,
                schema_version="forensis-ecs-0.1",
                created_at=base,
                updated_at=base,
            )
        )
        case_id = case_result.inserted_primary_key[0]
        artifact_result = connection.execute(
            tables["artifact"].insert().values(
                tenant_id="default",
                case_id=case_id,
                uploaded_by_user_id=None,
                artifact_type="logs",
                filename="cli-evidence.log",
                storage_backend="local",
                storage_path=str(artifact_path),
                mime_type="text/plain",
                size_bytes=len(content),
                sha256=sha,
                metadata_json=json.dumps({"ingest_mode": "upload"}),
                created_at=base,
            )
        )
        artifact_id = artifact_result.inserted_primary_key[0]
        job_result = connection.execute(
            tables["analysis_job"].insert().values(
                tenant_id="default",
                case_id=case_id,
                artifact_id=artifact_id,
                submitted_by_user_id=None,
                job_type="logs",
                queue_name="logs",
                state="succeeded",
                stage="complete",
                progress=100,
                created_at=base.replace(second=5),
                started_at=base.replace(second=6),
                finished_at=base.replace(second=20),
                result_summary_json=json.dumps({"event_count": 1}),
            )
        )
        job_id = job_result.inserted_primary_key[0]
        connection.execute(
            tables["finding"].insert().values(
                tenant_id="default",
                case_id=case_id,
                analysis_job_id=job_id,
                source_type="logs",
                category="injection",
                severity="high",
                indicator="sql_injection",
                title="Suspicious SQL injection",
                description="Suspicious SQL injection",
                score=12,
                event_ref="request",
                raw_json=json.dumps({"reason": "Suspicious SQL injection", "indicator": "sql_injection"}),
                created_at=base.replace(second=25),
            )
        )
        connection.execute(
            tables["rule_match"].insert().values(
                tenant_id="default",
                case_id=case_id,
                analysis_job_id=job_id,
                finding_id=None,
                rule_engine="sigma",
                rule_id="web-sqli",
                rule_title="Web SQL Injection Attempt",
                rule_level="high",
                event_index=1,
                match_json=json.dumps({"rule_id": "web-sqli"}),
                created_at=base.replace(second=26),
            )
        )
        connection.execute(
            tables["timeline_event"].insert().values(
                tenant_id="default",
                case_id=case_id,
                analysis_job_id=job_id,
                event_type="logs.analysis.complete",
                source="logs",
                title="LOGS analysis SUCCEEDED",
                event_ts=base.replace(second=20),
                details_json=json.dumps({"history_id": 7}),
                created_at=base.replace(second=20),
            )
        )
    return {"case_id": case_id, "sha256": sha}


class TestExportCaseCLI:
    def test_cli_exports_security_findings_and_timeline(self, tmp_path):
        db_path = tmp_path / "forensis-cli.sqlite"
        artifact_path = tmp_path / "cli-evidence.log"
        seed = _seed_sqlite(db_path, artifact_path)
        db_uri = f"sqlite:///{db_path}"

        export = subprocess.run(
            [
                sys.executable,
                str(EXPORT_SCRIPT),
                "--db-uri",
                db_uri,
                "--case-key",
                "CASE-CLI-0001",
                "--format",
                "security-findings",
                "--generated-by",
                "cli-test",
                "--output",
                str(tmp_path / "bundle.json"),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert export.returncode == 0, export.stderr
        bundle = json.loads((tmp_path / "bundle.json").read_text(encoding="utf-8"))
        assert_valid_security_findings_bundle(bundle)
        assert bundle["attributes"]["generated_by"] == "cli-test"
        assert bundle["summary"]["total"] == 2
        artifact_evidence = next(e for e in bundle["evidence"] if e["kind"] == "artifact")
        assert artifact_evidence["hash"] == "sha256:" + seed["sha256"]
        assert artifact_evidence["size_bytes"] == len(artifact_path.read_bytes())

        timeline = subprocess.run(
            [
                sys.executable,
                str(EXPORT_SCRIPT),
                "--db-uri",
                db_uri,
                "--case-id",
                str(seed["case_id"]),
                "--format",
                "timeline",
                "--source",
                "sigma",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert timeline.returncode == 0, timeline.stderr
        timeline_payload = json.loads(timeline.stdout)
        assert [item["event_type"] for item in timeline_payload["items"]] == ["sigma.match"]
        assert timeline_payload["total"] == 1

        evidence = subprocess.run(
            [
                sys.executable,
                str(EXPORT_SCRIPT),
                "--db-uri",
                db_uri,
                "--case-key",
                "CASE-CLI-0001",
                "--format",
                "evidence",
                "--no-verify",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert evidence.returncode == 0, evidence.stderr
        evidence_payload = json.loads(evidence.stdout)
        assert evidence_payload["verify"] is False
        assert evidence_payload["summary"]["skipped"] == 1

    def test_cli_lists_cases_and_validates_arguments(self, tmp_path):
        db_path = tmp_path / "forensis-cli-list.sqlite"
        _seed_sqlite(db_path, tmp_path / "list-evidence.log")
        db_uri = f"sqlite:///{db_path}"

        listing = subprocess.run(
            [sys.executable, str(EXPORT_SCRIPT), "--db-uri", db_uri, "--list"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert listing.returncode == 0, listing.stderr
        payload = json.loads(listing.stdout)
        assert payload["count"] == 1
        assert payload["items"][0]["case_key"] == "CASE-CLI-0001"
        assert payload["items"][0]["counts"]["findings"] == 1

        missing_db = subprocess.run(
            [
                sys.executable,
                str(EXPORT_SCRIPT),
                "--db-uri",
                f"sqlite:///{tmp_path / 'missing.sqlite'}",
                "--case-key",
                "CASE-CLI-0001",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert missing_db.returncode == 3
        assert "database not found" in missing_db.stderr

        wrong_tenant = subprocess.run(
            [
                sys.executable,
                str(EXPORT_SCRIPT),
                "--db-uri",
                db_uri,
                "--case-key",
                "CASE-CLI-0001",
                "--tenant",
                "another-tenant",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert wrong_tenant.returncode == 4
        assert "different tenant" in wrong_tenant.stderr

        no_target = subprocess.run(
            [sys.executable, str(EXPORT_SCRIPT), "--db-uri", db_uri],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert no_target.returncode == 2
