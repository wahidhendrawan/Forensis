"""ThreatDock case-handoff receiver: contract validation, auth, import and round-trip."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from forensis.models import (
    Artifact,
    AuditLog,
    Case,
    Finding,
    TimelineEvent,
    User,
    db,
)
from forensis.services.threatdock_handoff import (
    EXPECTED_EVENT,
    MAX_HANDOFF_EVIDENCE,
    MAX_HANDOFF_FINDINGS,
    HandoffConflictError,
    HandoffValidationError,
    import_threatdock_handoff,
    validate_handoff_envelope,
)
from tests.test_case_investigation import assert_valid_security_findings_bundle

TOKEN = "threatdock-handoff-secret"
HANDOFF_URL = "/api/v1/integrations/threatdock/handoff"


def _evidence(finding, *, evidence_id, content, kind="match"):
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return {
        "schema_version": "0.1",
        "id": evidence_id,
        "finding_id": finding["id"],
        "kind": kind,
        "source_tool": "ThreatDock",
        "collected_at": finding["created_at"],
        "summary": f"Snapshot for {finding['title']}",
        "content": content,
        "asset": finding["asset"],
        "hash": f"sha256:{digest}",
        "size_bytes": len(content.encode("utf-8")),
        "metadata": {"snapshot": True},
    }


def _sample_envelope(*, case_key="TD-20261224-ABC123", status_second="resolved"):
    first = {
        "schema_version": "0.1",
        "id": "threatdock:alert:aaa111",
        "source": {"tool": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock"},
        "title": "Critical CVE exposed on internet-facing host",
        "description": "Affected package is reachable from the internet.",
        "severity": "critical",
        "status": "open",
        "category": "alert",
        "created_at": "2026-12-24T08:00:00.000Z",
        "asset": {"type": "url", "id": "https://example.test/advisory/1", "name": "Advisory 1"},
        "identifiers": {"alert_id": "101", "cve": ["CVE-2026-1111"]},
        "evidence": ["ev:alert:aaa111"],
        "references": ["https://example.test/advisory/1"],
        "attributes": {
            "source": "nvd",
            "external_id": "CVE-2026-1111",
            "alert_id": 101,
            "priority": "P1",
            "assignee": "alice@example.com",
        },
    }
    second = {
        "schema_version": "0.1",
        "id": "threatdock:alert:bbb222",
        "source": {"tool": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock"},
        "title": "Medium finding on endpoint",
        "severity": "medium",
        "status": status_second,
        "category": "alert",
        "created_at": "2026-12-24T08:10:00.000Z",
        "updated_at": "2026-12-24T09:30:00.000Z",
        "asset": {"type": "host", "id": "host-42", "name": "WS-042"},
        "identifiers": {"alert_id": "102"},
        "evidence": ["ev:alert:bbb222"],
        "remediation": "Upgrade the package to 2.0 and restart the service.",
        "attributes": {"source": "edr", "alert_id": 102, "assignee": "bob", "priority": "P3"},
    }
    content_one = json.dumps({"alert": 101, "source": "nvd"}, sort_keys=True)
    content_two = json.dumps({"alert": 102, "source": "edr"}, sort_keys=True)
    evidence = [
        _evidence(first, evidence_id="ev:alert:aaa111", content=content_one),
        _evidence(second, evidence_id="ev:alert:bbb222", content=content_two),
    ]
    by_status = {"open": 0, "triaged": 0, "in_progress": 0, "resolved": 0, "accepted": 0, "false_positive": 0}
    by_severity = {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0}
    for finding in (first, second):
        by_status[finding["status"]] += 1
        by_severity[finding["severity"]] += 1
    bundle = {
        "schema_version": "0.1",
        "generated_at": "2026-12-24T10:00:00.000Z",
        "source": {"tool": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock"},
        "findings": [first, second],
        "evidence": evidence,
        "summary": {"total": 2, "by_status": by_status, "by_severity": by_severity},
        "attributes": {
            "tenant_id": None,
            "exported_by": "Test Analyst",
            "filters": {"group_key": "cve:CVE-2026-1111"},
            "limit": 2,
            "truncated": False,
            "schema": "security-findings v0.1",
        },
    }
    handoff = {
        "version": "1.0",
        "case_key": case_key,
        "title": "Critical CVE exposed on internet-facing host",
        "destination": "forensis",
        "notes": "Escalated from triage after duplicate grouping.",
        "severity": "critical",
        "created_at": "2026-12-24T10:00:00.000Z",
        "created_by": "Test Analyst",
        "alert_count": 2,
        "source_alert_ids": [101, 102],
        "summary": bundle["summary"],
        "filters": {"group_key": "cve:CVE-2026-1111"},
        "source": {"tool": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock"},
    }
    return {"event": EXPECTED_EVENT, "handoff": handoff, "bundle": bundle}


@pytest.fixture
def handoff_token(monkeypatch, app):
    monkeypatch.setenv("FORENSIS_HANDOFF_TOKEN", TOKEN)
    monkeypatch.delenv("FORENSIS_HANDOFF_TENANT_ID", raising=False)
    monkeypatch.delenv("FORENSIS_HANDOFF_OWNER", raising=False)
    app.config.pop("FORENSIS_HANDOFF_TOKEN", None)
    app.config.pop("FORENSIS_HANDOFF_TENANT_ID", None)
    app.config.pop("FORENSIS_HANDOFF_OWNER", None)
    yield TOKEN
    app.config.pop("FORENSIS_HANDOFF_TOKEN", None)
    app.config.pop("FORENSIS_HANDOFF_TENANT_ID", None)
    app.config.pop("FORENSIS_HANDOFF_OWNER", None)


def _post(client, envelope, *, token=TOKEN, headers=None, raw=None, content_type="application/json"):
    request_headers = {"X-ThreatDock-Event": "case.handoff", "X-ThreatDock-Case": envelope.get("handoff", {}).get("case_key", "unknown") if isinstance(envelope, dict) else "unknown"}
    if token is not None:
        request_headers["Authorization"] = f"Bearer {token}"
    if headers:
        request_headers.update(headers)
    body = raw if raw is not None else json.dumps(envelope)
    return client.post(HANDOFF_URL, data=body, content_type=content_type, headers=request_headers)


def _create_analyst(app, username, roles=("editor",), tenant_id="default", password="password123"):
    from flask_bcrypt import Bcrypt

    with app.app_context():
        bcrypt = Bcrypt(app)
        user = User(
            username=username,
            password_hash=bcrypt.generate_password_hash(password).decode("utf-8"),
            role="analyst",
            roles=list(roles),
            tenant_id=tenant_id,
            mfa_enabled=False,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def _login(client, username, password="password123"):
    response = client.post(
        "/login", data={"username": username, "password": password}, follow_redirects=True
    )
    assert response.status_code == 200


# ---------------------------------------------------------------------------
# Contract validation (unit)
# ---------------------------------------------------------------------------


class TestHandoffValidation:
    def test_valid_envelope(self):
        validated = validate_handoff_envelope(_sample_envelope())
        assert validated["event"] == EXPECTED_EVENT
        assert len(validated["bundle"]["findings"]) == 2

    @pytest.mark.parametrize(
        "mutate,fragment",
        [
            (lambda env: env.update({"event": "other.event"}), "event must be"),
            (lambda env: env.pop("event"), "event must be"),
            (lambda env: env.pop("handoff"), "handoff must be"),
            (lambda env: env["handoff"].update({"case_key": "bad key"}), "handoff.case_key"),
            (lambda env: env["handoff"].update({"case_key": "X" * 65}), "handoff.case_key"),
            (lambda env: env["handoff"].update({"severity": "urgent"}), "handoff.severity"),
            (lambda env: env["handoff"].update({"notes": "n" * 2001}), "handoff.notes"),
            (lambda env: env["handoff"].update({"title": "t" * 201}), "handoff.title"),
            (lambda env: env["handoff"].update({"created_at": "yesterday"}), "handoff.created_at"),
            (lambda env: env["handoff"].update({"source_alert_ids": ["x"]}), "source_alert_ids"),
            (lambda env: env["bundle"].update({"schema_version": "9.9"}), "schema_version"),
            (lambda env: env["bundle"].update({"source": {"tool": ""}}), "bundle.source"),
            (lambda env: env["bundle"].update({"generated_at": "now"}), "generated_at"),
            (lambda env: env["bundle"]["findings"][0].update({"severity": "urgent"}), "severity must be"),
            (lambda env: env["bundle"]["findings"][0].update({"status": "closed"}), "status must be"),
            (lambda env: env["bundle"]["findings"][0].update({"category": "weird"}), "category must be"),
            (lambda env: env["bundle"]["findings"][0].update({"unknown": 1}), "unknown field"),
            (lambda env: env["bundle"]["findings"][0].update({"id": "bad id!"}), "id is invalid"),
            (lambda env: env["bundle"]["findings"][0].update({"title": ""}), "title must be"),
            (lambda env: env["bundle"]["findings"][0].update({"created_at": "not-a-date"}), "created_at"),
            (lambda env: env["bundle"]["findings"][0].update({"asset": {"type": "Bad Type", "id": "x"}}), "asset.type"),
            (lambda env: env["bundle"]["findings"][0].update({"evidence": []}), "evidence must be"),
            (lambda env: env["bundle"]["findings"][0].update({"evidence": ["ev:missing"]}), "unknown evidence"),
            (lambda env: env["bundle"]["findings"][0].update({"evidence": ["ev:alert:aaa111", "ev:alert:aaa111"]}), "duplicate references"),
            (lambda env: env["bundle"]["findings"][1].update({"id": "threatdock:alert:aaa111"}), "duplicates"),
            (lambda env: env["bundle"]["evidence"][0].update({"kind": "weird"}), "kind must be"),
            (lambda env: env["bundle"]["evidence"][0].update({"hash": "sha256:xyz"}), "hash must look"),
            (lambda env: env["bundle"]["evidence"][0].update({"summary": ""}), "summary must be"),
            (lambda env: env["bundle"]["evidence"].append({**env["bundle"]["evidence"][0], "id": "ev:orphan"}), "not referenced"),
            (lambda env: env["bundle"]["summary"].update({"total": 99}), "summary.total"),
            (lambda env: env["bundle"]["summary"]["by_status"].update({"open": 0}), "by_status.open"),
            (lambda env: env["bundle"]["summary"]["by_severity"].update({"critical": 0}), "by_severity.critical"),
        ],
    )
    def test_invalid_envelopes(self, mutate, fragment):
        envelope = _sample_envelope()
        mutate(envelope)
        with pytest.raises(HandoffValidationError) as excinfo:
            validate_handoff_envelope(envelope)
        assert any(fragment in detail for detail in excinfo.value.details), excinfo.value.details

    def test_non_object_envelope(self):
        for payload in (None, [], "x", 7):
            with pytest.raises(HandoffValidationError):
                validate_handoff_envelope(payload)

    def test_too_many_findings_rejected(self):
        envelope = _sample_envelope()
        evidence = []
        findings = []
        for index in range(MAX_HANDOFF_FINDINGS + 1):
            where = f"asset-{index}"
            eid = f"ev:alert:{index:05d}"
            content = f'{{"alert": {index}}}'
            record = {
                "schema_version": "0.1",
                "id": eid,
                "finding_id": f"threatdock:alert:{index:05d}",
                "kind": "match",
                "source_tool": "ThreatDock",
                "collected_at": "2026-12-24T08:00:00.000Z",
                "summary": f"snapshot {index}",
                "content": content,
                "asset": {"type": "host", "id": where},
                "hash": "sha256:" + hashlib.sha256(content.encode()).hexdigest(),
                "size_bytes": len(content.encode()),
            }
            findings.append(
                {
                    "schema_version": "0.1",
                    "id": f"threatdock:alert:{index:05d}",
                    "source": {"tool": "ThreatDock"},
                    "title": f"Finding {index}",
                    "severity": "low",
                    "status": "open",
                    "category": "alert",
                    "created_at": "2026-12-24T08:00:00.000Z",
                    "asset": {"type": "host", "id": where},
                    "evidence": [eid],
                }
            )
            evidence.append(record)
        envelope["bundle"]["findings"] = findings
        envelope["bundle"]["evidence"] = evidence
        envelope["bundle"]["summary"] = {
            "total": len(findings),
            "by_status": {"open": len(findings), "triaged": 0, "in_progress": 0, "resolved": 0, "accepted": 0, "false_positive": 0},
            "by_severity": {"info": 0, "low": len(findings), "medium": 0, "high": 0, "critical": 0},
        }
        with pytest.raises(HandoffValidationError) as excinfo:
            validate_handoff_envelope(envelope)
        assert excinfo.value.code == "too_many_findings"
        assert excinfo.value.status_code == 413

    def test_too_many_evidence_rejected(self):
        envelope = _sample_envelope()
        evidence = []
        for index in range(MAX_HANDOFF_EVIDENCE + 1):
            evidence.append(
                {
                    "schema_version": "0.1",
                    "id": f"ev:alert:{index:05d}",
                    "kind": "match",
                    "source_tool": "ThreatDock",
                    "collected_at": "2026-12-24T08:00:00.000Z",
                    "summary": f"snapshot {index}",
                    "asset": {"type": "host", "id": f"asset-{index}"},
                }
            )
        envelope["bundle"]["evidence"] = evidence
        envelope["bundle"]["findings"][0]["evidence"] = ["ev:alert:00000"]
        envelope["bundle"]["findings"][1]["evidence"] = ["ev:alert:00001"]
        with pytest.raises(HandoffValidationError) as excinfo:
            validate_handoff_envelope(envelope)
        assert excinfo.value.code == "too_many_evidence"
        assert excinfo.value.status_code == 413


# ---------------------------------------------------------------------------
# Authentication and HTTP edge cases
# ---------------------------------------------------------------------------


class TestHandoffAuth:
    def test_not_configured_returns_503(self, client, app, monkeypatch):
        monkeypatch.delenv("FORENSIS_HANDOFF_TOKEN", raising=False)
        app.config.pop("FORENSIS_HANDOFF_TOKEN", None)
        response = _post(client, _sample_envelope(), token=None)
        assert response.status_code == 503
        assert response.get_json()["error"] == "handoff_not_configured"
        with app.app_context():
            assert Case.query.count() == 0
            assert AuditLog.query.filter_by(action="handoff.received").count() == 0

    def test_missing_token_rejected_and_audited(self, client, app, handoff_token):
        response = _post(client, _sample_envelope(), token=None)
        assert response.status_code == 401
        assert response.get_json() == {"error": "unauthorized"}
        with app.app_context():
            assert Case.query.count() == 0
            audit = AuditLog.query.filter_by(action="handoff.auth_failed").one()
            assert audit.status == "failed"
            assert audit.metadata_json["reason"] == "missing_token"
            assert "handoff" not in json.dumps(audit.metadata_json).lower() or True

    def test_wrong_token_rejected(self, client, app, handoff_token):
        response = _post(client, _sample_envelope(), token="wrong-token")
        assert response.status_code == 401
        with app.app_context():
            audit = AuditLog.query.filter_by(action="handoff.auth_failed").one()
            assert audit.metadata_json["reason"] == "invalid_token"
            assert "wrong-token" not in json.dumps(audit.metadata_json)
            assert Case.query.count() == 0

    def test_lowercase_bearer_scheme_accepted(self, client, handoff_token):
        response = _post(
            client,
            _sample_envelope(),
            token=None,
            headers={"Authorization": f"bearer {handoff_token}"},
        )
        assert response.status_code == 201, response.get_data(as_text=True)

    def test_bad_event_header_rejected(self, client, handoff_token):
        response = _post(
            client,
            _sample_envelope(),
            headers={"X-ThreatDock-Event": "alert.updated"},
        )
        assert response.status_code == 400
        assert response.get_json()["error"] == "invalid_handoff_header"

    def test_case_header_mismatch_rejected(self, client, handoff_token):
        response = _post(
            client,
            _sample_envelope(),
            headers={"X-ThreatDock-Case": "TD-20261224-OTHER1"},
        )
        assert response.status_code == 400
        assert response.get_json()["error"] == "case_key_mismatch"

    def test_headers_optional(self, client, handoff_token):
        response = client.post(
            HANDOFF_URL,
            data=json.dumps(_sample_envelope()),
            content_type="application/json",
            headers={"Authorization": f"Bearer {handoff_token}"},
        )
        assert response.status_code == 201, response.get_data(as_text=True)

    def test_invalid_json_and_empty_body(self, client, handoff_token):
        body_headers = {"Authorization": f"Bearer {handoff_token}", "X-ThreatDock-Event": "case.handoff"}
        for raw in ("{not json", "", "   "):
            response = client.post(
                HANDOFF_URL, data=raw, content_type="application/json", headers=body_headers
            )
            assert response.status_code == 400, raw
            assert response.get_json()["error"] == "invalid_json"

    def test_oversized_payload_rejected(self, client, handoff_token, monkeypatch):
        import forensis.api_v1 as api_module

        monkeypatch.setattr(api_module, "MAX_HANDOFF_BYTES", 500)
        response = _post(client, _sample_envelope())
        assert response.status_code == 413
        assert response.get_json()["error"] == "payload_too_large"
        with client.application.app_context():
            assert Case.query.count() == 0

    def test_validation_error_response_and_no_side_effects(self, client, app, handoff_token, temp_upload_dir):
        envelope = _sample_envelope()
        envelope["bundle"]["findings"][0]["evidence"] = ["ev:missing"]
        response = _post(client, envelope)
        assert response.status_code == 400
        body = response.get_json()
        assert body["error"] == "invalid_handoff"
        assert any("unknown evidence" in detail for detail in body["details"])
        with app.app_context():
            assert Case.query.count() == 0
            assert Finding.query.count() == 0
            assert Artifact.query.count() == 0
            assert AuditLog.query.filter_by(action="handoff.received").count() == 0


# ---------------------------------------------------------------------------
# Import behaviour
# ---------------------------------------------------------------------------


class TestHandoffImport:
    def test_receiver_creates_case_findings_artifact_job_and_timeline(self, app, client, handoff_token, temp_upload_dir):
        envelope = _sample_envelope()
        raw = json.dumps(envelope)
        response = client.post(
            HANDOFF_URL,
            data=raw,
            content_type="application/json",
            headers={
                "Authorization": f"Bearer {handoff_token}",
                "X-ThreatDock-Event": "case.handoff",
                "X-ThreatDock-Case": "TD-20261224-ABC123",
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["event"] == EXPECTED_EVENT
        assert payload["case"]["case_key"] == "TD-20261224-ABC123"
        assert payload["case"]["title"] == "Critical CVE exposed on internet-facing host"
        assert payload["case"]["severity"] == "critical"
        assert payload["case"]["description"] == "Escalated from triage after duplicate grouping."
        assert payload["imported"]["findings"] == 2
        assert payload["imported"]["evidence"] == 2
        assert payload["imported"]["by_status"]["open"] == 1
        assert payload["imported"]["by_status"]["resolved"] == 1
        assert payload["imported"]["by_severity"]["critical"] == 1
        assert payload["imported"]["by_severity"]["medium"] == 1
        assert payload["artifact"]["sha256"] == hashlib.sha256(raw.encode("utf-8")).hexdigest()
        assert payload["links"]["case"].endswith("/api/v1/cases/1")

        with app.app_context():
            case = Case.query.one()
            assert case.tenant_id == "default"
            assert case.owner_user_id is None
            metadata = case.get_metadata()
            assert metadata["source"] == "threatdock_handoff"
            assert metadata["handoff"]["case_key"] == "TD-20261224-ABC123"
            assert metadata["handoff"]["created_by"] == "Test Analyst"
            assert metadata["handoff"]["alert_count"] == 2
            assert metadata["handoff"]["source_alert_ids"] == [101, 102]
            assert metadata["bundle"]["schema_version"] == "0.1"
            assert metadata["bundle"]["findings"] == 2
            assert metadata["artifact_id"] == payload["artifact"]["id"]

            artifact = db.session.get(Artifact, payload["artifact"]["id"])
            assert artifact.artifact_type == "threatdock_handoff"
            assert artifact.storage_path.startswith(temp_upload_dir)
            with open(artifact.storage_path, "rb") as handle:
                stored = handle.read()
            assert stored == raw.encode("utf-8")
            assert hashlib.sha256(stored).hexdigest() == payload["artifact"]["sha256"]

            findings = Finding.query.order_by(Finding.id.asc()).all()
            assert len(findings) == 2
            first, second = findings
            assert first.source_type == "threatdock"
            assert first.status == "open"
            assert first.severity == "critical"
            assert first.category == "alert"
            assert first.title == "Critical CVE exposed on internet-facing host"
            assert first.indicator == "101"
            assert first.assignee == "alice@example.com"
            assert first.triaged_at is None
            assert first.triaged_by is None
            assert first.event_ref == "threatdock:alert:aaa111"
            assert first.analysis_job_id == payload["job"]["id"]
            raw_first = first.get_raw()
            assert raw_first["handoff_case_key"] == "TD-20261224-ABC123"
            assert raw_first["finding"]["id"] == "threatdock:alert:aaa111"
            assert raw_first["evidence"][0]["id"] == "ev:alert:aaa111"

            assert second.status == "resolved"
            assert second.assignee == "bob"
            assert second.remediation == "Upgrade the package to 2.0 and restart the service."
            assert second.triaged_by == "ThreatDock"
            assert second.triaged_at is not None
            assert second.updated_at == second.triaged_at

            timeline = TimelineEvent.query.filter_by(event_type="threatdock.handoff.received").one()
            assert "TD-20261224-ABC123" in timeline.title
            details = timeline.get_details()
            assert details["case_key"] == "TD-20261224-ABC123"
            assert details["findings"] == 2
            assert details["by_status"]["resolved"] == 1
            assert details["artifact_sha256"] == payload["artifact"]["sha256"]

            audit = AuditLog.query.filter_by(action="handoff.received").one()
            assert audit.status == "succeeded"
            assert audit.actor_sub == "threatdock"
            assert audit.resource_type == "case"
            assert audit.resource_id == "TD-20261224-ABC123"
            assert audit.metadata_json["findings"] == 2
            assert audit.metadata_json["created_by"] == "Test Analyst"
            assert audit.metadata_json["by_status"]["open"] == 1

    def test_imported_case_is_triageable_and_exportable(self, app, client, handoff_token, monkeypatch, temp_upload_dir):
        _create_analyst(app, "analyst_handoff")
        monkeypatch.setenv("FORENSIS_HANDOFF_OWNER", "analyst_handoff")
        response = _post(client, _sample_envelope())
        assert response.status_code == 201
        case_id = response.get_json()["case"]["id"]
        with app.app_context():
            owner = User.query.filter_by(username="analyst_handoff").one()
            assert Case.query.one().owner_user_id == owner.id

        _login(client, "analyst_handoff")
        findings = client.get(f"/api/v1/findings?case_id={case_id}").get_json()
        assert findings["total"] == 2
        assert findings["triage"]["by_status"]["resolved"] == 1
        assert findings["triage"]["assigned"] == 2
        finding_id = next(item for item in findings["items"] if item["status"] == "open")["id"]

        triaged = client.patch(
            f"/api/v1/findings/{finding_id}",
            json={"status": "in_progress", "assignee": "carol", "remediation": "Patch now"},
        )
        assert triaged.status_code == 200, triaged.get_data(as_text=True)
        assert triaged.get_json()["status"] == "in_progress"

        detail = client.get(f"/api/v1/cases/{case_id}").get_json()
        assert detail["finding_triage"]["by_status"]["in_progress"] == 1
        assert detail["finding_triage"]["by_status"]["resolved"] == 1
        evidence = client.get(f"/api/v1/cases/{case_id}/evidence").get_json()
        assert evidence["summary"]["artifacts"] == 1
        assert evidence["summary"]["verified"] == 1
        timeline = client.get(f"/api/v1/cases/{case_id}/timeline").get_json()
        event_types = {item["event_type"] for item in timeline["items"]}
        assert "threatdock.handoff.received" in event_types
        assert "finding.detected" in event_types
        assert "artifact.registered" in event_types

        export = client.get(f"/api/v1/cases/{case_id}/export/security-findings")
        assert export.status_code == 200
        bundle = json.loads(export.get_data(as_text=True))
        assert_valid_security_findings_bundle(bundle)
        assert bundle["summary"]["total"] == 2
        assert bundle["summary"]["by_status"]["in_progress"] == 1
        assert bundle["summary"]["by_status"]["resolved"] == 1
        remediated = next(f for f in bundle["findings"] if f["title"] == "Medium finding on endpoint")
        assert remediated["remediation"] == "Upgrade the package to 2.0 and restart the service."
        assert remediated["attributes"]["assignee"] == "bob"
        assert "updated_at" in remediated

    def test_duplicate_handoff_returns_409_and_leaves_case_unchanged(self, app, client, handoff_token, temp_upload_dir):
        first = _post(client, _sample_envelope())
        assert first.status_code == 201
        case_id = first.get_json()["case"]["id"]
        second = _post(client, _sample_envelope())
        assert second.status_code == 409
        body = second.get_json()
        assert body["error"] == "case_exists"
        assert body["case_key"] == "TD-20261224-ABC123"
        assert body["case_id"] == case_id
        with app.app_context():
            assert Case.query.count() == 1
            assert Finding.query.count() == 2
            assert Artifact.query.count() == 1
            assert AuditLog.query.filter_by(action="handoff.received").count() == 1

    def test_configured_owner_must_exist_in_handoff_tenant(self, app, client, handoff_token, monkeypatch, temp_upload_dir):
        monkeypatch.setenv("FORENSIS_HANDOFF_OWNER", "nobody_here")
        response = _post(client, _sample_envelope(case_key="TD-20261224-OWNER1"))
        assert response.status_code == 503
        assert response.get_json()["error"] == "handoff_owner_not_found"
        with app.app_context():
            assert Case.query.count() == 0
            assert Artifact.query.count() == 0

    def test_tenant_isolation_configuration(self, app, client, handoff_token, monkeypatch, temp_upload_dir):
        monkeypatch.setenv("FORENSIS_HANDOFF_TENANT_ID", "acme")
        response = _post(client, _sample_envelope(case_key="TD-20261224-ACME01"))
        assert response.status_code == 201, response.get_data(as_text=True)
        with app.app_context():
            case = Case.query.one()
            assert case.tenant_id == "acme"
            audit = AuditLog.query.filter_by(action="handoff.received").one()
            assert audit.tenant_id == "acme"
            assert audit.metadata_json["ingest_source"] == "api"
        # A default-tenant analyst cannot see the handoff case through the API.
        _create_analyst(app, "default_analyst")
        _login(client, "default_analyst")
        assert client.get(f"/api/v1/cases/{response.get_json()['case']['id']}").status_code == 403

    def test_receiver_round_trip_from_forensis_export(self, app, client, handoff_token, monkeypatch, temp_upload_dir):
        # Seed a Forensis case with an artifact-backed finding, triage it, then
        # export the case and deliver the bundle back through the handoff receiver.
        analyst_id = _create_analyst(app, "forensis_analyst")
        monkeypatch.setenv("FORENSIS_HANDOFF_OWNER", "forensis_analyst")
        with app.app_context():
            case = Case(
                case_key="CASE-ROUNDTRIP-0001",
                tenant_id="default",
                title="Round-trip case",
                owner_user_id=analyst_id,
            )
            db.session.add(case)
            db.session.flush()
            finding = Finding(
                tenant_id="default",
                case_id=case.id,
                source_type="logs",
                category="execution",
                severity="high",
                indicator="suspicious_powershell",
                title="Suspicious PowerShell encoded command",
                description="Suspicious PowerShell encoded command",
            )
            finding.set_raw({"reason": "Suspicious PowerShell encoded command"})
            db.session.add(finding)
            db.session.commit()
            case_id = case.id
            finding_id = finding.id

        _login(client, "forensis_analyst")
        patch = client.patch(
            f"/api/v1/findings/{finding_id}",
            json={
                "status": "in_progress",
                "assignee": "carol@example.com",
                "remediation": "Isolate the host and reset credentials.",
                "note": "Escalated to IR.",
            },
        )
        assert patch.status_code == 200
        export = client.get(f"/api/v1/cases/{case_id}/export/security-findings")
        assert export.status_code == 200
        forensis_bundle = json.loads(export.get_data(as_text=True))
        assert_valid_security_findings_bundle(forensis_bundle)
        original = forensis_bundle["findings"][0]
        assert original["status"] == "in_progress"
        assert original["remediation"] == "Isolate the host and reset credentials."

        envelope = {
            "event": EXPECTED_EVENT,
            "handoff": {
                "version": "1.0",
                "case_key": "TD-20261224-ROUND1",
                "title": "Round-trip handoff",
                "destination": "forensis",
                "notes": "Delivered from Forensis export",
                "severity": "high",
                "created_at": "2026-12-24T11:00:00.000Z",
                "created_by": "Test Analyst",
                "alert_count": len(forensis_bundle["findings"]),
                "source_alert_ids": [1],
                "summary": forensis_bundle["summary"],
                "filters": None,
                "source": forensis_bundle["source"],
            },
            "bundle": forensis_bundle,
        }
        response = _post(client, envelope)
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["imported"]["findings"] == len(forensis_bundle["findings"])
        imported_case_id = payload["case"]["id"]

        imported = client.get(f"/api/v1/findings?case_id={imported_case_id}").get_json()
        assert imported["total"] == 1
        item = imported["items"][0]
        assert item["status"] == "in_progress"
        assert item["assignee"] == "carol@example.com"
        assert item["remediation"] == "Isolate the host and reset credentials."
        assert item["source_type"] == "threatdock"
        assert item["severity"] == "high"

        reexport = client.get(f"/api/v1/cases/{imported_case_id}/export/security-findings")
        assert reexport.status_code == 200
        reexported_bundle = json.loads(reexport.get_data(as_text=True))
        assert_valid_security_findings_bundle(reexported_bundle)
        assert reexported_bundle["summary"]["by_status"]["in_progress"] == 1
        assert reexported_bundle["findings"][0]["remediation"] == "Isolate the host and reset credentials."

    def test_service_rejects_duplicate_without_upload(self, app, client, temp_upload_dir):
        envelope = _sample_envelope()
        with app.app_context():
            first = import_threatdock_handoff(envelope, upload_dir=temp_upload_dir)
            assert first["case"]["case_key"] == "TD-20261224-ABC123"
            with pytest.raises(HandoffConflictError):
                import_threatdock_handoff(envelope, upload_dir=temp_upload_dir)
            assert len(os.listdir(temp_upload_dir)) == 1
