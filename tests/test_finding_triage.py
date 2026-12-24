"""Finding triage lifecycle: validation, API, audit trail, timeline and export."""

from __future__ import annotations

import json

from flask_bcrypt import Bcrypt

from forensis.models import AuditLog, Case, Finding, User, db
from forensis.services.finding_triage_service import (
    MAX_ASSIGNEE_LENGTH,
    MAX_NOTE_LENGTH,
    MAX_REMEDIATION_LENGTH,
    TriageValidationError,
    apply_finding_triage,
    normalize_finding_status,
    parse_triage_payload,
)
from tests.test_case_investigation import assert_valid_security_findings_bundle


def _login(client, username, password="password123"):
    response = client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )
    assert response.status_code == 200


def _create_user(app, username, *, roles, tenant_id="default", password="password123"):
    with app.app_context():
        bcrypt = Bcrypt(app)
        user = User(
            username=username,
            password_hash=bcrypt.generate_password_hash(password).decode("utf-8"),
            role="admin" if "admin" in roles else "analyst",
            roles=list(roles),
            tenant_id=tenant_id,
            mfa_enabled=False,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def _seed_finding(
    app,
    username,
    *,
    case_key="CASE-TRIAGE-0001",
    tenant_id=None,
    owner_username=None,
    title="Suspicious PowerShell encoded command",
    severity="high",
    category="execution",
    source_type="logs",
    status="open",
    with_case=True,
):
    with app.app_context():
        owner = User.query.filter_by(username=owner_username or username).one()
        resolved_tenant = tenant_id or owner.tenant_id
        case = None
        if with_case:
            case = Case(
                case_key=case_key,
                tenant_id=resolved_tenant,
                title="Triage case",
                owner_user_id=owner.id,
            )
            db.session.add(case)
            db.session.flush()
        finding = Finding(
            tenant_id=resolved_tenant,
            case_id=case.id if case else None,
            source_type=source_type,
            category=category,
            severity=severity,
            indicator="suspicious_powershell",
            title=title,
            description="Suspicious PowerShell encoded command",
            event_ref="message",
            status=status,
        )
        finding.set_raw({"indicator": "suspicious_powershell", "reason": title})
        db.session.add(finding)
        db.session.commit()
        return {
            "case_id": case.id if case else None,
            "case_key": case.case_key if case else None,
            "finding_id": finding.id,
            "tenant_id": resolved_tenant,
            "owner_id": owner.id,
        }


class TestTriagePayloadValidation:
    def test_normalize_status_aliases(self):
        assert normalize_finding_status("Open") == "open"
        assert normalize_finding_status("false positive") == "false_positive"
        assert normalize_finding_status("In Progress") == "in_progress"
        assert normalize_finding_status("accepted-risk") == "accepted"
        assert normalize_finding_status("closed") == "resolved"
        assert normalize_finding_status("bogus") == "open"
        assert normalize_finding_status("bogus", default="triaged") == "triaged"

    def test_parse_valid_payload(self):
        payload = parse_triage_payload(
            {
                "status": "in_progress",
                "assignee": "  alice@example.com ",
                "remediation": "Isolate host and rotate credentials.",
                "note": "Escalated to IR.",
            }
        )
        assert payload == {
            "status": "in_progress",
            "assignee": "alice@example.com",
            "remediation": "Isolate host and rotate credentials.",
            "triage_note": "Escalated to IR.",
        }

    def test_note_alias_and_empty_clears(self):
        payload = parse_triage_payload({"assignee": "", "remediation": None, "triage_note": "ok"})
        assert payload == {"assignee": None, "remediation": None, "triage_note": "ok"}
        assert parse_triage_payload({"note": "same"}) == {"triage_note": "same"}

    def test_rejects_unknown_and_invalid_fields(self):
        for payload, fragment in (
            ({"bogus": "x"}, "unknown field"),
            ({"status": "not-a-status"}, "status must be"),
            ({"status": ""}, "status must be"),
            ({"assignee": 42}, "assignee must be"),
            ({"remediation": ["x"]}, "remediation must be"),
            ({"note": "a", "triage_note": "b"}, "must not differ"),
            ({}, "at least one"),
            ({"assignee": "a" * (MAX_ASSIGNEE_LENGTH + 1)}, "at most"),
            ({"remediation": "a" * (MAX_REMEDIATION_LENGTH + 1)}, "at most"),
            ({"note": "a" * (MAX_NOTE_LENGTH + 1)}, "at most"),
        ):
            try:
                parse_triage_payload(payload)
            except TriageValidationError as exc:
                assert any(fragment in detail for detail in exc.details), (payload, exc.details)
            else:  # pragma: no cover - assertion failure path
                raise AssertionError(f"payload accepted: {payload!r}")

    def test_non_object_payload_rejected(self):
        for payload in (None, [], "status=open", 7):
            try:
                parse_triage_payload(payload)
            except TriageValidationError as exc:
                assert "JSON object" in exc.details[0]
            else:  # pragma: no cover
                raise AssertionError(payload)


class TestTriageService:
    def test_apply_changes_then_noop(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            user = User.query.filter_by(username=analyst_user).one()
            result = apply_finding_triage(
                finding,
                {"status": "in_progress", "assignee": "alice", "remediation": "Isolate host"},
                actor=user,
            )
            assert result["changed"] is True
            assert result["updated_fields"] == ["assignee", "remediation", "status"]
            assert finding.status == "in_progress"
            assert finding.assignee == "alice"
            assert finding.remediation == "Isolate host"
            assert finding.triaged_at is not None
            assert finding.triaged_by == analyst_user
            assert finding.updated_at is not None
            assert finding.triaged_at == finding.updated_at

            again = apply_finding_triage(
                finding,
                {"status": "in_progress", "assignee": "alice", "remediation": "Isolate host"},
                actor=user,
            )
            assert again["changed"] is False
            assert again["updated_fields"] == []

    def test_clearing_fields(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            apply_finding_triage(
                finding,
                {"assignee": "alice", "remediation": "fix", "note": "n"},
                actor=analyst_user,
            )
            result = apply_finding_triage(
                finding,
                {"assignee": "", "remediation": "", "note": ""},
                actor=analyst_user,
            )
            assert result["changed"] is True
            assert finding.assignee is None
            assert finding.remediation is None
            assert finding.triage_note is None

    def test_new_finding_defaults_to_open(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            assert finding.status == "open"


class TestTriageAPI:
    def test_patch_updates_finding_and_writes_audit(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        response = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={
                "status": "false_positive",
                "assignee": "alice@example.com",
                "remediation": "Blocked by EDR; no action required.",
                "note": "Confirmed benign admin script.",
            },
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["changed"] is True
        assert payload["status"] == "false_positive"
        assert payload["assignee"] == "alice@example.com"
        assert payload["remediation"] == "Blocked by EDR; no action required."
        assert payload["triage_note"] == "Confirmed benign admin script."
        assert payload["triaged_by"] == analyst_user
        assert payload["triaged_at"] and payload["updated_at"]
        assert payload["case_key"] == seed["case_key"]
        assert payload["updated_fields"] == ["assignee", "remediation", "status", "triage_note"]

        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            assert finding.status == "false_positive"
            assert finding.assignee == "alice@example.com"
            assert finding.triaged_by == analyst_user
            audits = AuditLog.query.filter_by(
                action="finding.triage_updated", resource_type="finding", resource_id=str(seed["finding_id"])
            ).all()
            assert len(audits) == 1
            audit = audits[0]
            assert audit.status == "succeeded"
            assert audit.actor_sub == analyst_user
            assert audit.metadata_json["finding_id"] == seed["finding_id"]
            assert audit.metadata_json["case_key"] == seed["case_key"]
            assert audit.metadata_json["status"] == "false_positive"
            assert audit.metadata_json["assignee"] == "alice@example.com"
            assert audit.metadata_json["changes"]["status"] == {
                "from": "open",
                "to": "false_positive",
            }
            assert audit.metadata_json["changes"]["remediation"]["to_set"] is True

        history = analyst_client.get(f"/api/v1/findings/{seed['finding_id']}/history")
        assert history.status_code == 200
        items = history.get_json()["items"]
        assert len(items) == 1
        assert items[0]["action"] == "finding.triage_updated"
        assert items[0]["metadata"]["status"] == "false_positive"

        detail = analyst_client.get(f"/api/v1/findings/{seed['finding_id']}")
        assert detail.status_code == 200
        detail_payload = detail.get_json()
        assert detail_payload["history"]
        assert detail_payload["raw"]["indicator"] == "suspicious_powershell"

    def test_second_identical_update_is_noop_without_audit(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        body = {"status": "triaged", "assignee": "alice"}
        first = analyst_client.patch(f"/api/v1/findings/{seed['finding_id']}", json=body)
        assert first.status_code == 200
        assert first.get_json()["changed"] is True
        second = analyst_client.patch(f"/api/v1/findings/{seed['finding_id']}", json=body)
        assert second.status_code == 200
        assert second.get_json()["changed"] is False
        assert second.get_json()["updated_fields"] == []
        with app.app_context():
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 1

    def test_triage_post_alias(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        response = analyst_client.post(
            f"/api/v1/findings/{seed['finding_id']}/triage",
            json={"status": "resolved", "remediation": "Patched"},
        )
        assert response.status_code == 200
        assert response.get_json()["status"] == "resolved"
        assert response.get_json()["remediation"] == "Patched"

    def test_invalid_payload_returns_400_without_changes(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        for body in (
            {"status": "bogus"},
            {"unknown": "field"},
            {},
            {"assignee": "a" * (MAX_ASSIGNEE_LENGTH + 1)},
        ):
            response = analyst_client.patch(f"/api/v1/findings/{seed['finding_id']}", json=body)
            assert response.status_code == 400, body
            assert response.get_json()["error"] == "invalid_triage"
            assert response.get_json()["details"]
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            assert finding.status == "open"
            assert finding.assignee is None
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 0

    def test_triage_requires_login(self, client, app, analyst_user):
        seed = _seed_finding(app, analyst_user)
        response = client.patch(f"/api/v1/findings/{seed['finding_id']}", json={"status": "triaged"})
        assert response.status_code in {302, 401}

    def test_viewer_can_read_but_cannot_triage(self, app, client, analyst_user):
        _create_user(app, "viewer_user", roles=["viewer"])
        seed = _seed_finding(app, "viewer_user", case_key="CASE-VIEWER-0001")
        _login(client, "viewer_user")
        assert client.get(f"/api/v1/findings/{seed['finding_id']}").status_code == 200
        assert client.get(f"/api/v1/findings?case_id={seed['case_id']}").status_code == 200
        denied = client.patch(f"/api/v1/findings/{seed['finding_id']}", json={"status": "triaged"})
        assert denied.status_code == 403
        assert denied.get_json() == {"error": "forbidden"}
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).status == "open"

    def test_cross_tenant_finding_denied(self, app, analyst_client, analyst_user):
        seed = _seed_finding(
            app,
            analyst_user,
            tenant_id="foreign_tenant_xyz",
            case_key="CASE-TRIAGE-FOREIGN",
        )
        listed = analyst_client.get("/api/v1/findings")
        assert listed.status_code == 200
        assert listed.get_json()["total"] == 0
        detail = analyst_client.get(f"/api/v1/findings/{seed['finding_id']}")
        assert detail.status_code == 403
        patch = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"status": "triaged"}
        )
        assert patch.status_code == 403
        assert analyst_client.get(f"/api/v1/findings/{seed['finding_id']}/history").status_code == 403

    def test_other_analyst_same_tenant_cannot_read_or_triage(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user, case_key="CASE-TRIAGE-OWNED")
        _create_user(app, "other_analyst", roles=["editor"])
        _login(client, "other_analyst")
        assert client.get(f"/api/v1/findings/{seed['finding_id']}").status_code == 403
        assert client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"status": "triaged"}
        ).status_code == 403
        listed = client.get("/api/v1/findings").get_json()
        assert listed["total"] == 0

    def test_admin_can_triage_any_finding_in_tenant(self, app, admin_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        # admin_client is logged in as admin_test in the default tenant.
        response = admin_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"status": "accepted", "assignee": "admin_test"}
        )
        assert response.status_code == 200
        assert response.get_json()["status"] == "accepted"

    def test_missing_finding_returns_404(self, analyst_client):
        assert analyst_client.get("/api/v1/findings/999999").status_code == 404
        assert analyst_client.patch("/api/v1/findings/999999", json={"status": "triaged"}).status_code == 404


class TestTriageListing:
    def test_filters_and_summary(self, app, analyst_client, analyst_user):
        first = _seed_finding(app, analyst_user, case_key="CASE-LIST-1", title="Alpha finding", severity="high")
        second = _seed_finding(app, analyst_user, case_key="CASE-LIST-2", title="Beta finding", severity="low")
        third = _seed_finding(app, analyst_user, case_key="CASE-LIST-3", title="Gamma finding", severity="critical")
        analyst_client.patch(f"/api/v1/findings/{first['finding_id']}", json={"status": "in_progress", "assignee": "alice"})
        analyst_client.patch(f"/api/v1/findings/{second['finding_id']}", json={"status": "resolved"})

        response = analyst_client.get("/api/v1/findings")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["total"] == 3
        assert payload["triage"]["by_status"] == {
            "open": 1,
            "triaged": 0,
            "in_progress": 1,
            "resolved": 1,
            "accepted": 0,
            "false_positive": 0,
        }
        assert payload["triage"]["assigned"] == 1
        assert payload["triage"]["unassigned"] == 2

        by_status = analyst_client.get("/api/v1/findings?status=resolved").get_json()
        assert by_status["total"] == 1
        assert by_status["items"][0]["title"] == "Beta finding"

        by_severity = analyst_client.get("/api/v1/findings?severity=critical").get_json()
        assert by_severity["total"] == 1
        assert by_severity["items"][0]["title"] == "Gamma finding"

        by_assignee = analyst_client.get("/api/v1/findings?assignee=alice").get_json()
        assert by_assignee["total"] == 1
        assert by_assignee["items"][0]["title"] == "Alpha finding"

        unassigned = analyst_client.get("/api/v1/findings?unassigned=1").get_json()
        assert unassigned["total"] == 2

        search = analyst_client.get("/api/v1/findings?q=gamma").get_json()
        assert search["total"] == 1
        assert search["items"][0]["title"] == "Gamma finding"

        by_case = analyst_client.get(f"/api/v1/findings?case_id={second['case_id']}").get_json()
        assert by_case["total"] == 1
        assert by_case["items"][0]["case_id"] == second["case_id"]
        assert by_case["items"][0]["case_key"] == "CASE-LIST-2"

        paged = analyst_client.get("/api/v1/findings?limit=1&offset=1").get_json()
        assert paged["count"] == 1
        assert paged["total"] == 3
        assert paged["limit"] == 1
        assert paged["offset"] == 1

    def test_invalid_list_filters(self, analyst_client):
        assert analyst_client.get("/api/v1/findings?case_id=abc").status_code == 400
        assert analyst_client.get("/api/v1/findings?case_id=999999").status_code == 404
        bad_status = analyst_client.get("/api/v1/findings?status=bogus")
        assert bad_status.status_code == 400
        assert bad_status.get_json()["error"] == "invalid_filter"
        # Alias filters are normalized instead of rejected.
        assert analyst_client.get("/api/v1/findings?status=false%20positive").status_code == 200


class TestTriageVisibilityInCaseAndExport:
    def test_case_detail_and_timeline_include_triage_state(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={"status": "in_progress", "assignee": "bob", "remediation": "Isolate host"},
        )
        detail = analyst_client.get(f"/api/v1/cases/{seed['case_id']}").get_json()
        finding = detail["findings"][0]
        assert finding["status"] == "in_progress"
        assert finding["assignee"] == "bob"
        assert finding["remediation"] == "Isolate host"
        assert detail["finding_triage"]["by_status"]["in_progress"] == 1
        assert detail["finding_triage"]["assigned"] == 1
        assert "findings" in detail["links"]

        timeline = analyst_client.get(f"/api/v1/cases/{seed['case_id']}/timeline?kind=finding").get_json()
        row = next(item for item in timeline["items"] if item["kind"] == "finding")
        assert row["details"]["status"] == "in_progress"
        assert row["details"]["assignee"] == "bob"

    def test_export_bundle_reflects_triage_lifecycle(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={
                "status": "false_positive",
                "assignee": "alice@example.com",
                "remediation": "No action; approved admin activity.",
                "note": "Checked with the asset owner.",
            },
        )
        response = analyst_client.get(
            f"/api/v1/cases/{seed['case_id']}/export/security-findings"
        )
        assert response.status_code == 200
        bundle = json.loads(response.get_data(as_text=True))
        assert_valid_security_findings_bundle(bundle)
        assert bundle["summary"]["by_status"]["false_positive"] == 1
        record = bundle["findings"][0]
        assert record["status"] == "false_positive"
        assert record["remediation"] == "No action; approved admin activity."
        assert "updated_at" in record
        assert record["attributes"]["assignee"] == "alice@example.com"
        assert record["attributes"]["triage_note"] == "Checked with the asset owner."
        assert record["attributes"]["triaged_by"] == analyst_user
        assert record["attributes"]["triaged_at"]
        assert "triage lifecycle" in bundle["attributes"]["mapping"]["status"]
        # The serialized finding evidence carries the triage state too.
        detection = next(
            item
            for item in bundle["evidence"]
            if item.get("finding_id") == record["id"] and item["kind"] == "match"
        )
        payload = json.loads(detection["content"])
        assert payload["finding"]["status"] == "false_positive"
        assert payload["finding"]["remediation"] == "No action; approved admin activity."

    def test_untriaged_export_keeps_open_without_extra_fields(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        bundle = json.loads(
            analyst_client.get(
                f"/api/v1/cases/{seed['case_id']}/export/security-findings"
            ).get_data(as_text=True)
        )
        assert_valid_security_findings_bundle(bundle)
        record = bundle["findings"][0]
        assert record["status"] == "open"
        assert "remediation" not in record
        assert "updated_at" not in record
        assert "assignee" not in record["attributes"]
