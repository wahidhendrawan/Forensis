"""Bulk finding triage and due date / SLA tracking."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from flask_bcrypt import Bcrypt

from forensis.models import AuditLog, Case, Finding, User, db
from forensis.services.finding_triage_service import (
    MAX_BULK_FINDINGS,
    SLA_DUE_SOON_HOURS,
    SLA_STATES,
    TriageValidationError,
    apply_finding_bulk_triage,
    finding_sla,
    parse_bulk_triage_payload,
    parse_due_at,
    parse_triage_payload,
    sla_summary,
    triage_summary,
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


def _naive_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso(value: datetime) -> str:
    return (
        value.replace(tzinfo=timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _seed_finding(
    app,
    username,
    *,
    case_key="CASE-BULK-0001",
    tenant_id=None,
    owner_username=None,
    title="Suspicious PowerShell encoded command",
    severity="high",
    category="execution",
    source_type="logs",
    status="open",
    assignee=None,
    due_at=None,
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
                title="Bulk triage case",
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
            assignee=assignee,
            due_at=due_at,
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


class TestDueAtParsing:
    def test_accepts_date_and_aware_datetime(self):
        assert parse_due_at(None) is None
        assert parse_due_at("") is None
        assert parse_due_at("   ") is None
        assert parse_due_at("2026-12-31") == datetime(2026, 12, 31, 23, 59, 59, 999999)
        assert parse_due_at("2026-12-31T17:00:00Z") == datetime(2026, 12, 31, 17, 0, 0)
        # 2027-01-01T00:00:00+07:00 is 2026-12-31T17:00:00Z
        assert parse_due_at("2027-01-01T00:00:00+07:00") == datetime(2026, 12, 31, 17, 0, 0)
        assert parse_due_at("2026-12-31T17:00:00.123456Z") == datetime(2026, 12, 31, 17, 0, 0, 123456)

    @pytest.mark.parametrize(
        "value,fragment",
        [
            (42, "string or null"),
            (["2026-12-31"], "string or null"),
            (True, "string or null"),
            ("tomorrow", "ISO-8601"),
            ("2026-02-30", "valid ISO-8601 date"),
            ("2026-12-31T17:00:00", "timezone offset"),
            ("2026-12-31T17:00:00+99:00", "ISO-8601"),
            ("x" * 65, "at most 64 characters"),
        ],
    )
    def test_rejects_invalid_values(self, value, fragment):
        with pytest.raises(TriageValidationError) as excinfo:
            parse_due_at(value)
        assert any(fragment in detail for detail in excinfo.value.details), excinfo.value.details

    def test_triage_payload_accepts_and_clears_due_at(self):
        parsed = parse_triage_payload({"due_at": "2026-12-31"})
        assert parsed == {"due_at": datetime(2026, 12, 31, 23, 59, 59, 999999)}
        assert parse_triage_payload({"due_at": None}) == {"due_at": None}
        assert parse_triage_payload({"due_at": ""}) == {"due_at": None}
        with pytest.raises(TriageValidationError) as excinfo:
            parse_triage_payload({"status": "open", "due_at": "soon"})
        assert any("due_at" in detail for detail in excinfo.value.details)


class TestSlaComputation:
    def _finding(self, app, **kwargs):
        seed = _seed_finding(app, kwargs.pop("username", "analyst_test"), **kwargs)
        with app.app_context():
            return db.session.get(Finding, seed["finding_id"])

    def test_states_relative_to_now(self, app, client, analyst_user):
        now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        finding = self._finding(app, due_at=None)
        assert finding_sla(finding, now=now)["state"] == "none"
        assert finding_sla(finding, now=now)["remaining_seconds"] is None

        finding.due_at = now.replace(tzinfo=None) + timedelta(hours=SLA_DUE_SOON_HOURS + 1)
        sla = finding_sla(finding, now=now)
        assert sla["state"] == "on_track"
        assert sla["is_overdue"] is False
        assert sla["due_soon"] is False
        assert sla["remaining_seconds"] == SLA_DUE_SOON_HOURS * 3600 + 3600

        finding.due_at = now.replace(tzinfo=None) + timedelta(hours=SLA_DUE_SOON_HOURS)
        assert finding_sla(finding, now=now)["state"] == "due_soon"

        finding.due_at = now.replace(tzinfo=None) - timedelta(seconds=1)
        sla = finding_sla(finding, now=now)
        assert sla["state"] == "overdue"
        assert sla["is_overdue"] is True
        assert sla["due_at"] == "2026-12-25T11:59:59.000000Z"
        assert sla["due_soon_hours"] == SLA_DUE_SOON_HOURS

    @pytest.mark.parametrize("status", ["resolved", "accepted", "false_positive"])
    def test_closed_status_stops_the_clock(self, app, client, analyst_user, status):
        now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        finding = self._finding(app, due_at=now.replace(tzinfo=None) - timedelta(days=3), status=status)
        sla = finding_sla(finding, now=now)
        assert sla["state"] == "closed"
        assert sla["is_overdue"] is False

    def test_sla_summary_counts_overdue_and_unassigned(self, app, client, analyst_user):
        now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        rows = [
            ("open", None, None),
            ("open", now.replace(tzinfo=None) + timedelta(days=3), "alice"),
            ("open", now.replace(tzinfo=None) + timedelta(hours=2), None),
            ("open", now.replace(tzinfo=None) - timedelta(hours=1), None),
            ("in_progress", now.replace(tzinfo=None) - timedelta(days=1), "bob"),
            ("resolved", now.replace(tzinfo=None) - timedelta(days=5), None),
        ]
        summary = sla_summary(rows, now=now)
        assert summary["by_state"] == {
            "none": 1,
            "on_track": 1,
            "due_soon": 1,
            "overdue": 2,
            "closed": 1,
        }
        assert summary["with_due"] == 5
        assert summary["overdue"] == 2
        assert summary["due_soon"] == 1
        assert summary["unassigned_overdue"] == 1

    def test_triage_summary_includes_sla(self, app, client, analyst_user):
        finding = self._finding(
            app,
            due_at=_naive_now() - timedelta(days=1),
            title="Overdue finding",
        )
        now = datetime.now(timezone.utc)
        summary = triage_summary([finding], now=now)
        assert summary["total"] == 1
        assert summary["sla"]["by_state"]["overdue"] == 1
        assert summary["sla"]["unassigned_overdue"] == 1


class TestTriageDueDateAPI:
    def test_patch_sets_due_date_and_audits_it(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        response = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={"due_at": "2026-12-31"},
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["changed"] is True
        assert payload["updated_fields"] == ["due_at"]
        assert payload["due_at"] == "2026-12-31T23:59:59.999999Z"
        assert payload["sla"]["state"] == "on_track"
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            assert finding.due_at == datetime(2026, 12, 31, 23, 59, 59, 999999)
            audits = AuditLog.query.filter_by(
                action="finding.triage_updated", resource_id=str(seed["finding_id"])
            ).all()
            assert len(audits) == 1
            metadata = audits[0].metadata_json
            assert metadata["changes"]["due_at"] == {
                "from": None,
                "to": "2026-12-31T23:59:59.999999Z",
            }
            assert metadata["due_at"] == "2026-12-31T23:59:59.999999Z"
            assert metadata["sla_state"] == "on_track"

    def test_same_instant_in_another_format_is_noop(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        first = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={"due_at": "2026-12-31"},
        )
        assert first.get_json()["changed"] is True
        second = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={"due_at": "2026-12-31T23:59:59.999999Z"},
        )
        assert second.status_code == 200
        assert second.get_json()["changed"] is False
        assert second.get_json()["updated_fields"] == []
        with app.app_context():
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 1

    def test_clearing_due_date_and_closing_status(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        past = _naive_now() - timedelta(days=2)
        set_response = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"due_at": _iso(past)}
        )
        assert set_response.get_json()["sla"]["state"] == "overdue"

        resolved = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"status": "resolved"}
        )
        assert resolved.get_json()["sla"]["state"] == "closed"
        assert resolved.get_json()["sla"]["is_overdue"] is False

        cleared = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"due_at": None}
        )
        assert cleared.get_json()["changed"] is True
        assert cleared.get_json()["due_at"] is None
        assert cleared.get_json()["sla"]["state"] == "none"
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).due_at is None

    def test_invalid_due_date_returns_400_without_changes(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        for value in ("tomorrow", "2026-12-31T10:00:00", 123, "2026-13-40"):
            response = analyst_client.patch(
                f"/api/v1/findings/{seed['finding_id']}", json={"due_at": value}
            )
            assert response.status_code == 400, value
            assert response.get_json()["error"] == "invalid_triage"
            assert response.get_json()["details"]
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).due_at is None
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 0


class TestSlaFiltersAndSorting:
    def _seed_states(self, app, analyst_user):
        now = _naive_now()
        overdue = _seed_finding(
            app,
            analyst_user,
            case_key="CASE-SLA-OVERDUE",
            title="Overdue open",
            due_at=now - timedelta(days=2),
        )
        due_soon = _seed_finding(
            app,
            analyst_user,
            case_key="CASE-SLA-SOON",
            title="Due soon",
            assignee="alice",
            due_at=now + timedelta(hours=6),
        )
        on_track = _seed_finding(
            app,
            analyst_user,
            case_key="CASE-SLA-TRACK",
            title="On track",
            due_at=now + timedelta(days=5),
        )
        closed = _seed_finding(
            app,
            analyst_user,
            case_key="CASE-SLA-CLOSED",
            title="Closed late",
            status="resolved",
            due_at=now - timedelta(days=5),
        )
        none = _seed_finding(app, analyst_user, case_key="CASE-SLA-NONE", title="No due date")
        return {"overdue": overdue, "due_soon": due_soon, "on_track": on_track, "closed": closed, "none": none}

    def test_sla_and_overdue_filters(self, app, analyst_client, analyst_user):
        seeds = self._seed_states(app, analyst_user)

        overdue = analyst_client.get("/api/v1/findings?sla=overdue").get_json()
        assert overdue["total"] == 1
        assert overdue["items"][0]["id"] == seeds["overdue"]["finding_id"]
        assert overdue["triage"]["sla"]["by_state"] == {
            "none": 0,
            "on_track": 0,
            "due_soon": 0,
            "overdue": 1,
            "closed": 0,
        }
        assert overdue["triage"]["sla"]["overdue"] == 1
        assert overdue["triage"]["sla"]["unassigned_overdue"] == 1

        due_soon = analyst_client.get("/api/v1/findings?sla=due_soon").get_json()
        assert [item["id"] for item in due_soon["items"]] == [seeds["due_soon"]["finding_id"]]

        on_track = analyst_client.get("/api/v1/findings?sla=on_track").get_json()
        assert [item["id"] for item in on_track["items"]] == [seeds["on_track"]["finding_id"]]

        closed = analyst_client.get("/api/v1/findings?sla=closed").get_json()
        assert [item["id"] for item in closed["items"]] == [seeds["closed"]["finding_id"]]

        none = analyst_client.get("/api/v1/findings?sla=none").get_json()
        assert [item["id"] for item in none["items"]] == [seeds["none"]["finding_id"]]

        combined = analyst_client.get("/api/v1/findings?sla=overdue,due_soon").get_json()
        assert combined["total"] == 2
        assert {item["id"] for item in combined["items"]} == {
            seeds["overdue"]["finding_id"],
            seeds["due_soon"]["finding_id"],
        }

        alias = analyst_client.get("/api/v1/findings?overdue=1").get_json()
        assert alias["total"] == 1
        assert alias["items"][0]["id"] == seeds["overdue"]["finding_id"]

        all_items = analyst_client.get("/api/v1/findings").get_json()
        assert all_items["total"] == 5
        assert all_items["triage"]["sla"]["by_state"] == {
            "none": 1,
            "on_track": 1,
            "due_soon": 1,
            "overdue": 1,
            "closed": 1,
        }

        assert analyst_client.get("/api/v1/findings?sla=bogus").status_code == 400
        assert analyst_client.get("/api/v1/findings?overdue=0").get_json()["total"] == 5

    def test_due_sort_puts_due_findings_first_and_nulls_last(self, app, analyst_client, analyst_user):
        seeds = self._seed_states(app, analyst_user)
        response = analyst_client.get("/api/v1/findings?sort=due")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["sort"] == "due"
        ids = [item["id"] for item in payload["items"]]
        assert ids == [
            seeds["closed"]["finding_id"],
            seeds["overdue"]["finding_id"],
            seeds["due_soon"]["finding_id"],
            seeds["on_track"]["finding_id"],
            seeds["none"]["finding_id"],
        ]
        assert payload["items"][-1]["due_at"] is None

        created = analyst_client.get("/api/v1/findings?sort=created")
        assert created.status_code == 200
        bad = analyst_client.get("/api/v1/findings?sort=bogus")
        assert bad.status_code == 400
        assert bad.get_json()["error"] == "invalid_filter"

    def test_overdue_filter_respects_tenant_scope(self, app, analyst_client, analyst_user):
        _seed_finding(
            app,
            analyst_user,
            case_key="CASE-SLA-FOREIGN",
            tenant_id="foreign_tenant_xyz",
            title="Foreign overdue",
            due_at=_naive_now() - timedelta(days=3),
        )
        assert analyst_client.get("/api/v1/findings?sla=overdue").get_json()["total"] == 0
        assert analyst_client.get("/api/v1/findings?overdue=1").get_json()["total"] == 0


class TestBulkTriageValidation:
    def test_parse_bulk_payload_success(self):
        parsed = parse_bulk_triage_payload(
            {
                "ids": [3, "2", 1],
                "updates": {"status": "triaged", "assignee": "alice", "due_at": "2026-12-31"},
            }
        )
        assert parsed["ids"] == [3, 2, 1]
        assert parsed["updates"] == {
            "status": "triaged",
            "assignee": "alice",
            "due_at": datetime(2026, 12, 31, 23, 59, 59, 999999),
        }

    @pytest.mark.parametrize(
        "payload,fragment",
        [
            (None, "JSON object"),
            ([], "JSON object"),
            ({}, "ids is required"),
            ({"ids": [1]}, "updates is required"),
            ({"ids": [1], "updates": {"status": "triaged"}, "extra": True}, "unknown field"),
            ({"ids": "1", "updates": {"status": "triaged"}}, "array"),
            ({"ids": [], "updates": {"status": "triaged"}}, "at least one"),
            ({"ids": [1, 1], "updates": {"status": "triaged"}}, "duplicates"),
            ({"ids": [0], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": [-3], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": [True], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": [1.5], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": ["abc"], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": list(range(1, MAX_BULK_FINDINGS + 2)), "updates": {"status": "triaged"}}, "at most"),
            ({"ids": [1], "updates": {}}, "at least one"),
            ({"ids": [1], "updates": {"status": "bogus"}}, "status must be"),
            ({"ids": [1], "updates": {"bogus": "x"}}, "unknown field"),
            ({"ids": [1], "updates": {"due_at": "tomorrow"}}, "due_at"),
            ({"ids": [1], "updates": "status=triaged"}, "JSON object"),
        ],
    )
    def test_parse_bulk_payload_rejections(self, payload, fragment):
        with pytest.raises(TriageValidationError) as excinfo:
            parse_bulk_triage_payload(payload)
        assert any(fragment in detail for detail in excinfo.value.details), excinfo.value.details

    def test_service_rejects_missing_findings(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        with app.app_context():
            finding = db.session.get(Finding, seed["finding_id"])
            with pytest.raises(TriageValidationError) as excinfo:
                apply_finding_bulk_triage(
                    [finding],
                    {"ids": [seed["finding_id"], 999999], "updates": {"status": "triaged"}},
                )
            assert any("not provided" in detail for detail in excinfo.value.details)
            assert db.session.get(Finding, seed["finding_id"]).status == "open"


class TestBulkTriageAPI:
    def _seed_many(self, app, analyst_user, count=3):
        return [
            _seed_finding(
                app,
                analyst_user,
                case_key=f"CASE-BULK-{index}",
                title=f"Bulk finding {index}",
                severity="high" if index == 1 else "medium",
            )
            for index in range(1, count + 1)
        ]

    def test_bulk_updates_all_findings_with_one_audit_each(self, app, analyst_client, analyst_user):
        seeds = self._seed_many(app, analyst_user)
        ids = [seed["finding_id"] for seed in seeds]
        due = _naive_now() + timedelta(days=4)
        due_text = _iso(due)
        response = analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={
                "ids": ids,
                "updates": {
                    "status": "in_progress",
                    "assignee": "alice@example.com",
                    "remediation": "Isolate host and rotate credentials.",
                    "note": "Bulk triaged from queue.",
                    "due_at": due_text,
                },
            },
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["requested"] == 3
        assert payload["updated"] == 3
        assert payload["unchanged"] == 0
        assert payload["updated_ids"] == ids
        assert payload["updated_fields"] == ["assignee", "due_at", "remediation", "status", "triage_note"]
        assert payload["links"]["findings"] == "/api/v1/findings"
        assert [item["id"] for item in payload["results"]] == ids
        for item, seed in zip(payload["results"], seeds):
            assert item["changed"] is True
            assert item["updated_fields"] == payload["updated_fields"]
            assert item["case_key"] == seed["case_key"]
            assert item["status"] == "in_progress"
            assert item["assignee"] == "alice@example.com"
            assert item["due_at"] == due_text
            assert item["sla"]["state"] in {"on_track", "due_soon", "overdue"}
            assert "raw" not in item

        with app.app_context():
            for seed in seeds:
                finding = db.session.get(Finding, seed["finding_id"])
                assert finding.status == "in_progress"
                assert finding.assignee == "alice@example.com"
                assert finding.remediation == "Isolate host and rotate credentials."
                assert finding.triage_note == "Bulk triaged from queue."
                assert finding.triaged_by == analyst_user
                assert finding.triaged_at == finding.updated_at
                assert finding.due_at == due.replace(tzinfo=None)
            audits = AuditLog.query.filter_by(action="finding.triage_updated").order_by(AuditLog.id.asc()).all()
            assert len(audits) == 3
            assert [audit.resource_id for audit in audits] == [str(item) for item in ids]
            for audit in audits:
                metadata = audit.metadata_json
                assert metadata["bulk"] is True
                assert metadata["bulk_size"] == 3
                assert metadata["bulk_requested_ids"] == ids
                assert metadata["updated_fields"] == payload["updated_fields"]
                assert metadata["due_at"] == payload["results"][0]["due_at"]
                assert metadata["sla_state"] == payload["results"][0]["sla"]["state"]
                assert metadata["changes"]["status"] == {"from": "open", "to": "in_progress"}
                assert metadata["changes"]["due_at"]["from"] is None
                assert metadata["changes"]["due_at"]["to"] == payload["results"][0]["due_at"]
                assert metadata["changes"]["remediation"]["to_set"] is True

        history = analyst_client.get(f"/api/v1/findings/{ids[0]}/history").get_json()
        assert history["count"] == 1
        assert history["items"][0]["metadata"]["bulk"] is True

    def test_bulk_is_idempotent_and_only_audits_changed_findings(self, app, analyst_client, analyst_user):
        seeds = self._seed_many(app, analyst_user)
        ids = [seed["finding_id"] for seed in seeds]
        # Pre-triage the first finding with the same values.
        analyst_client.patch(
            f"/api/v1/findings/{ids[0]}",
            json={"status": "triaged", "assignee": "alice"},
        )
        payload = {"ids": ids, "updates": {"status": "triaged", "assignee": "alice"}}
        first = analyst_client.post("/api/v1/findings/bulk-triage", json=payload)
        assert first.status_code == 200
        first_body = first.get_json()
        assert first_body["updated"] == 2
        assert first_body["unchanged"] == 1
        assert first_body["updated_ids"] == [ids[1], ids[2]]
        assert [item["changed"] for item in first_body["results"]] == [False, True, True]
        assert first_body["results"][0]["updated_fields"] == []

        with app.app_context():
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 3

        second = analyst_client.post("/api/v1/findings/bulk-triage", json=payload)
        assert second.status_code == 200
        second_body = second.get_json()
        assert second_body["updated"] == 0
        assert second_body["unchanged"] == 3
        assert second_body["updated_ids"] == []
        with app.app_context():
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 3

    def test_bulk_clears_due_date(self, app, analyst_client, analyst_user):
        seeds = self._seed_many(app, analyst_user, count=2)
        ids = [seed["finding_id"] for seed in seeds]
        due = _naive_now() - timedelta(days=1)
        analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": ids, "updates": {"due_at": _iso(due)}},
        )
        response = analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": ids, "updates": {"due_at": ""}},
        )
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["updated"] == 2
        assert all(item["due_at"] is None and item["sla"]["state"] == "none" for item in payload["results"])
        with app.app_context():
            for finding_id in ids:
                assert db.session.get(Finding, finding_id).due_at is None

    def test_bulk_numeric_string_ids_are_accepted(self, app, analyst_client, analyst_user):
        seeds = self._seed_many(app, analyst_user, count=2)
        ids = [str(seed["finding_id"]) for seed in seeds]
        response = analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": ids, "updates": {"status": "accepted"}},
        )
        assert response.status_code == 200
        assert response.get_json()["updated"] == 2

    @pytest.mark.parametrize(
        "payload,fragment",
        [
            ({}, "ids is required"),
            ({"ids": [], "updates": {"status": "triaged"}}, "at least one"),
            ({"ids": "1", "updates": {"status": "triaged"}}, "array"),
            ({"ids": [1, 1], "updates": {"status": "triaged"}}, "duplicates"),
            ({"ids": [0], "updates": {"status": "triaged"}}, "positive integer"),
            ({"ids": [1], "updates": {"status": "bogus"}}, "status must be"),
            ({"ids": [1], "updates": {}}, "at least one"),
            ({"ids": [1], "updates": {"due_at": "tomorrow"}}, "due_at"),
            ({"ids": [1], "updates": {"status": "triaged"}, "extra": 1}, "unknown field"),
            ({"ids": list(range(1, MAX_BULK_FINDINGS + 2)), "updates": {"status": "triaged"}}, "at most"),
        ],
    )
    def test_invalid_bulk_requests_change_nothing(self, app, analyst_client, analyst_user, payload, fragment):
        seed = _seed_finding(app, analyst_user)
        response = analyst_client.post("/api/v1/findings/bulk-triage", json=payload)
        assert response.status_code == 400, payload
        body = response.get_json()
        assert body["error"] == "invalid_bulk_triage"
        assert any(fragment in detail for detail in body["details"]), body["details"]
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).status == "open"
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 0

    def test_non_object_body_is_rejected(self, analyst_client):
        response = analyst_client.post("/api/v1/findings/bulk-triage", json=["bad"])
        assert response.status_code == 400
        assert response.get_json()["error"] == "invalid_bulk_triage"
        missing_body = analyst_client.post("/api/v1/findings/bulk-triage")
        assert missing_body.status_code == 400

    def test_bulk_requires_login(self, client, app, analyst_user):
        seed = _seed_finding(app, analyst_user)
        response = client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": [seed["finding_id"]], "updates": {"status": "triaged"}},
        )
        assert response.status_code in {302, 401}

    def test_viewer_cannot_bulk_triage(self, app, client, analyst_user):
        _create_user(app, "bulk_viewer", roles=["viewer"])
        seed = _seed_finding(app, "bulk_viewer", case_key="CASE-BULK-VIEWER")
        _login(client, "bulk_viewer")
        response = client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": [seed["finding_id"]], "updates": {"status": "triaged"}},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).status == "open"

    def test_cross_tenant_id_blocks_whole_batch(self, app, analyst_client, analyst_user):
        own = _seed_finding(app, analyst_user, case_key="CASE-BULK-OWN")
        foreign = _seed_finding(
            app,
            analyst_user,
            case_key="CASE-BULK-FOREIGN",
            tenant_id="foreign_tenant_xyz",
        )
        response = analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={
                "ids": [own["finding_id"], foreign["finding_id"]],
                "updates": {"status": "triaged"},
            },
        )
        assert response.status_code == 403
        body = response.get_json()
        assert body["error"] == "forbidden"
        assert body["forbidden_ids"] == [foreign["finding_id"]]
        with app.app_context():
            assert db.session.get(Finding, own["finding_id"]).status == "open"
            assert db.session.get(Finding, foreign["finding_id"]).status == "open"
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 0

    def test_missing_id_blocks_whole_batch(self, app, analyst_client, analyst_user):
        own = _seed_finding(app, analyst_user, case_key="CASE-BULK-MISSING")
        response = analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": [own["finding_id"], 999999], "updates": {"status": "triaged"}},
        )
        assert response.status_code == 404
        body = response.get_json()
        assert body["error"] == "not_found"
        assert body["missing_ids"] == [999999]
        with app.app_context():
            assert db.session.get(Finding, own["finding_id"]).status == "open"
            assert AuditLog.query.filter_by(action="finding.triage_updated").count() == 0

    def test_other_analyst_cannot_bulk_triage_someone_elses_finding(self, app, client, analyst_user):
        seed = _seed_finding(app, analyst_user, case_key="CASE-BULK-OTHER")
        _create_user(app, "bulk_other", roles=["editor"])
        _login(client, "bulk_other")
        response = client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": [seed["finding_id"]], "updates": {"status": "triaged"}},
        )
        assert response.status_code == 403
        assert response.get_json()["forbidden_ids"] == [seed["finding_id"]]
        with app.app_context():
            assert db.session.get(Finding, seed["finding_id"]).status == "open"

    def test_admin_can_bulk_triage_any_finding_in_tenant(self, app, admin_client, analyst_user):
        seeds = self._seed_many(app, analyst_user, count=2)
        ids = [seed["finding_id"] for seed in seeds]
        response = admin_client.post(
            "/api/v1/findings/bulk-triage",
            json={"ids": ids, "updates": {"status": "accepted", "assignee": "admin_test"}},
        )
        assert response.status_code == 200
        assert response.get_json()["updated"] == 2
        with app.app_context():
            for finding_id in ids:
                finding = db.session.get(Finding, finding_id)
                assert finding.status == "accepted"
                assert finding.assignee == "admin_test"

    def test_bulk_update_is_visible_in_case_detail_and_timeline(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        due = _naive_now() + timedelta(days=3)
        analyst_client.post(
            "/api/v1/findings/bulk-triage",
            json={
                "ids": [seed["finding_id"]],
                "updates": {"status": "in_progress", "assignee": "bob", "due_at": _iso(due)},
            },
        )
        detail = analyst_client.get(f"/api/v1/cases/{seed['case_id']}").get_json()
        finding = detail["findings"][0]
        assert finding["status"] == "in_progress"
        assert finding["assignee"] == "bob"
        assert finding["due_at"] is not None
        assert finding["sla"]["state"] in {"on_track", "due_soon", "overdue"}
        assert detail["finding_triage"]["sla"]["with_due"] == 1
        timeline = analyst_client.get(f"/api/v1/cases/{seed['case_id']}/timeline?kind=finding").get_json()
        row = next(item for item in timeline["items"] if item["kind"] == "finding")
        assert row["details"]["due_at"] == finding["due_at"]
        assert row["details"]["sla_state"] == finding["sla"]["state"]


class TestSlaInExport:
    def test_export_and_evidence_include_due_date_and_sla(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        due = _naive_now() - timedelta(days=1)
        response = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}",
            json={"due_at": _iso(due), "assignee": "alice"},
        )
        assert response.get_json()["sla"]["state"] == "overdue"

        bundle_response = analyst_client.get(
            f"/api/v1/cases/{seed['case_id']}/export/security-findings"
        )
        assert bundle_response.status_code == 200
        bundle = json.loads(bundle_response.get_data(as_text=True))
        assert_valid_security_findings_bundle(bundle)
        record = bundle["findings"][0]
        assert record["attributes"]["due_at"] == response.get_json()["due_at"]
        assert record["attributes"]["sla_state"] == "overdue"
        assert record["updated_at"]
        detection = next(
            item
            for item in bundle["evidence"]
            if item.get("finding_id") == record["id"] and item["kind"] == "match"
        )
        content = json.loads(detection["content"])
        assert content["finding"]["due_at"] == response.get_json()["due_at"]
        assert content["finding"]["sla"]["state"] == "overdue"

    def test_due_date_only_counts_as_triage_activity(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        due = _naive_now() + timedelta(days=2)
        response = analyst_client.patch(
            f"/api/v1/findings/{seed['finding_id']}", json={"due_at": _iso(due)}
        )
        assert response.get_json()["status"] == "open"
        assert response.get_json()["changed"] is True
        bundle = json.loads(
            analyst_client.get(
                f"/api/v1/cases/{seed['case_id']}/export/security-findings"
            ).get_data(as_text=True)
        )
        assert_valid_security_findings_bundle(bundle)
        assert bundle["findings"][0]["status"] == "open"
        assert "updated_at" in bundle["findings"][0]
        assert bundle["findings"][0]["attributes"]["due_at"] == response.get_json()["due_at"]

    def test_untriaged_finding_without_due_date_has_no_sla_attributes(self, app, analyst_client, analyst_user):
        seed = _seed_finding(app, analyst_user)
        bundle = json.loads(
            analyst_client.get(
                f"/api/v1/cases/{seed['case_id']}/export/security-findings"
            ).get_data(as_text=True)
        )
        assert_valid_security_findings_bundle(bundle)
        record = bundle["findings"][0]
        assert "due_at" not in record["attributes"]
        assert "sla_state" not in record["attributes"]
        assert "updated_at" not in record

    def test_sla_states_are_declared(self):
        assert SLA_STATES == ("none", "on_track", "due_soon", "overdue", "closed")
