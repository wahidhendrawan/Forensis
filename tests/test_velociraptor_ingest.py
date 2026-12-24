"""Velociraptor VQL ingestion: parser limits, service, HTTP API and CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from flask_bcrypt import Bcrypt
from sqlalchemy import create_engine

from forensis.models import AnalysisJob, Artifact, AuditLog, Case, Finding, TimelineEvent, User, db
from forensis.services.case_investigation_service import build_security_findings_bundle
from forensis.services.velociraptor_ingest import (
    MAX_FINDINGS,
    MAX_INPUT_BYTES,
    MAX_ROWS,
    MAX_ROW_TIMELINE_EVENTS,
    VqlIngestError,
    detect_row,
    ingest_velociraptor_results,
    parse_velociraptor_results,
)
from tests.test_case_investigation import assert_valid_security_findings_bundle

REPO_ROOT = Path(__file__).resolve().parents[1]
CLI_SCRIPT = REPO_ROOT / "scripts" / "ingest_velociraptor.py"

ROWS = [
    {
        "Hostname": "WS-042",
        "Pid": 4242,
        "Name": "explorer.exe",
        "CommandLine": r"C:\Windows\explorer.exe",
    },
    {
        "Hostname": "WS-042",
        "Pid": 5000,
        "Name": "powershell.exe",
        "CommandLine": "powershell.exe -enc SQBFAFgA",
        "Severity": "High",
    },
    {
        "Hostname": "WS-042",
        "Pid": 6000,
        "Name": "mimikatz.exe",
        "CommandLine": "mimikatz.exe sekurlsa::logonpasswords",
        "Description": "Credential dumping tool",
    },
]


def _login(client, username, password="password123"):
    response = client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=True,
    )
    assert response.status_code == 200


def _create_user(app, username, *, roles, tenant_id="default"):
    with app.app_context():
        bcrypt = Bcrypt(app)
        user = User(
            username=username,
            password_hash=bcrypt.generate_password_hash("password123").decode("utf-8"),
            role="admin" if "admin" in roles else "analyst",
            roles=list(roles),
            tenant_id=tenant_id,
            mfa_enabled=False,
        )
        db.session.add(user)
        db.session.commit()
        return user.id


def _create_case(app, username, *, case_key="CASE-VR-EXISTING", tenant_id=None):
    with app.app_context():
        user = User.query.filter_by(username=username).one()
        case = Case(
            case_key=case_key,
            tenant_id=tenant_id or user.tenant_id,
            title="Existing case",
            owner_user_id=None if tenant_id else user.id,
        )
        db.session.add(case)
        db.session.commit()
        return case.id


# ---------------------------------------------------------------------------
# Parsing and limits
# ---------------------------------------------------------------------------


class TestVqlParser:
    def test_json_row_array(self):
        parsed = parse_velociraptor_results(json.dumps(ROWS))
        assert parsed["metadata"]["format"] == "json"
        assert parsed["metadata"]["artifact"] == "VQL"
        assert parsed["metadata"]["rows"] == 3
        assert [row["Pid"] for row in parsed["rows"]] == [4242, 5000, 6000]
        assert parsed["metadata"]["sha256"] == hashlib.sha256(json.dumps(ROWS).encode()).hexdigest()

    def test_json_envelope_metadata(self):
        document = {
            "artifact": "Windows.System.Processes",
            "client": {"hostname": "WS-042", "client_id": "C.abc123"},
            "rows": ROWS,
            "generated_at": "2026-12-24T10:00:00Z",
        }
        parsed = parse_velociraptor_results(json.dumps(document))
        assert parsed["metadata"]["artifact"] == "Windows.System.Processes"
        assert parsed["metadata"]["client"] == "WS-042"
        assert len(parsed["rows"]) == 3

    def test_json_columnar_rows(self):
        document = {"columns": ["Pid", "Name"], "rows": [[1, "a"], [2, "b"]]}
        parsed = parse_velociraptor_results(json.dumps(document))
        assert parsed["rows"] == [{"Pid": 1, "Name": "a"}, {"Pid": 2, "Name": "b"}]

    def test_json_single_row_object(self):
        parsed = parse_velociraptor_results(json.dumps({"Hostname": "WS-1", "Pid": 7}))
        assert parsed["rows"] == [{"Hostname": "WS-1", "Pid": 7}]

    def test_json_multi_artifact_envelope(self):
        document = {
            "artifacts": [
                {"name": "Windows.System.Processes", "rows": [{"Pid": 1}]},
                {"artifact": "Windows.Network.Connections", "items": [{"Pid": 2}]},
            ]
        }
        parsed = parse_velociraptor_results(json.dumps(document))
        assert [row["_vql_artifact"] for row in parsed["rows"]] == [
            "Windows.System.Processes",
            "Windows.Network.Connections",
        ]
        assert parsed["metadata"]["artifacts"] == [
            "Windows.System.Processes",
            "Windows.Network.Connections",
        ]
        assert "Windows.System.Processes" in parsed["metadata"]["artifact"]

    def test_explicit_options_override_envelope(self):
        document = {"artifact": "Envelope.Name", "client": "ENV-HOST", "rows": [{"Pid": 1}]}
        parsed = parse_velociraptor_results(
            json.dumps(document), artifact="CLI.Name", client="CLI-HOST"
        )
        assert parsed["metadata"]["artifact"] == "CLI.Name"
        assert parsed["metadata"]["client"] == "CLI-HOST"

    def test_jsonl_format(self):
        text = "\n".join(json.dumps(row) for row in ROWS) + "\n\n"
        parsed = parse_velociraptor_results(text, format="jsonl")
        assert parsed["metadata"]["format"] == "jsonl"
        assert len(parsed["rows"]) == 3

    def test_jsonl_autodetect(self):
        text = '{"Pid": 1}\n{"Pid": 2}\n'
        assert parse_velociraptor_results(text)["metadata"]["format"] == "jsonl"
        parsed = parse_velociraptor_results(text, filename="results.ndjson")
        assert parsed["metadata"]["format"] == "jsonl"

    def test_csv_format_and_autodetect(self):
        text = "Pid,Name,Severity\n1,cmd.exe,High\n2,explorer.exe,Low\n"
        parsed = parse_velociraptor_results(text, format="csv")
        assert parsed["metadata"]["format"] == "csv"
        assert parsed["rows"][0] == {"Pid": "1", "Name": "cmd.exe", "Severity": "High"}
        by_name = parse_velociraptor_results(text, filename="processes.csv")
        assert by_name["metadata"]["format"] == "csv"
        by_content_type = parse_velociraptor_results(text, content_type="text/csv; charset=utf-8")
        assert by_content_type["metadata"]["format"] == "csv"

    def test_csv_short_rows_are_padded(self):
        text = "A,B,C\n1,2\n3,4,5\n"
        parsed = parse_velociraptor_results(text, format="csv")
        assert parsed["rows"] == [
            {"A": "1", "B": "2", "C": ""},
            {"A": "3", "B": "4", "C": "5"},
        ]

    def test_unicode_bom_and_bytes_input(self):
        text = "\ufeff" + json.dumps([{"Name": "café"}])
        parsed = parse_velociraptor_results(text)
        assert parsed["rows"] == [{"Name": "café"}]
        parsed_bytes = parse_velociraptor_results(json.dumps([{"Name": "café"}]).encode("utf-8-sig"))
        assert parsed_bytes["rows"] == [{"Name": "café"}]

    def test_long_field_values_are_truncated(self):
        parsed = parse_velociraptor_results(json.dumps([{"Big": "A" * 5000}]))
        value = parsed["rows"][0]["Big"]
        assert len(value) <= 1024
        assert value.endswith("...")
        assert parsed["metadata"]["truncated_fields"] == 1

    def test_empty_rows_are_skipped(self):
        parsed = parse_velociraptor_results(json.dumps([{"A": 1}, {}, {"A": 2}]))
        assert len(parsed["rows"]) == 2
        assert parsed["metadata"]["skipped_rows"] == 1

    @pytest.mark.parametrize(
        "raw,kwargs,code,status",
        [
            ("", {}, "empty_vql_payload", 400),
            ("   \n", {}, "empty_vql_payload", 400),
            ("{not json", {}, "invalid_vql_payload", 400),
            ("[1, 2, 3]", {}, "invalid_vql_payload", 400),
            ('{"rows": "nope"}', {}, "invalid_vql_payload", 400),
            ('{"columns": ["a"], "rows": [[1, 2]]}', {}, "invalid_vql_payload", 400),
            ('{"rows": [[1, 2]]}', {}, "invalid_vql_payload", 400),
            ('{"artifact": "X", "client": "Y"}', {}, "invalid_vql_payload", 400),
            ("Pid,Name\n1,a\n", {"format": "yaml"}, "invalid_vql_payload", 400),
            ("A,A\n1,2\n", {"format": "csv"}, "invalid_vql_payload", 400),
            ("A,\n1,2\n", {"format": "csv"}, "invalid_vql_payload", 400),
            ("", {"format": "csv"}, "empty_vql_payload", 400),
            ('{"Pid": 1}\nnot-json\n', {"format": "jsonl"}, "invalid_vql_payload", 400),
            ('[1]\n', {"format": "jsonl"}, "invalid_vql_payload", 400),
            (b"\xff\xfe\x00", {}, "invalid_vql_payload", 400),
        ],
    )
    def test_invalid_payloads(self, raw, kwargs, code, status):
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(raw, **kwargs)
        assert excinfo.value.code == code
        assert excinfo.value.status_code == status

    def test_too_many_rows(self):
        raw = json.dumps([{"i": index} for index in range(MAX_ROWS + 1)])
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(raw)
        assert excinfo.value.code == "too_many_rows"
        assert excinfo.value.status_code == 413

    def test_jsonl_too_many_rows(self):
        raw = "\n".join('{"i": 1}' for _ in range(MAX_ROWS + 1))
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(raw, format="jsonl")
        assert excinfo.value.code == "too_many_rows"

    def test_csv_too_many_rows(self):
        raw = "A\n" + "\n".join(str(index) for index in range(MAX_ROWS + 1))
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(raw, format="csv")
        assert excinfo.value.code == "too_many_rows"

    def test_too_many_columns(self):
        wide = {"c%03d" % index: index for index in range(201)}
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(json.dumps([wide]))
        assert excinfo.value.code == "too_many_columns"
        assert excinfo.value.status_code == 413
        csv_raw = ",".join("c%d" % index for index in range(201)) + "\n" + ",".join("1" for _ in range(201))
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(csv_raw, format="csv")
        assert excinfo.value.code == "too_many_columns"

    def test_input_byte_limit(self):
        raw = "A" * (MAX_INPUT_BYTES + 1)
        with pytest.raises(VqlIngestError) as excinfo:
            parse_velociraptor_results(raw)
        assert excinfo.value.code == "payload_too_large"
        assert excinfo.value.status_code == 413


class TestDetection:
    def test_clean_row_has_no_detection(self):
        assert detect_row({"Name": "explorer.exe", "Pid": 1}, artifact_name="proc", row_index=1) is None

    def test_explicit_high_severity_creates_finding(self):
        candidate = detect_row(
            {"Name": "powershell.exe", "CommandLine": "powershell.exe -enc AAAA", "Severity": "High"},
            artifact_name="Windows.System.Processes",
            row_index=2,
        )
        assert candidate is not None
        assert candidate["severity"] == "high"
        assert candidate["category"] == "execution"
        assert candidate["title"] == "powershell.exe"
        assert candidate["event_ref"] == "row:2"
        assert candidate["raw"]["row_index"] == 2
        assert candidate["raw"]["explicit_severity"] == "high"

    def test_keyword_detection_without_severity(self):
        candidate = detect_row(
            {"Name": "mimikatz.exe", "CommandLine": "mimikatz.exe sekurlsa::logonpasswords"},
            artifact_name="Windows.System.Processes",
            row_index=3,
        )
        assert candidate is not None
        assert candidate["severity"] == "critical"
        assert candidate["category"] == "malware"
        assert candidate["indicator"].startswith("velociraptor:")
        assert candidate["raw"]["matched_rules"]

    def test_explicit_flag_creates_high_finding(self):
        candidate = detect_row(
            {"Hostname": "WS-1", "suspicious": True},
            artifact_name="Custom.Artifact",
            row_index=1,
        )
        assert candidate is not None
        assert candidate["severity"] == "high"
        assert candidate["category"] == "alert"
        assert "Custom.Artifact" in candidate["title"]

    def test_low_severity_without_other_signal_is_not_a_finding(self):
        assert detect_row({"Severity": "low", "Name": "file.txt"}, artifact_name="files", row_index=1) is None

    def test_medium_explicit_severity_is_a_finding(self):
        candidate = detect_row({"Name": "odd.exe", "Severity": "medium"}, artifact_name="proc", row_index=1)
        assert candidate is not None
        assert candidate["severity"] == "medium"

    def test_keyword_escalates_explicit_low_severity(self):
        candidate = detect_row(
            {"CommandLine": "vssadmin delete shadows /all /quiet", "Severity": "low"},
            artifact_name="proc",
            row_index=1,
        )
        assert candidate is not None
        assert candidate["severity"] == "critical"

    def test_row_index_and_bounded_raw(self):
        candidate = detect_row(
            {"Name": "x", "CommandLine": "mimikatz", "Blob": "B" * 900},
            artifact_name="proc",
            row_index=4,
        )
        assert candidate is not None
        assert candidate["raw"]["row_index"] == 4
        assert len(json.dumps(candidate["raw"]["row"])) <= 5000


# ---------------------------------------------------------------------------
# Ingestion service
# ---------------------------------------------------------------------------


class TestIngestService:
    def test_ingest_json_creates_case_artifact_job_findings_and_timeline(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            content = json.dumps(ROWS)
            result = ingest_velociraptor_results(
                content,
                artifact_name="Windows.System.Processes",
                client="WS-042",
                actor=user,
                upload_dir=temp_upload_dir,
            )
            assert result["case"]["created"] is True
            assert result["case"]["case_key"].startswith("VR-")
            assert result["case"]["severity"] == "critical"
            assert result["rows"] == 3
            assert result["findings"] == 2
            assert result["by_severity"] == {"info": 0, "low": 0, "medium": 0, "high": 1, "critical": 1}
            assert result["timeline_events"] == 1 + 3
            assert result["input_sha256"] == hashlib.sha256(content.encode()).hexdigest()
            assert result["artifact"]["sha256"] == result["input_sha256"]
            assert result["artifact"]["artifact_type"] == "velociraptor_vql"

            case = db.session.get(Case, result["case"]["id"])
            assert case.owner_user_id == user.id
            metadata = case.get_metadata()
            assert metadata["source"] == "velociraptor_ingest"
            assert metadata["last_velociraptor_ingest"]["artifact"] == "Windows.System.Processes"
            assert metadata["last_velociraptor_ingest"]["findings"] == 2

            artifact = db.session.get(Artifact, result["artifact"]["id"])
            assert artifact.case_id == case.id
            assert artifact.storage_backend == "local"
            assert os.path.isfile(artifact.storage_path)
            assert artifact.storage_path.startswith(temp_upload_dir)
            with open(artifact.storage_path, "rb") as handle:
                stored = handle.read()
            assert stored == content.encode("utf-8")
            assert hashlib.sha256(stored).hexdigest() == artifact.sha256
            assert artifact.get_metadata()["artifact"] == "Windows.System.Processes"
            assert artifact.get_metadata()["client"] == "WS-042"

            job = db.session.get(AnalysisJob, result["job"]["id"])
            assert job.job_type == "velociraptor"
            assert job.state == "succeeded"
            assert job.stage == "complete"
            assert job.progress == 100
            assert job.case_id == case.id
            assert job.artifact_id == artifact.id
            assert job.get_result_summary()["findings"] == 2

            findings = Finding.query.filter_by(case_id=case.id).order_by(Finding.id.asc()).all()
            assert len(findings) == 2
            assert [finding.status for finding in findings] == ["open", "open"]
            assert {finding.severity for finding in findings} == {"high", "critical"}
            assert {finding.source_type for finding in findings} == {"velociraptor"}
            assert all(finding.analysis_job_id == job.id for finding in findings)
            raw = findings[0].get_raw()
            assert raw["source"] == "velociraptor_vql"
            assert raw["row"]["Hostname"] == "WS-042"
            assert raw["artifact_sha256"] == result["input_sha256"]

            timeline_rows = TimelineEvent.query.filter_by(case_id=case.id).all()
            assert len(timeline_rows) == 4
            assert sum(1 for row in timeline_rows if row.event_type == "velociraptor.ingest") == 1
            assert sum(1 for row in timeline_rows if row.event_type == "velociraptor.vql.row") == 3
            summary_event = next(row for row in timeline_rows if row.event_type == "velociraptor.ingest")
            assert "Windows.System.Processes" in summary_event.title
            assert summary_event.get_details()["findings"] == 2

            audit = AuditLog.query.filter_by(action="velociraptor.ingest").one()
            assert audit.status == "succeeded"
            assert audit.actor_sub == analyst_user
            assert audit.resource_type == "case"
            assert audit.resource_id == case.case_key
            assert audit.metadata_json["rows"] == 3
            assert audit.metadata_json["findings"] == 2
            assert audit.metadata_json["artifact_sha256"] == result["input_sha256"]

            bundle = build_security_findings_bundle(case, generated_by=analyst_user)
            assert_valid_security_findings_bundle(bundle)
            assert bundle["summary"]["total"] == 2
            assert bundle["attributes"]["counts"]["artifacts"] == 1

    def test_attach_to_existing_case(self, app, client, analyst_user, temp_upload_dir):
        case_id = _create_case(app, analyst_user)
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            result = ingest_velociraptor_results(
                json.dumps(ROWS),
                case_id=case_id,
                artifact_name="Windows.System.Processes",
                actor=user,
                upload_dir=temp_upload_dir,
            )
            assert result["case"]["created"] is False
            assert result["case"]["id"] == case_id
            assert Case.query.count() == 1
            case = db.session.get(Case, case_id)
            assert case.title == "Existing case"
            assert case.get_metadata()["last_velociraptor_ingest"]["findings"] == 2
            assert Finding.query.filter_by(case_id=case_id).count() == 2

    def test_clean_rows_create_no_findings(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            result = ingest_velociraptor_results(
                json.dumps([{"Hostname": "WS-1", "Name": "explorer.exe"}]),
                actor=user,
                upload_dir=temp_upload_dir,
            )
            assert result["findings"] == 0
            assert result["case"]["severity"] == "low"
            assert result["timeline_events"] == 2
            assert Finding.query.count() == 0
            job = db.session.get(AnalysisJob, result["job"]["id"])
            assert job.get_result_summary()["findings"] == 0

    def test_jsonl_and_csv_ingestion(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            jsonl = "\n".join(
                [
                    json.dumps({"Name": "powershell.exe", "CommandLine": "powershell.exe -enc AAAA", "Severity": "high"}),
                    json.dumps({"Name": "explorer.exe"}),
                ]
            )
            first = ingest_velociraptor_results(
                jsonl, format="jsonl", artifact_name="Proc", actor=user, upload_dir=temp_upload_dir
            )
            assert first["format"] == "jsonl"
            assert first["findings"] == 1
            assert first["case"]["case_key"].startswith("VR-")
            artifact = db.session.get(Artifact, first["artifact"]["id"])
            assert artifact.filename.endswith(".ndjson")

            csv_content = "Name,CommandLine,Severity\nexplorer.exe,explorer.exe,Low\ncmd.exe,cmd.exe /c whoami,High\n"
            second = ingest_velociraptor_results(
                csv_content, format="csv", artifact_name="ProcCSV", actor=user, upload_dir=temp_upload_dir
            )
            assert second["format"] == "csv"
            assert second["rows"] == 2
            assert second["findings"] == 1
            csv_artifact = db.session.get(Artifact, second["artifact"]["id"])
            assert csv_artifact.filename.endswith(".csv")

    def test_finding_cap_marks_truncated(self, app, client, analyst_user, temp_upload_dir):
        rows = [{"Name": f"proc-{index}", "Severity": "high"} for index in range(MAX_FINDINGS + 5)]
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            result = ingest_velociraptor_results(
                json.dumps(rows), actor=user, upload_dir=temp_upload_dir
            )
            assert result["findings"] == MAX_FINDINGS
            assert result["detections_truncated"] is True
            assert Finding.query.count() == MAX_FINDINGS

    def test_row_timeline_cap(self, app, client, analyst_user, temp_upload_dir):
        rows = [{"Name": f"file-{index}"} for index in range(MAX_ROW_TIMELINE_EVENTS + 7)]
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            result = ingest_velociraptor_results(
                json.dumps(rows), actor=user, upload_dir=temp_upload_dir
            )
            assert result["rows"] == MAX_ROW_TIMELINE_EVENTS + 7
            assert result["timeline_events"] == 1 + MAX_ROW_TIMELINE_EVENTS
            assert result["findings"] == 0
            assert TimelineEvent.query.filter_by(event_type="velociraptor.vql.row").count() == MAX_ROW_TIMELINE_EVENTS

    def test_case_not_found_and_tenant_mismatch(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            with pytest.raises(VqlIngestError) as excinfo:
                ingest_velociraptor_results(json.dumps(ROWS), case_id=999999, actor=user, upload_dir=temp_upload_dir)
            assert excinfo.value.status_code == 404
            assert excinfo.value.code == "case_not_found"

        foreign_id = _create_case(app, analyst_user, case_key="CASE-VR-FOREIGN", tenant_id="foreign_tenant")
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            with pytest.raises(VqlIngestError) as excinfo:
                ingest_velociraptor_results(
                    json.dumps(ROWS), case_id=foreign_id, tenant_id="default", actor=user, upload_dir=temp_upload_dir
                )
            assert excinfo.value.status_code == 403
            assert excinfo.value.code == "forbidden"
            assert Finding.query.count() == 0

    def test_failed_ingest_leaves_no_partial_artifact_file(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            user = User.query.filter_by(username=analyst_user).one()
            with pytest.raises(VqlIngestError):
                ingest_velociraptor_results("not json", actor=user, upload_dir=temp_upload_dir)
            assert os.listdir(temp_upload_dir) == []
            assert Case.query.count() == 0
            assert Artifact.query.count() == 0


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------


class TestVqlAPI:
    def test_api_ingest_json_content(self, app, analyst_client, analyst_user, temp_upload_dir):
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={
                "content": json.dumps(ROWS),
                "artifact": "Windows.System.Processes",
                "client": "WS-042",
                "format": "json",
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 3
        assert payload["findings"] == 2
        assert payload["case"]["created"] is True
        assert payload["case_key"].startswith("VR-")
        assert payload["links"]["case"].endswith(f"/api/v1/cases/{payload['case']['id']}")
        assert payload["links"]["export_security_findings"].endswith("/export/security-findings")

        case_id = payload["case"]["id"]
        findings = analyst_client.get(f"/api/v1/findings?case_id={case_id}").get_json()
        assert findings["total"] == 2
        assert findings["items"][0]["source_type"] == "velociraptor"
        detail = analyst_client.get(f"/api/v1/cases/{case_id}").get_json()
        assert detail["finding_triage"]["total"] == 2
        assert detail["counts"]["artifacts"] == 1
        assert detail["counts"]["jobs"] == 1
        evidence = analyst_client.get(f"/api/v1/cases/{case_id}/evidence").get_json()
        assert evidence["summary"]["artifacts"] == 1
        assert evidence["summary"]["verified"] == 1
        timeline = analyst_client.get(f"/api/v1/cases/{case_id}/timeline").get_json()
        event_types = {item["event_type"] for item in timeline["items"]}
        assert "velociraptor.ingest" in event_types
        assert "velociraptor.vql.row" in event_types
        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.ingest").one()
            assert audit.metadata_json["ingest_source"] == "api"
            assert audit.actor_sub == analyst_user

    def test_api_ingest_raw_envelope_json(self, app, analyst_client, analyst_user, temp_upload_dir):
        document = {
            "artifact": "Windows.System.Processes",
            "client": {"hostname": "WS-042"},
            "rows": ROWS,
        }
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            data=json.dumps(document),
            content_type="application/json",
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["artifact_name"] == "Windows.System.Processes"
        assert payload["client"] == "WS-042"
        assert payload["findings"] == 2

    def test_api_content_wrapper_autodetects_jsonl_and_csv(self, analyst_client, temp_upload_dir):
        jsonl = json.dumps({"Name": "mimikatz.exe", "CommandLine": "mimikatz sekurlsa"}) + "\n" + json.dumps({"Name": "explorer.exe"}) + "\n"
        first = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": jsonl, "artifact": "Proc"}
        )
        assert first.status_code == 201, first.get_data(as_text=True)
        assert first.get_json()["format"] == "jsonl"
        assert first.get_json()["findings"] == 1

        csv_content = "Name,CommandLine,Severity\nexplorer.exe,explorer.exe,Low\ncmd.exe,cmd.exe /c whoami,High\n"
        second = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": csv_content, "artifact": "ProcCSV"}
        )
        assert second.status_code == 201, second.get_data(as_text=True)
        assert second.get_json()["format"] == "csv"
        assert second.get_json()["findings"] == 1

    def test_api_raw_row_array_with_query_options(self, app, analyst_client, analyst_user, temp_upload_dir):
        case_id = _create_case(app, analyst_user, case_key="CASE-VR-QUERY")
        response = analyst_client.post(
            f"/api/v1/integrations/velociraptor/ingest?case_id={case_id}&artifact=Query.Artifact&client=WS-9",
            data=json.dumps([{"Name": "explorer.exe"}, {"Name": "mimikatz.exe", "CommandLine": "mimikatz"}]),
            content_type="application/json",
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["case"]["id"] == case_id
        assert payload["artifact_name"] == "Query.Artifact"
        assert payload["client"] == "WS-9"
        assert payload["rows"] == 2
        assert payload["findings"] == 1

    def test_api_raw_vql_row_with_content_column(self, analyst_client, temp_upload_dir):
        row = {"Pid": 7, "content": "mimikatz sekurlsa::logonpasswords", "Hostname": "WS-1"}
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            data=json.dumps(row),
            content_type="application/json",
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 1
        assert payload["findings"] == 1
        assert payload["by_severity"]["critical"] == 1

    def test_api_ingest_multipart_file_into_existing_case(self, app, analyst_client, analyst_user, temp_upload_dir):
        case_id = _create_case(app, analyst_user, case_key="CASE-VR-ATTACH")
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            data={
                "case_id": str(case_id),
                "artifact": "Windows.System.Processes",
                "client": "WS-042",
                "file": (io.BytesIO(json.dumps(ROWS).encode("utf-8")), "processes.json"),
            },
            content_type="multipart/form-data",
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["case"]["created"] is False
        assert payload["case"]["id"] == case_id
        with app.app_context():
            artifact = db.session.get(Artifact, payload["artifact"]["id"])
            assert artifact.filename == "processes.json"
            assert artifact.get_metadata()["original_filename"] == "processes.json"
            assert Case.query.count() == 1

    def test_api_ingest_jsonl_and_csv(self, analyst_client, temp_upload_dir):
        jsonl = json.dumps({"Name": "powershell.exe", "CommandLine": "powershell.exe -enc AAAA", "Severity": "high"}) + "\n"
        first = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": jsonl, "format": "jsonl", "artifact": "Proc"},
        )
        assert first.status_code == 201, first.get_data(as_text=True)
        assert first.get_json()["findings"] == 1

        csv_content = "Name,Severity\nexplorer.exe,Low\ncmd.exe,High\n"
        second = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": csv_content, "format": "csv", "artifact": "ProcCSV"},
        )
        assert second.status_code == 201, second.get_data(as_text=True)
        assert second.get_json()["findings"] == 1
        assert second.get_json()["rows"] == 2

    def test_api_ingest_requires_auth_and_editor_role(self, app, client, analyst_user, temp_upload_dir):
        unauthenticated = client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": json.dumps(ROWS)}
        )
        assert unauthenticated.status_code in {302, 401}

        _create_user(app, "viewer_vr", roles=["viewer"])
        _login(client, "viewer_vr")
        denied = client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": json.dumps(ROWS)}
        )
        assert denied.status_code == 403
        assert denied.get_json() == {"error": "forbidden"}

    def test_api_ingest_validation_errors(self, analyst_client, temp_upload_dir):
        malformed = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": "{not json"}
        )
        assert malformed.status_code == 400
        body = malformed.get_json()
        assert body["error"] == "invalid_vql_payload"
        assert body["details"]
        assert "{not json" not in malformed.get_data(as_text=True)

        empty = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest", json={"content": ""}
        )
        assert empty.status_code == 400
        assert empty.get_json()["error"] == "empty_vql_payload"

        bad_case = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": json.dumps(ROWS), "case_id": "abc"},
        )
        assert bad_case.status_code == 400
        assert bad_case.get_json()["error"] == "invalid_vql_payload"

        missing_case = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": json.dumps(ROWS), "case_id": 999999},
        )
        assert missing_case.status_code == 404

    def test_api_ingest_cross_tenant_case_denied(self, app, analyst_client, analyst_user, temp_upload_dir):
        foreign_id = _create_case(app, analyst_user, case_key="CASE-VR-FOREIGN", tenant_id="foreign_tenant")
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": json.dumps(ROWS), "case_id": foreign_id},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}

    def test_api_ingest_oversized_payload(self, analyst_client, temp_upload_dir, monkeypatch):
        import forensis.api_v1 as api_module

        monkeypatch.setattr(api_module, "VQL_MAX_INPUT_BYTES", 200)
        response = analyst_client.post(
            "/api/v1/integrations/velociraptor/ingest",
            json={"content": json.dumps(ROWS)},
        )
        assert response.status_code == 413
        assert response.get_json()["error"] == "payload_too_large"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run_cli(args, *, input_bytes=None, env=None):
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(CLI_SCRIPT), *args],
        input=input_bytes,
        capture_output=True,
        env=run_env,
        cwd=str(REPO_ROOT),
        timeout=120,
    )


class TestVqlCLI:
    def test_dry_run_does_not_touch_database(self, tmp_path):
        vql = tmp_path / "processes.json"
        vql.write_text(json.dumps(ROWS), encoding="utf-8")
        result = _run_cli(["--file", str(vql), "--dry-run", "--artifact", "Windows.System.Processes"])
        assert result.returncode == 0, result.stderr.decode()
        payload = json.loads(result.stdout)
        assert payload["dry_run"] is True
        assert payload["rows"] == 3
        assert payload["findings"] == 2
        assert payload["by_severity"]["critical"] == 1
        assert payload["input_sha256"] == hashlib.sha256(vql.read_bytes()).hexdigest()

    def test_dry_run_invalid_payload(self, tmp_path):
        vql = tmp_path / "bad.json"
        vql.write_text("{not json", encoding="utf-8")
        result = _run_cli(["--file", str(vql), "--dry-run"])
        assert result.returncode == 2
        assert "invalid_vql_payload" in result.stderr.decode()

    def test_full_ingest_and_attach_by_case_key(self, tmp_path):
        db_path = tmp_path / "cli.db"
        db_uri = f"sqlite:///{db_path}"
        engine = create_engine(db_uri)
        db.metadata.create_all(engine)
        engine.dispose()

        vql = tmp_path / "processes.json"
        vql.write_text(json.dumps(ROWS), encoding="utf-8")
        uploads = tmp_path / "uploads"
        first = _run_cli(
            [
                "--db-uri",
                db_uri,
                "--file",
                str(vql),
                "--format",
                "json",
                "--artifact",
                "Windows.System.Processes",
                "--client",
                "WS-042",
                "--title",
                "Velociraptor triage WS-042",
                "--upload-dir",
                str(uploads),
            ]
        )
        assert first.returncode == 0, first.stderr.decode()
        payload = json.loads(first.stdout)
        assert payload["rows"] == 3
        assert payload["findings"] == 2
        assert payload["case"]["created"] is True
        assert payload["case"]["title"] == "Velociraptor triage WS-042"
        assert payload["source"] == "cli"
        case_key = payload["case"]["case_key"]
        case_id = payload["case"]["id"]
        assert uploads.is_dir() and len(list(uploads.iterdir())) == 1

        second_rows = [{"Name": "mimikatz.exe", "CommandLine": "mimikatz.exe sekurlsa::logonpasswords"}]
        second_file = tmp_path / "second.json"
        second_file.write_text(json.dumps(second_rows), encoding="utf-8")
        second = _run_cli(
            [
                "--db-uri",
                db_uri,
                "--file",
                str(second_file),
                "--case-key",
                case_key,
                "--upload-dir",
                str(uploads),
            ]
        )
        assert second.returncode == 0, second.stderr.decode()
        second_payload = json.loads(second.stdout)
        assert second_payload["case"]["created"] is False
        assert second_payload["case"]["id"] == case_id
        assert second_payload["findings"] == 1

        with sqlite3.connect(db_path) as connection:
            assert connection.execute("SELECT COUNT(*) FROM dfir_case").fetchone()[0] == 1
            assert connection.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 3
            assert connection.execute("SELECT status FROM finding").fetchone()[0] == "open"
            assert connection.execute("SELECT job_type FROM analysis_job").fetchone()[0] == "velociraptor"
            audit_actions = [row[0] for row in connection.execute("SELECT action FROM audit_log").fetchall()]
            assert audit_actions.count("velociraptor.ingest") == 2
            assert connection.execute("SELECT COUNT(*) FROM artifact").fetchone()[0] == 2

    def test_stdin_csv_and_missing_case(self, tmp_path):
        db_path = tmp_path / "stdin.db"
        db_uri = f"sqlite:///{db_path}"
        engine = create_engine(db_uri)
        db.metadata.create_all(engine)
        engine.dispose()
        csv_content = b"Name,CommandLine,Severity\ncmd.exe,cmd.exe /c whoami,High\n"
        result = _run_cli(
            ["--db-uri", db_uri, "--format", "csv", "--artifact", "ProcCSV", "--upload-dir", str(tmp_path / "up")],
            input_bytes=csv_content,
        )
        assert result.returncode == 0, result.stderr.decode()
        payload = json.loads(result.stdout)
        assert payload["format"] == "csv"
        assert payload["findings"] == 1

        missing = _run_cli(["--db-uri", db_uri, "--case-key", "CASE-NOPE", "--format", "csv"], input_bytes=csv_content)
        assert missing.returncode == 3
        assert "case not found" in missing.stderr.decode()
