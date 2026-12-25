"""Velociraptor live API bridge: CLI transport, request validation, endpoints and audit."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask_bcrypt import Bcrypt
from sqlalchemy import create_engine

from forensis.models import (
    AnalysisJob,
    Artifact,
    AuditLog,
    Case,
    Finding,
    TimelineEvent,
    User,
    db,
)
from forensis.services import velociraptor_live as live
from forensis.services.velociraptor_ingest import VqlIngestError, ingest_velociraptor_results
from forensis.services.velociraptor_live import (
    ENV_API_CONFIG,
    ENV_BINARY,
    ENV_TIMEOUT,
    LiveBridgeConfig,
    VqlLiveError,
    build_query_args,
    live_bridge_config,
    live_status,
    parse_hunt_request,
    parse_hunt_results_request,
    parse_live_query_request,
    run_live_query,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

QUERY_ROWS = [
    {"Name": "mimikatz.exe", "CommandLine": "mimikatz.exe sekurlsa::logonpasswords", "Severity": "high"},
    {"Name": "explorer.exe", "CommandLine": "explorer.exe", "Pid": 1234},
]
QUERY_STDOUT = "\n".join(json.dumps(row) for row in QUERY_ROWS) + "\n"
HUNT_STDOUT = json.dumps(
    {"HuntId": "H.ABC123DEF", "Request": {"HuntId": "H.ABC123DEF", "State": "PAUSED"}}
) + "\n"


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


def _seed_case(app, username, *, case_key="CASE-LIVE-0001", tenant_id=None):
    with app.app_context():
        owner = User.query.filter_by(username=username).one()
        case = Case(
            case_key=case_key,
            tenant_id=tenant_id or owner.tenant_id,
            title="Live bridge case",
            owner_user_id=owner.id,
        )
        db.session.add(case)
        db.session.commit()
        return {"id": case.id, "case_key": case.case_key, "tenant_id": case.tenant_id, "owner_id": owner.id}


def _make_fake(tmp_path, *, stdout="", stderr="", exit_code=0, sleep=0.0, name=None):
    """Create an executable stand-in for the Velociraptor CLI."""
    root = Path(tmp_path) / (name or f"fake-{time.monotonic_ns()}")
    root.mkdir(parents=True, exist_ok=True)
    argv_file = root / "argv.txt"
    env_file = root / "env.txt"
    stdout_file = root / "stdout.jsonl"
    stderr_file = root / "stderr.txt"
    stdout_file.write_text(stdout, encoding="utf-8")
    stderr_file.write_text(stderr, encoding="utf-8")
    script = root / "velociraptor"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys, time\n"
        "from pathlib import Path\n"
        f"ROOT = Path({str(root)!r})\n"
        "Path(ROOT / 'argv.txt').write_text(json.dumps(sys.argv), encoding='utf-8')\n"
        "Path(ROOT / 'env.txt').write_text(json.dumps(dict(os.environ), sort_keys=True), encoding='utf-8')\n"
        f"time.sleep({float(sleep)})\n"
        "sys.stdout.buffer.write(Path(ROOT / 'stdout.jsonl').read_bytes())\n"
        "sys.stdout.buffer.flush()\n"
        "sys.stderr.buffer.write(Path(ROOT / 'stderr.txt').read_bytes())\n"
        "sys.stderr.buffer.flush()\n"
        f"sys.exit({int(exit_code)})\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return SimpleNamespace(
        script=script,
        argv_file=argv_file,
        env_file=env_file,
        stdout_file=stdout_file,
        stderr_file=stderr_file,
        root=root,
    )


def _argv(fake):
    return json.loads(fake.argv_file.read_text(encoding="utf-8"))


def _env_flag(argv, name):
    prefix = f"--env={name}="
    for item in argv:
        if item.startswith(prefix):
            return item[len(prefix):]
    return None


@pytest.fixture
def live_env(app, tmp_path, monkeypatch):
    api_config = tmp_path / "api.config.yaml"
    api_config.write_text(
        "api_connection_string: velociraptor:8001\nname: forensis\n", encoding="utf-8"
    )

    def configure(**fake_kwargs):
        fake = _make_fake(tmp_path, **fake_kwargs)
        monkeypatch.setitem(app.config, ENV_BINARY, str(fake["script"] if isinstance(fake, dict) else fake.script))
        monkeypatch.setitem(app.config, ENV_API_CONFIG, str(api_config))
        monkeypatch.setitem(app.config, ENV_TIMEOUT, "30")
        return fake

    def unset():
        monkeypatch.setitem(app.config, ENV_BINARY, "velociraptor")
        monkeypatch.setitem(app.config, ENV_API_CONFIG, "")

    return SimpleNamespace(configure=configure, unset=unset, api_config=api_config, tmp_path=tmp_path)


class TestLiveConfigAndTransport:
    def test_config_reads_source_then_environment(self, monkeypatch):
        monkeypatch.setenv(ENV_BINARY, "/opt/velociraptor")
        monkeypatch.setenv(ENV_API_CONFIG, "/etc/velo/api.yaml")
        monkeypatch.setenv(ENV_TIMEOUT, "45")
        config = live_bridge_config({})
        assert config == LiveBridgeConfig(
            binary="/opt/velociraptor",
            api_config="/etc/velo/api.yaml",
            timeout_seconds=45,
        )
        # Flask config wins over the environment, including an explicit blank value.
        overridden = live_bridge_config(
            {ENV_BINARY: "velociraptor", ENV_API_CONFIG: "", ENV_TIMEOUT: "9999"}
        )
        assert overridden.binary == "velociraptor"
        assert overridden.api_config == ""
        assert overridden.timeout_seconds == live.MAX_TIMEOUT_SECONDS

    def test_timeout_is_clamped_and_invalid_falls_back(self, monkeypatch):
        monkeypatch.delenv(ENV_TIMEOUT, raising=False)
        assert live_bridge_config({ENV_TIMEOUT: "0"}).timeout_seconds == live.MIN_TIMEOUT_SECONDS
        assert live_bridge_config({ENV_TIMEOUT: "bogus"}).timeout_seconds == live.DEFAULT_TIMEOUT_SECONDS
        assert live_bridge_config({ENV_TIMEOUT: "300"}).timeout_seconds == 300

    def test_build_query_args_shape(self, live_env):
        fake = live_env.configure()
        config = LiveBridgeConfig(
            binary=str(fake.script),
            api_config=str(live_env.api_config),
            timeout_seconds=30,
        )
        args = build_query_args(config, "SELECT * FROM info()", env_vars={"A": "1", "B": "x=y"})
        assert args[1:4] == ["--api_config", str(live_env.api_config), "query"]
        assert args[4] == "SELECT * FROM info()"
        assert args[5:] == [
            "--format",
            "jsonl",
            "--timeout",
            "30",
            "--env=A=1",
            "--env=B=x=y",
        ]
        override = build_query_args(config, "SELECT 1", timeout_seconds=5)
        assert override[override.index("--timeout") + 1] == "5"

    def test_build_query_args_rejects_bad_timeout_and_missing_config(self, live_env, tmp_path):
        fake = live_env.configure()
        config = LiveBridgeConfig(
            binary=str(fake.script), api_config=str(live_env.api_config), timeout_seconds=30
        )
        with pytest.raises(VqlLiveError) as excinfo:
            build_query_args(config, "SELECT 1", timeout_seconds=0)
        assert excinfo.value.code == "invalid_live_request"
        missing_config = LiveBridgeConfig(binary=str(fake.script), api_config="", timeout_seconds=30)
        with pytest.raises(VqlLiveError) as excinfo:
            build_query_args(missing_config, "SELECT 1")
        assert excinfo.value.code == "velociraptor_not_configured"
        assert excinfo.value.status_code == 503
        missing_binary = LiveBridgeConfig(
            binary=str(tmp_path / "nope-velociraptor"),
            api_config=str(live_env.api_config),
            timeout_seconds=30,
        )
        with pytest.raises(VqlLiveError) as excinfo:
            build_query_args(missing_binary, "SELECT 1")
        assert excinfo.value.code == "velociraptor_unavailable"
        assert excinfo.value.status_code == 503

    def test_run_live_query_success_and_minimal_environment(self, live_env, monkeypatch):
        fake = live_env.configure(stdout=QUERY_STDOUT, stderr="some warning\n")
        monkeypatch.setenv("FORENSIS_SECRET_TOKEN", "top-secret-value")
        config = LiveBridgeConfig(
            binary=str(fake.script), api_config=str(live_env.api_config), timeout_seconds=30
        )
        result = run_live_query(
            config,
            "SELECT * FROM info()",
            env_vars={"MyVar": "hello=world"},
            timeout_seconds=12,
        )
        assert result["output"] == QUERY_STDOUT.encode("utf-8")
        assert result["stdout_bytes"] == len(result["output"])
        assert result["exit_code"] == 0
        assert result["timeout_seconds"] == 12
        assert result["duration_ms"] >= 0
        assert "some warning" in result["stderr_excerpt"]

        argv = _argv(fake)
        assert argv[0] == str(fake.script)
        assert argv[1:4] == ["--api_config", str(live_env.api_config), "query"]
        assert argv[4] == "SELECT * FROM info()"
        assert argv[5:] == [
            "--format",
            "jsonl",
            "--timeout",
            "12",
            "--env=MyVar=hello=world",
        ]
        child_env = json.loads(fake.env_file.read_text(encoding="utf-8"))
        assert "FORENSIS_SECRET_TOKEN" not in child_env
        assert "top-secret-value" not in fake.env_file.read_text(encoding="utf-8")
        assert "PATH" in child_env

    def test_run_live_query_without_env_flags(self, live_env):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        run_live_query(config, "SELECT 1")
        argv = _argv(fake)
        assert not any(item.startswith("--env=") for item in argv)
        assert argv[argv.index("--timeout") + 1] == str(live.DEFAULT_TIMEOUT_SECONDS)

    def test_run_live_query_empty_output_is_allowed(self, live_env):
        fake = live_env.configure(stdout="")
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        result = run_live_query(config, "SELECT 1 WHERE false")
        assert result["output"] == b""
        assert result["stdout_bytes"] == 0

    def test_run_live_query_nonzero_exit_hides_stderr_in_public_error(self, live_env):
        fake = live_env.configure(stderr="fatal: certificate /secret/path rejected\n", exit_code=3)
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        with pytest.raises(VqlLiveError) as excinfo:
            run_live_query(config, "SELECT 1")
        error = excinfo.value
        assert error.code == "velociraptor_query_failed"
        assert error.status_code == 502
        assert error.details == ["Velociraptor exited with code 3."]
        assert "certificate" in error.stderr_excerpt
        assert "/secret/path" not in error.detail
        assert "fatal:" not in error.detail
        assert "handshake" not in error.detail

    def test_run_live_query_detects_timeout_marker_with_zero_exit(self, live_env):
        fake = live_env.configure(
            stderr="collect: Timeout Error: Collection timed out after 1s\n", exit_code=0
        )
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        with pytest.raises(VqlLiveError) as excinfo:
            run_live_query(config, "SELECT 1")
        assert excinfo.value.code == "velociraptor_timeout"
        assert excinfo.value.status_code == 504

    def test_run_live_query_kills_process_after_timeout(self, live_env, monkeypatch):
        fake = live_env.configure(stdout="", sleep=5)
        monkeypatch.setattr(live, "PROCESS_GRACE_SECONDS", 0)
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        started = time.monotonic()
        with pytest.raises(VqlLiveError) as excinfo:
            run_live_query(config, "SELECT 1", timeout_seconds=1)
        elapsed = time.monotonic() - started
        assert excinfo.value.code == "velociraptor_timeout"
        assert excinfo.value.status_code == 504
        assert elapsed < 4.5

    def test_run_live_query_output_cap(self, live_env, monkeypatch):
        fake = live_env.configure(stdout="x" * 200 + "\n")
        monkeypatch.setattr(live, "MAX_OUTPUT_BYTES", 64)
        config = LiveBridgeConfig(binary=str(fake.script), api_config=str(live_env.api_config))
        with pytest.raises(VqlLiveError) as excinfo:
            run_live_query(config, "SELECT 1")
        assert excinfo.value.code == "velociraptor_output_too_large"
        assert excinfo.value.status_code == 413

    def test_status_reports_readiness_without_paths(self, app, live_env):
        live_env.unset()
        status = live_status(app.config)
        assert status["ready"] is False
        assert status["binary_found"] is False
        assert status["api_config_found"] is False
        assert status["api_config_valid"] is False
        assert status["operations"] == ["query", "hunt", "hunt_results"]
        assert status["environment"] == {
            "binary": ENV_BINARY,
            "api_config": ENV_API_CONFIG,
            "timeout_seconds": ENV_TIMEOUT,
        }
        assert len(status["limitations"]) >= 3

        fake = live_env.configure()
        status = live_status(app.config)
        assert status["ready"] is True
        assert status["binary_found"] is True
        assert status["api_config_found"] is True
        assert status["api_config_valid"] is True
        assert status["timeout_seconds"] == 30
        serialized = json.dumps(status)
        assert str(fake.script) not in serialized
        assert str(live_env.api_config) not in serialized

    def test_server_config_is_not_accepted_as_api_config(
        self, app, admin_client, live_env, monkeypatch, tmp_path
    ):
        fake = live_env.configure()
        server_config = tmp_path / "server.config.yaml"
        server_config.write_text(
            "api:\n  bind_port: 8001\n  bind_address: 127.0.0.1\n", encoding="utf-8"
        )
        monkeypatch.setitem(app.config, ENV_API_CONFIG, str(server_config))
        status = live_status(app.config)
        assert status["api_config_found"] is True
        assert status["api_config_valid"] is False
        assert status["ready"] is False
        with pytest.raises(VqlLiveError) as excinfo:
            run_live_query(
                LiveBridgeConfig(
                    binary=str(fake.script),
                    api_config=str(server_config),
                    timeout_seconds=30,
                ),
                "SELECT * FROM info()",
            )
        assert excinfo.value.code == "velociraptor_config_invalid"
        assert excinfo.value.status_code == 503
        assert not fake.argv_file.exists()

        api_response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert api_response.status_code == 503
        body = api_response.get_json()
        assert body["error"] == "velociraptor_config_invalid"
        assert "api_connection_string" in body["detail"]
        assert not fake.argv_file.exists()


class TestLiveRequestValidation:
    def test_valid_query_request_defaults(self):
        parsed = parse_live_query_request({"vql": "SELECT * FROM info()"})
        assert parsed == {
            "vql": "SELECT * FROM info()",
            "env": {},
            "case_id": None,
            "artifact": None,
            "client": None,
            "title": None,
            "timeout_seconds": None,
        }

    def test_valid_query_request_with_options(self):
        parsed = parse_live_query_request(
            {
                "vql": "SELECT * FROM info()",
                "env": {"Name": "WS-042", "Count": 3, "Ratio": 1.5, "Flag": True, "Off": False},
                "case_id": "7",
                "artifact": "Windows.System.Processes",
                "client": "WS-042",
                "title": "Live check",
                "timeout_seconds": 15,
            }
        )
        assert parsed["env"] == {
            "Name": "WS-042",
            "Count": "3",
            "Ratio": "1.5",
            "Flag": "true",
            "Off": "false",
        }
        assert parsed["case_id"] == 7
        assert parsed["timeout_seconds"] == 15

    @pytest.mark.parametrize(
        "payload,fragment",
        [
            (None, "JSON object"),
            ([], "JSON object"),
            ({}, "vql is required"),
            ({"vql": ""}, "vql is required"),
            ({"vql": "   "}, "vql is required"),
            ({"vql": 42}, "vql is required"),
            ({"vql": "SELECT 1", "bogus": 1}, "unknown field"),
            ({"vql": "SELECT 1", "case_id": "abc"}, "case_id"),
            ({"vql": "SELECT 1", "case_id": 0}, "case_id"),
            ({"vql": "SELECT 1", "case_id": True}, "case_id"),
            ({"vql": "SELECT 1", "timeout_seconds": 0}, "timeout_seconds"),
            ({"vql": "SELECT 1", "timeout_seconds": 301}, "timeout_seconds"),
            ({"vql": "SELECT 1", "timeout_seconds": "30"}, "timeout_seconds"),
            ({"vql": "SELECT 1", "timeout_seconds": True}, "timeout_seconds"),
            ({"vql": "SELECT 1", "env": ["A=1"]}, "env must be"),
            ({"vql": "SELECT 1", "env": {"1BAD": "x"}}, "env keys"),
            ({"vql": "SELECT 1", "env": {"bad-key": "x"}}, "env keys"),
            ({"vql": "SELECT 1", "env": {"A": ["x"]}}, "env[A]"),
            ({"vql": "SELECT 1", "env": {"A": {"x": 1}}}, "env[A]"),
            ({"vql": "SELECT 1", "env": {"A": None}}, "env[A]"),
            ({"vql": "SELECT 1", "env": {"A": float("nan")}}, "finite"),
            ({"vql": "SELECT 1", "env": {f"K{i}": "v" for i in range(live.MAX_ENV_KEYS + 1)}}, "at most"),
            ({"vql": "SELECT 1", "env": {"A": "x" * (live.MAX_ENV_VALUE_BYTES + 1)}}, "bytes"),
            ({"vql": "SELECT 1", "env": {"A": "a\x00b"}}, "NUL"),
            ({"vql": "SELECT 1\x00"}, "NUL"),
            ({"vql": "x" * (live.MAX_QUERY_CHARS + 1)}, "at most"),
            ({"vql": "SELECT 1", "title": "x" * (live.MAX_TITLE_LENGTH + 1)}, "title"),
            ({"vql": "SELECT 1", "artifact": "x" * (live.MAX_ARTIFACT_NAME_LENGTH + 1)}, "artifact"),
            ({"vql": "SELECT 1", "client": 5}, "client"),
        ],
    )
    def test_query_request_rejections(self, payload, fragment):
        with pytest.raises(VqlLiveError) as excinfo:
            parse_live_query_request(payload)
        assert excinfo.value.code == "invalid_live_request"
        assert excinfo.value.status_code == 400
        assert any(fragment in detail for detail in excinfo.value.details), excinfo.value.details

    def test_valid_hunt_request_defaults_and_overrides(self):
        parsed = parse_hunt_request({"artifacts": ["Windows.System.Pslist"]})
        assert parsed == {
            "artifacts": ["Windows.System.Pslist"],
            "spec": {},
            "description": "",
            "tags": [],
            "include_labels": [],
            "exclude_labels": [],
            "expires_hours": 24,
            "pause": True,
            "case_id": None,
            "timeout_seconds": None,
        }
        full = parse_hunt_request(
            {
                "artifacts": ["Windows.System.Pslist", "Generic.Client.Info"],
                "spec": {"Windows.System.Pslist": {"Pid": 1}},
                "description": "Triage WS-042",
                "tags": ["forensis", "triage", "forensis"],
                "include_labels": ["Windows"],
                "exclude_labels": ["Server"],
                "expires_hours": 48,
                "pause": False,
                "case_id": 3,
                "timeout_seconds": 20,
            }
        )
        assert full["artifacts"] == ["Windows.System.Pslist", "Generic.Client.Info"]
        assert full["spec"] == {"Windows.System.Pslist": {"Pid": 1}}
        assert full["tags"] == ["forensis", "triage"]
        assert full["include_labels"] == ["Windows"]
        assert full["exclude_labels"] == ["Server"]
        assert full["expires_hours"] == 48
        assert full["pause"] is False
        assert full["case_id"] == 3
        assert full["timeout_seconds"] == 20

    @pytest.mark.parametrize(
        "payload,fragment",
        [
            ({}, "artifacts is required"),
            ({"artifacts": []}, "at least one"),
            ({"artifacts": "Windows.System.Pslist"}, "array"),
            ({"artifacts": ["Generic.Client.Info; DROP"]}, "valid Velociraptor artifact"),
            ({"artifacts": ["valid", "bad name"]}, "valid Velociraptor artifact"),
            ({"artifacts": ["valid"] * 1 + [f"A{i}" for i in range(live.MAX_ARTIFACTS)]}, "at most"),
            ({"artifacts": ["Windows.System.Pslist"], "spec": []}, "spec must be"),
            ({"artifacts": ["Windows.System.Pslist"], "spec": {"Other.Artifact": {}}}, "not listed in artifacts"),
            ({"artifacts": ["Windows.System.Pslist"], "spec": {"Bad Name": {}}}, "spec keys"),
            ({"artifacts": ["Windows.System.Pslist"], "spec": {"Windows.System.Pslist": []}}, "spec["),
            ({"artifacts": ["Windows.System.Pslist"], "spec": {"Windows.System.Pslist": {"x": float("nan")}}}, "JSON-serializable"),
            ({"artifacts": ["Windows.System.Pslist"], "description": "x" * (live.MAX_DESCRIPTION_LENGTH + 1)}, "description"),
            ({"artifacts": ["Windows.System.Pslist"], "tags": "tag"}, "tags must be"),
            ({"artifacts": ["Windows.System.Pslist"], "tags": [""]}, "tags entries"),
            ({"artifacts": ["Windows.System.Pslist"], "tags": ["x" * 65]}, "tags entries"),
            ({"artifacts": ["Windows.System.Pslist"], "include_labels": [1]}, "include_labels entries"),
            ({"artifacts": ["Windows.System.Pslist"], "expires_hours": 0}, "expires_hours"),
            ({"artifacts": ["Windows.System.Pslist"], "expires_hours": 721}, "expires_hours"),
            ({"artifacts": ["Windows.System.Pslist"], "expires_hours": "24"}, "expires_hours"),
            ({"artifacts": ["Windows.System.Pslist"], "expires_hours": True}, "expires_hours"),
            ({"artifacts": ["Windows.System.Pslist"], "pause": "true"}, "pause must be"),
            ({"artifacts": ["Windows.System.Pslist"], "case_id": 0}, "case_id"),
            ({"artifacts": ["Windows.System.Pslist"], "bogus": 1}, "unknown field"),
        ],
    )
    def test_hunt_request_rejections(self, payload, fragment):
        with pytest.raises(VqlLiveError) as excinfo:
            parse_hunt_request(payload)
        assert excinfo.value.code == "invalid_live_request"
        assert any(fragment in detail for detail in excinfo.value.details), excinfo.value.details

    def test_hunt_spec_size_limit(self):
        spec = {"Windows.System.Pslist": {"Blob": "x" * (live.MAX_SPEC_BYTES + 1)}}
        with pytest.raises(VqlLiveError) as excinfo:
            parse_hunt_request({"artifacts": ["Windows.System.Pslist"], "spec": spec})
        assert any("spec must be at most" in detail for detail in excinfo.value.details)

    def test_valid_and_invalid_hunt_results_request(self):
        parsed = parse_hunt_results_request(
            {"hunt_id": "H.ABC123DEF", "artifact": "Windows.System.Pslist", "source": "BasicInformation"}
        )
        assert parsed["hunt_id"] == "H.ABC123DEF"
        assert parsed["artifact"] == "Windows.System.Pslist"
        assert parsed["source"] == "BasicInformation"
        defaults = parse_hunt_results_request({"hunt_id": "H.ABC123DEF"})
        assert defaults["artifact"] is None and defaults["source"] is None

        for payload, fragment in (
            (None, "JSON object"),
            ({}, "hunt_id is required"),
            ({"hunt_id": ""}, "hunt_id is required"),
            ({"hunt_id": 12}, "hunt_id is required"),
            ({"hunt_id": "H.ABC; SELECT 1"}, "valid Velociraptor hunt id"),
            ({"hunt_id": "H.ABC", "source": "BasicInformation"}, "source requires artifact"),
            ({"hunt_id": "H.ABC", "artifact": "bad name"}, "valid Velociraptor artifact"),
            ({"hunt_id": "H.ABC", "artifact": "Windows.System.Pslist", "source": "bad source"}, "valid Velociraptor artifact source"),
            ({"hunt_id": "H.ABC", "bogus": 1}, "unknown field"),
            ({"hunt_id": "H.ABC", "timeout_seconds": 0}, "timeout_seconds"),
        ):
            with pytest.raises(VqlLiveError) as excinfo:
                parse_hunt_results_request(payload)
            assert excinfo.value.code == "invalid_live_request"
            assert any(fragment in detail for detail in excinfo.value.details), (payload, excinfo.value.details)


class TestLiveQueryAPI:
    def test_live_query_ingests_and_audits(
        self, app, admin_client, live_env, monkeypatch, temp_upload_dir
    ):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        monkeypatch.setenv("FORENSIS_SECRET_TOKEN", "do-not-leak")
        pwned = live_env.tmp_path / "pwned"
        vql = f"SELECT * FROM info() WHERE Hostname = 'WS-042' AND '$(touch {pwned})' = 'x'"
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={
                "vql": vql,
                "env": {"MyVar": "hello=world", "Count": 2},
                "artifact": "Windows.System.Processes",
                "client": "WS-042",
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 2
        assert payload["findings"] == 1
        assert sum(payload["by_severity"].values()) == 1
        assert payload["artifact_name"] == "Windows.System.Processes"
        assert payload["client"] == "WS-042"
        assert payload["format"] == "jsonl"
        assert payload["case"]["created"] is True
        assert payload["case_key"] == payload["case"]["case_key"]
        assert payload["case_key"].startswith("VR-")
        assert payload["links"]["case"] == f"/api/v1/cases/{payload['case']['id']}"
        assert payload["links"]["export_security_findings"].endswith("/export/security-findings")
        live_info = payload["live"]
        assert live_info["operation"] == "query"
        assert live_info["transport"] == "velociraptor-cli-api"
        assert live_info["env_keys"] == ["Count", "MyVar"]
        assert live_info["timeout_seconds"] == 30
        assert live_info["vql_sha256"] == live._vql_sha256(vql)
        assert live_info["vql_chars"] == len(vql)
        assert live_info["duration_ms"] >= 0
        assert "stderr" not in json.dumps(live_info)
        assert "do-not-leak" not in response.get_data(as_text=True)
        assert not pwned.exists()

        argv = _argv(fake)
        assert argv[1:4] == ["--api_config", str(live_env.api_config), "query"]
        assert argv[4] == vql
        assert "--format" in argv and argv[argv.index("--format") + 1] == "jsonl"
        assert argv[argv.index("--timeout") + 1] == "30"
        assert _env_flag(argv, "MyVar") == "hello=world"
        assert _env_flag(argv, "Count") == "2"

        with app.app_context():
            case = db.session.get(Case, payload["case"]["id"])
            assert case is not None
            assert case.title.startswith("Velociraptor live query: Windows.System.Processes")
            assert "WS-042" in case.title
            artifact = Artifact.query.filter_by(case_id=case.id).one()
            assert artifact.artifact_type == "velociraptor_vql"
            assert artifact.get_metadata()["ingest_source"] == "live_api"
            assert artifact.get_metadata()["artifact"] == "Windows.System.Processes"
            artifact_file = Path(artifact.storage_path)
            assert artifact_file.exists()
            assert artifact_file.read_bytes() == QUERY_STDOUT.encode("utf-8")
            job = AnalysisJob.query.filter_by(case_id=case.id).one()
            assert job.job_type == "velociraptor"
            assert job.state == "succeeded"
            finding = Finding.query.filter_by(case_id=case.id).one()
            assert finding.source_type == "velociraptor"
            assert finding.status == "open"
            events = TimelineEvent.query.filter_by(case_id=case.id).all()
            assert any(event.event_type == "velociraptor.ingest" for event in events)
            assert any(event.event_type == "velociraptor.vql.row" for event in events)

            audits = AuditLog.query.filter_by(action="velociraptor.live.query").all()
            assert len(audits) == 1
            audit = audits[0]
            assert audit.status == "succeeded"
            assert audit.actor_sub == "admin_test"
            assert audit.resource_type == "case"
            assert audit.resource_id == payload["case_key"]
            metadata = audit.metadata_json
            assert metadata["operation"] == "query"
            assert metadata["transport"] == "velociraptor-cli-api"
            assert metadata["rows"] == 2
            assert metadata["findings"] == 1
            assert metadata["case_key"] == payload["case_key"]
            assert metadata["artifact"] == "Windows.System.Processes"
            assert metadata["client"] == "WS-042"
            assert metadata["env_keys"] == ["Count", "MyVar"]
            assert metadata["vql_sha256"] == live._vql_sha256(vql)
            assert metadata["vql_preview"] == vql[:200]
            assert metadata["ingest_source"] == "live_api"
            assert "stderr_preview" not in metadata
            ingest_audits = AuditLog.query.filter_by(action="velociraptor.ingest").all()
            assert len(ingest_audits) == 1
            assert ingest_audits[0].metadata_json["ingest_source"] == "live_api"
            assert ingest_audits[0].metadata_json["artifact"] == "Windows.System.Processes"

    def test_live_query_attaches_to_existing_case(self, app, admin_client, live_env, temp_upload_dir):
        live_env.configure(stdout=QUERY_STDOUT)
        seed = _seed_case(app, "admin_test", case_key="CASE-LIVE-ATTACH")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()", "case_id": seed["id"]},
        )
        assert response.status_code == 201
        payload = response.get_json()
        assert payload["case"]["id"] == seed["id"]
        assert payload["case"]["created"] is False
        assert payload["case_key"] == "CASE-LIVE-ATTACH"
        with app.app_context():
            assert Case.query.count() == 1
            assert Finding.query.filter_by(case_id=seed["id"]).count() == 1

    def test_live_query_zero_rows_still_records_case_and_artifact(self, app, admin_client, live_env, temp_upload_dir):
        live_env.configure(stdout="")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info() WHERE false", "artifact": "Windows.System.Processes"},
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 0
        assert payload["findings"] == 0
        assert payload["timeline_events"] == 1
        assert payload["artifact"]["size_bytes"] == 0
        assert payload["live"]["stdout_bytes"] == 0
        with app.app_context():
            case = db.session.get(Case, payload["case"]["id"])
            assert case is not None
            artifact = Artifact.query.filter_by(case_id=case.id).one()
            assert Path(artifact.storage_path).read_bytes() == b""
            assert Finding.query.filter_by(case_id=case.id).count() == 0
            events = TimelineEvent.query.filter_by(case_id=case.id).all()
            assert [event.event_type for event in events] == ["velociraptor.ingest"]
            assert db.session.get(AnalysisJob, payload["job"]["id"]).state == "succeeded"

    def test_live_query_malformed_upstream_output_is_502(self, app, admin_client, live_env):
        live_env.configure(stdout="not-json\n")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 502
        body = response.get_json()
        assert body["error"] == "velociraptor_invalid_output"
        assert "details" in body
        with app.app_context():
            assert Case.query.count() == 0
            assert Artifact.query.count() == 0
            audits = AuditLog.query.filter_by(action="velociraptor.live.query").all()
            assert len(audits) == 1
            assert audits[0].status == "failed"
            assert audits[0].metadata_json["error"] == "velociraptor_invalid_output"

    def test_live_query_not_configured_and_unavailable(
        self, app, admin_client, live_env, tmp_path, monkeypatch
    ):
        live_env.unset()
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 503
        body = response.get_json()
        assert body["error"] == "velociraptor_not_configured"
        assert ENV_API_CONFIG in body["detail"]

        live_env.configure()
        # Point at a binary that does not exist while the API config is valid.
        monkeypatch.setitem(app.config, ENV_BINARY, str(tmp_path / "missing-velociraptor"))
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 503
        assert response.get_json()["error"] == "velociraptor_unavailable"
        with app.app_context():
            failed = AuditLog.query.filter_by(action="velociraptor.live.query", status="failed").all()
            assert {item.metadata_json["error"] for item in failed} == {
                "velociraptor_not_configured",
                "velociraptor_unavailable",
            }
            assert Case.query.count() == 0

    def test_live_query_upstream_failure_audits_stderr_but_hides_it(self, app, admin_client, live_env):
        live_env.configure(stderr="fatal: TLS handshake failed at /etc/velo/api.config.yaml\n", exit_code=4)
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 502
        body = response.get_json()
        assert body["error"] == "velociraptor_query_failed"
        assert body["details"] == ["Velociraptor exited with code 4."]
        assert "TLS" not in response.get_data(as_text=True)
        assert "/etc/velo" not in response.get_data(as_text=True)
        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.live.query").one()
            assert audit.status == "failed"
            assert "TLS handshake failed" in audit.metadata_json["stderr_preview"]
            assert Case.query.count() == 0

    def test_live_query_timeout_maps_to_504(self, app, admin_client, live_env):
        live_env.configure(stderr="collect: Timeout Error: Collection timed out after 30s\n")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 504
        assert response.get_json()["error"] == "velociraptor_timeout"
        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.live.query").one()
            assert audit.status == "failed"
            assert audit.metadata_json["error"] == "velociraptor_timeout"

    def test_live_query_invalid_requests_do_not_execute_binary(self, app, admin_client, live_env):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        for payload, fragment in (
            ({}, "vql is required"),
            ({"vql": "SELECT 1", "unknown": 1}, "unknown field"),
            ({"vql": "SELECT 1", "timeout_seconds": "30"}, "timeout_seconds"),
            ({"vql": "SELECT 1", "env": {"1bad": "x"}}, "env keys"),
            ({"vql": "SELECT 1", "case_id": "abc"}, "case_id"),
        ):
            response = admin_client.post(
                "/api/v1/integrations/velociraptor/live/query", json=payload
            )
            assert response.status_code == 400, payload
            body = response.get_json()
            assert body["error"] == "invalid_live_request"
            assert any(fragment in detail for detail in body["details"]), (payload, body["details"])
        assert not fake.argv_file.exists()
        with app.app_context():
            assert AuditLog.query.filter_by(action="velociraptor.live.query").count() == 0

    def test_live_query_foreign_case_is_forbidden_before_execution(self, app, admin_client, live_env):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        foreign = _seed_case(
            app, "admin_test", case_key="CASE-LIVE-FOREIGN", tenant_id="foreign_tenant_xyz"
        )
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()", "case_id": foreign["id"]},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}
        assert not fake.argv_file.exists()
        with app.app_context():
            assert Case.query.filter_by(tenant_id="foreign_tenant_xyz").count() == 1
            assert AuditLog.query.filter_by(action="velociraptor.live.query").count() == 0

    def test_live_query_requires_admin(self, app, client, live_env):
        live_env.configure(stdout=QUERY_STDOUT)
        _create_user(app, "live_editor", roles=["editor"])
        _login(client, "live_editor")
        response = client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}

    def test_live_query_denied_for_viewer(self, app, client, live_env):
        live_env.configure(stdout=QUERY_STDOUT)
        _create_user(app, "live_viewer", roles=["viewer"])
        _login(client, "live_viewer")
        response = client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}

    def test_live_query_requires_login(self, client, live_env):
        live_env.configure(stdout=QUERY_STDOUT)
        response = client.post(
            "/api/v1/integrations/velociraptor/live/query",
            json={"vql": "SELECT * FROM info()"},
        )
        assert response.status_code in {302, 401}

    def test_live_non_json_body_is_rejected(self, admin_client, live_env):
        live_env.configure(stdout=QUERY_STDOUT)
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/query",
            data="SELECT * FROM info()",
            content_type="text/plain",
        )
        assert response.status_code == 400
        assert response.get_json()["error"] == "invalid_live_request"


class TestLiveHuntAPI:
    def test_create_hunt_defaults_paused_and_constant_vql(self, app, admin_client, live_env):
        fake = live_env.configure(stdout=HUNT_STDOUT)
        description = "Triage WS-042'); SELECT * FROM info() --"
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={
                "artifacts": ["Windows.System.Pslist"],
                "description": description,
                "tags": ["forensis", "triage"],
                "include_labels": ["Windows"],
                "exclude_labels": ["Server"],
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["hunt"] == {
            "hunt_id": "H.ABC123DEF",
            "paused": True,
            "artifacts": ["Windows.System.Pslist"],
            "description": description,
            "tags": ["forensis", "triage"],
            "include_labels": ["Windows"],
            "exclude_labels": ["Server"],
            "expires_hours": 24,
            "case_id": None,
        }
        assert payload["case"] is None
        assert payload["case_key"] is None
        assert payload["links"] == {"case": None, "timeline": None}
        assert payload["row_count"] == 1
        assert payload["rows"][0]["HuntId"] == "H.ABC123DEF"
        assert payload["live"]["operation"] == "hunt"
        assert payload["live"]["env_keys"] == ["HuntParams"]
        assert payload["live"]["vql_sha256"] == live._vql_sha256(live._HUNT_VQL)

        argv = _argv(fake)
        assert argv[1:4] == ["--api_config", str(live_env.api_config), "query"]
        vql_argv = argv[4]
        assert vql_argv == live._HUNT_VQL
        assert "parse_json(data=HuntParams)" in vql_argv
        assert "SELECT hunt(" in vql_argv
        assert description not in vql_argv
        assert "Windows.System.Pslist" not in vql_argv
        params = json.loads(_env_flag(argv, "HuntParams"))
        assert params == {
            "description": description,
            "artifacts": ["Windows.System.Pslist"],
            "spec": {},
            "tags": ["forensis", "triage"],
            "include_labels": ["Windows"],
            "exclude_labels": ["Server"],
            "expires_seconds": 86400,
            "pause": True,
        }

        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt").one()
            assert audit.status == "succeeded"
            assert audit.actor_sub == "admin_test"
            assert audit.resource_type == "velociraptor"
            assert audit.resource_id == "H.ABC123DEF"
            metadata = audit.metadata_json
            assert metadata["hunt_id"] == "H.ABC123DEF"
            assert metadata["pause"] is True
            assert metadata["artifacts"] == ["Windows.System.Pslist"]
            assert metadata["expires_hours"] == 24
            assert metadata["spec_artifacts"] == []
            assert metadata["case_id"] is None
            assert metadata["vql_sha256"] == live._vql_sha256(live._HUNT_VQL)
            assert "description" in metadata
            assert Case.query.count() == 0
            assert TimelineEvent.query.count() == 0

    def test_create_hunt_with_spec_and_immediate_start(self, app, admin_client, live_env):
        fake = live_env.configure(stdout=HUNT_STDOUT)
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={
                "artifacts": ["Windows.System.Pslist", "Generic.Client.Info"],
                "spec": {"Windows.System.Pslist": {"Pid": 4, "Names": ["a", "b"]}},
                "pause": False,
                "expires_hours": 6,
            },
        )
        assert response.status_code == 201
        payload = response.get_json()
        assert payload["hunt"]["paused"] is False
        assert payload["hunt"]["expires_hours"] == 6
        argv = _argv(fake)
        params = json.loads(_env_flag(argv, "HuntParams"))
        assert params["pause"] is False
        assert params["expires_seconds"] == 6 * 3600
        assert params["spec"] == {"Windows.System.Pslist": {"Pid": 4, "Names": ["a", "b"]}}

        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt").one()
            assert audit.metadata_json["spec_artifacts"] == ["Windows.System.Pslist"]
            assert audit.metadata_json["pause"] is False
            assert audit.metadata_json["expires_hours"] == 6
            assert "Pid" not in json.dumps(audit.metadata_json)

    def test_create_hunt_on_case_adds_timeline_and_metadata(self, app, admin_client, live_env):
        live_env.configure(stdout=HUNT_STDOUT)
        seed = _seed_case(app, "admin_test", case_key="CASE-LIVE-HUNT")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={
                "artifacts": ["Windows.System.Pslist"],
                "description": "Triage WS-042",
                "case_id": seed["id"],
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["case"] == {
            "id": seed["id"],
            "case_key": "CASE-LIVE-HUNT",
            "tenant_id": "default",
        }
        assert payload["case_key"] == "CASE-LIVE-HUNT"
        assert payload["links"]["case"] == f"/api/v1/cases/{seed['id']}"
        assert payload["links"]["timeline"] == f"/api/v1/cases/{seed['id']}/timeline"

        with app.app_context():
            case = db.session.get(Case, seed["id"])
            metadata = case.get_metadata()
            assert metadata["last_velociraptor_hunt"]["hunt_id"] == "H.ABC123DEF"
            assert metadata["last_velociraptor_hunt"]["paused"] is True
            assert metadata["last_velociraptor_hunt"]["artifacts"] == ["Windows.System.Pslist"]
            events = TimelineEvent.query.filter_by(case_id=case.id).all()
            assert len(events) == 1
            event = events[0]
            assert event.event_type == "velociraptor.hunt.created"
            assert event.source == "velociraptor"
            assert "H.ABC123DEF" not in event.title
            details = event.get_details()
            assert details["hunt_id"] == "H.ABC123DEF"
            assert details["artifacts"] == ["Windows.System.Pslist"]
            assert details["description"] == "Triage WS-042"
            assert details["pause"] is True
            assert details["expires_hours"] == 24
            assert details["live"] is True
            assert details["actor"] == "admin_test"
            assert details["source"] == "velociraptor_live"
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt").one()
            assert audit.resource_type == "case"
            assert audit.resource_id == "CASE-LIVE-HUNT"
            assert audit.metadata_json["case_id"] == seed["id"]
            assert audit.metadata_json["case_key"] == "CASE-LIVE-HUNT"

    def test_create_hunt_nested_hunt_id_from_request_object(self, admin_client, live_env):
        live_env.configure(stdout=json.dumps({"Request": {"HuntId": "H.NESTED999"}}) + "\n")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={"artifacts": ["Generic.Client.Info"]},
        )
        assert response.status_code == 201
        assert response.get_json()["hunt"]["hunt_id"] == "H.NESTED999"

    def test_create_hunt_without_hunt_id_is_502(self, app, admin_client, live_env):
        live_env.configure(stdout="{}\n")
        seed = _seed_case(app, "admin_test", case_key="CASE-LIVE-HUNT-FAIL")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={"artifacts": ["Windows.System.Pslist"], "case_id": seed["id"]},
        )
        assert response.status_code == 502
        body = response.get_json()
        assert body["error"] == "velociraptor_hunt_failed"
        assert "HuntId" in body["details"][0]
        with app.app_context():
            assert TimelineEvent.query.count() == 0
            case = db.session.get(Case, seed["id"])
            assert "last_velociraptor_hunt" not in case.get_metadata()
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt").one()
            assert audit.status == "failed"
            assert audit.metadata_json["error"] == "velociraptor_hunt_failed"

    def test_create_hunt_invalid_requests_do_not_execute_binary(self, admin_client, live_env):
        fake = live_env.configure(stdout=HUNT_STDOUT)
        for payload, fragment in (
            ({}, "artifacts is required"),
            ({"artifacts": ["Windows.System.Pslist; whoami"]}, "artifact"),
            ({"artifacts": ["Windows.System.Pslist"], "spec": {"Other.Artifact": {}}}, "not listed"),
            ({"artifacts": ["Windows.System.Pslist"], "expires_hours": 0}, "expires_hours"),
            ({"artifacts": ["Windows.System.Pslist"], "pause": "no"}, "pause must be"),
            ({"artifacts": ["Windows.System.Pslist"], "unknown": 1}, "unknown field"),
            ({"artifacts": ["Windows.System.Pslist"], "description": "x" * 2000}, "description"),
        ):
            response = admin_client.post(
                "/api/v1/integrations/velociraptor/live/hunts", json=payload
            )
            assert response.status_code == 400, payload
            body = response.get_json()
            assert body["error"] == "invalid_live_request"
            assert any(fragment in detail for detail in body["details"]), (payload, body["details"])
        assert not fake.argv_file.exists()

    def test_create_hunt_foreign_case_is_forbidden(self, app, admin_client, live_env):
        fake = live_env.configure(stdout=HUNT_STDOUT)
        foreign = _seed_case(
            app, "admin_test", case_key="CASE-LIVE-HUNT-FOREIGN", tenant_id="foreign_tenant_xyz"
        )
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={"artifacts": ["Windows.System.Pslist"], "case_id": foreign["id"]},
        )
        assert response.status_code == 403
        assert not fake.argv_file.exists()
        with app.app_context():
            assert TimelineEvent.query.count() == 0

    def test_create_hunt_requires_admin(self, app, client, live_env):
        live_env.configure(stdout=HUNT_STDOUT)
        _create_user(app, "hunt_editor", roles=["editor"])
        _login(client, "hunt_editor")
        response = client.post(
            "/api/v1/integrations/velociraptor/live/hunts",
            json={"artifacts": ["Windows.System.Pslist"]},
        )
        assert response.status_code == 403
        assert response.get_json() == {"error": "forbidden"}


class TestLiveHuntResultsAPI:
    def test_hunt_results_with_artifact_ingested_into_case(
        self, app, admin_client, live_env, temp_upload_dir
    ):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        seed = _seed_case(app, "admin_test", case_key="CASE-LIVE-RESULTS")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={
                "hunt_id": "H.ABC123DEF",
                "artifact": "Windows.System.Pslist",
                "case_id": seed["id"],
                "title": "Hunt results WS-042",
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 2
        assert payload["findings"] == 1
        assert payload["case"]["id"] == seed["id"]
        assert payload["case"]["created"] is False
        # The title argument only applies to an auto-created case.
        assert payload["case"]["title"] == "Live bridge case"
        assert payload["artifact_name"] == "Windows.System.Pslist"
        assert payload["live"]["operation"] == "hunt_results"
        assert payload["live"]["env_keys"] == ["Artifact", "HuntId"]
        assert payload["links"]["case"] == f"/api/v1/cases/{seed['id']}"

        argv = _argv(fake)
        assert argv[4] == "SELECT * FROM hunt_results(hunt_id=HuntId, artifact=Artifact)"
        assert _env_flag(argv, "HuntId") == "H.ABC123DEF"
        assert _env_flag(argv, "Artifact") == "Windows.System.Pslist"
        assert _env_flag(argv, "Source") is None

        with app.app_context():
            artifact = Artifact.query.filter_by(case_id=seed["id"]).one()
            assert artifact.get_metadata()["ingest_source"] == "live_hunt"
            assert artifact.get_metadata()["artifact"] == "Windows.System.Pslist"
            assert artifact.get_metadata()["source"] == "velociraptor_ingest"
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt_results").one()
            assert audit.status == "succeeded"
            assert audit.resource_type == "case"
            assert audit.resource_id == "CASE-LIVE-RESULTS"
            metadata = audit.metadata_json
            assert metadata["hunt_id"] == "H.ABC123DEF"
            assert metadata["artifact_filter"] == "Windows.System.Pslist"
            assert metadata["source_filter"] is None
            assert metadata["rows"] == 2
            assert metadata["findings"] == 1
            assert metadata["case_key"] == "CASE-LIVE-RESULTS"
            ingest_audit = AuditLog.query.filter_by(action="velociraptor.ingest").one()
            assert ingest_audit.metadata_json["ingest_source"] == "live_hunt"

    def test_hunt_results_without_artifact_creates_case(
        self, app, admin_client, live_env, temp_upload_dir
    ):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={"hunt_id": "H.ABC123DEF"},
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["case"]["created"] is True
        assert payload["case"]["title"] == "Velociraptor hunt results: H.ABC123DEF"
        assert payload["artifact_name"] == "Velociraptor.Hunt.H.ABC123DEF"
        assert payload["live"]["env_keys"] == ["HuntId"]
        assert _argv(fake)[4] == "SELECT * FROM hunt_results(hunt_id=HuntId)"

    def test_hunt_results_with_source_and_empty_rows(
        self, app, admin_client, live_env, temp_upload_dir
    ):
        fake = live_env.configure(stdout="")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={
                "hunt_id": "H.ABC123DEF",
                "artifact": "Windows.System.Pslist",
                "source": "BasicInformation",
            },
        )
        assert response.status_code == 201, response.get_data(as_text=True)
        payload = response.get_json()
        assert payload["rows"] == 0
        assert payload["findings"] == 0
        assert payload["case"]["created"] is True
        assert payload["live"]["stdout_bytes"] == 0
        argv = _argv(fake)
        assert argv[4] == "SELECT * FROM hunt_results(hunt_id=HuntId, artifact=Artifact, source=Source)"
        assert _env_flag(argv, "Source") == "BasicInformation"
        assert _env_flag(argv, "Artifact") == "Windows.System.Pslist"
        with app.app_context():
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt_results").one()
            assert audit.metadata_json["source_filter"] == "BasicInformation"

    def test_hunt_results_malformed_upstream_output_is_502(self, app, admin_client, live_env):
        live_env.configure(stdout="{broken\n")
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={"hunt_id": "H.ABC123DEF"},
        )
        assert response.status_code == 502
        assert response.get_json()["error"] == "velociraptor_invalid_output"
        with app.app_context():
            assert Case.query.count() == 0
            audit = AuditLog.query.filter_by(action="velociraptor.live.hunt_results").one()
            assert audit.status == "failed"

    def test_hunt_results_invalid_requests_do_not_execute_binary(self, admin_client, live_env):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        for payload, fragment in (
            ({}, "hunt_id is required"),
            ({"hunt_id": "H.ABC; SELECT 1"}, "valid Velociraptor hunt id"),
            ({"hunt_id": "H.ABC", "source": "BasicInformation"}, "source requires artifact"),
            ({"hunt_id": "H.ABC", "bogus": 1}, "unknown field"),
        ):
            response = admin_client.post(
                "/api/v1/integrations/velociraptor/live/hunt-results", json=payload
            )
            assert response.status_code == 400, payload
            assert response.get_json()["error"] == "invalid_live_request"
            assert any(fragment in detail for detail in response.get_json()["details"])
        assert not fake.argv_file.exists()

    def test_hunt_results_requires_admin_and_accessible_case(self, app, client, admin_client, live_env):
        live_env.configure(stdout=QUERY_STDOUT)
        foreign = _seed_case(
            app, "admin_test", case_key="CASE-LIVE-RESULTS-FOREIGN", tenant_id="foreign_tenant_xyz"
        )
        response = admin_client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={"hunt_id": "H.ABC123DEF", "case_id": foreign["id"]},
        )
        assert response.status_code == 403

        client.get("/logout")
        _create_user(app, "results_editor", roles=["editor"])
        _login(client, "results_editor")
        denied = client.post(
            "/api/v1/integrations/velociraptor/live/hunt-results",
            json={"hunt_id": "H.ABC123DEF"},
        )
        assert denied.status_code == 403


class TestLiveStatusAPI:
    def test_status_ready_requires_login_and_editor(self, app, client, live_env):
        live_env.configure()
        _create_user(app, "status_editor", roles=["editor"])
        _login(client, "status_editor")
        response = client.get("/api/v1/integrations/velociraptor/live/status")
        assert response.status_code == 200
        payload = response.get_json()
        assert payload["ready"] is True
        assert payload["operations"] == ["query", "hunt", "hunt_results"]
        assert "limitations" in payload
        assert "api_config" in payload["environment"]

        client.get("/logout")
        _create_user(app, "status_viewer", roles=["viewer"])
        _login(client, "status_viewer")
        assert client.get("/api/v1/integrations/velociraptor/live/status").status_code == 403

    def test_status_requires_login(self, client, live_env):
        live_env.configure()
        response = client.get("/api/v1/integrations/velociraptor/live/status")
        assert response.status_code in {302, 401}


class TestAllowEmptyIngest:
    def test_default_ingest_still_rejects_empty_payload(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            with pytest.raises(VqlIngestError) as excinfo:
                ingest_velociraptor_results(b"", format="jsonl")
            assert excinfo.value.code == "empty_vql_payload"
            with pytest.raises(VqlIngestError):
                ingest_velociraptor_results(b"[]", format="json")
            assert Case.query.count() == 0

    def test_allow_empty_records_zero_row_ingest(self, app, client, analyst_user, temp_upload_dir):
        with app.app_context():
            result = ingest_velociraptor_results(
                b"",
                format="jsonl",
                allow_empty=True,
                upload_dir=temp_upload_dir,
                source="live_api",
                artifact_name="Windows.System.Processes",
                actor_sub="tester",
            )
            assert result["rows"] == 0
            assert result["findings"] == 0
            assert result["artifact"]["size_bytes"] == 0
            assert result["timeline_events"] == 1
            assert result["case"]["title"].startswith("Velociraptor ingestion: Windows.System.Processes")
            audit = AuditLog.query.filter_by(action="velociraptor.ingest").one()
            assert audit.metadata_json["rows"] == 0
            assert audit.metadata_json["findings"] == 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run_cli(args, *, env=None):
    run_env = os.environ.copy()
    for key in (ENV_BINARY, ENV_API_CONFIG, ENV_TIMEOUT):
        run_env.pop(key, None)
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "velociraptor_live.py"), *args],
        capture_output=True,
        env=run_env,
        cwd=str(REPO_ROOT),
        timeout=120,
    )


def _init_cli_db(tmp_path, *, owner="cli_owner", tenant="default"):
    db_path = tmp_path / "live_cli.db"
    db_uri = f"sqlite:///{db_path}"
    engine = create_engine(db_uri)
    db.metadata.create_all(engine)
    engine.dispose()
    if owner:
        with sqlite3.connect(db_path) as connection:
            connection.execute(
                "INSERT INTO users (username, password_hash, role, roles, tenant_id, auth_provider, mfa_enabled) "
                "VALUES (?, ?, 'analyst', '[]', ?, 'local', 0)",
                (owner, "x", tenant),
            )
    return db_path, db_uri


class TestLiveCLI:
    def test_status_needs_no_database(self, live_env, tmp_path):
        fake = live_env.configure()
        result = _run_cli(
            [
                "status",
                "--velociraptor-bin",
                str(fake.script),
                "--api-config",
                str(live_env.api_config),
                "--output",
                str(tmp_path / "status.json"),
            ]
        )
        assert result.returncode == 0, result.stderr.decode()
        assert result.stdout == b""
        payload = json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))
        assert payload["ready"] is True
        assert payload["operations"] == ["query", "hunt", "hunt_results"]

    def test_query_ingests_with_owner_and_env_flags(self, live_env, tmp_path):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        db_path, db_uri = _init_cli_db(tmp_path)
        uploads = tmp_path / "uploads"
        result = _run_cli(
            [
                "query",
                "--db-uri",
                db_uri,
                "--vql",
                "SELECT * FROM info()",
                "--env",
                "Name=WS-042",
                "--artifact",
                "Windows.System.Processes",
                "--client",
                "WS-042",
                "--title",
                "CLI live WS-042",
                "--owner",
                "cli_owner",
                "--upload-dir",
                str(uploads),
            ],
            env={
                ENV_BINARY: str(fake.script),
                ENV_API_CONFIG: str(live_env.api_config),
            },
        )
        assert result.returncode == 0, result.stderr.decode()
        payload = json.loads(result.stdout)
        assert payload["rows"] == 2
        assert payload["findings"] == 1
        assert payload["case"]["title"] == "CLI live WS-042"
        assert payload["live"]["operation"] == "query"
        assert payload["live"]["env_keys"] == ["Name"]
        assert _env_flag(_argv(fake), "Name") == "WS-042"
        assert uploads.is_dir() and len(list(uploads.iterdir())) == 1
        with sqlite3.connect(db_path) as connection:
            assert connection.execute("SELECT COUNT(*) FROM dfir_case").fetchone()[0] == 1
            assert connection.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 1
            actions = [row[0] for row in connection.execute("SELECT action FROM audit_log").fetchall()]
            assert actions.count("velociraptor.live.query") == 1
            assert actions.count("velociraptor.ingest") == 1
            audit = connection.execute(
                "SELECT actor_sub, metadata_json FROM audit_log WHERE action = 'velociraptor.live.query'"
            ).fetchone()
            assert audit[0] == "cli_owner"
            assert json.loads(audit[1])["rows"] == 2
            owner_id = connection.execute("SELECT id FROM users WHERE username = 'cli_owner'").fetchone()[0]
            assert connection.execute("SELECT owner_user_id FROM dfir_case").fetchone()[0] == owner_id

    def test_query_from_file_and_invalid_inputs(self, live_env, tmp_path):
        fake = live_env.configure(stdout=QUERY_STDOUT)
        _, db_uri = _init_cli_db(tmp_path)
        vql_file = tmp_path / "hunt.vql"
        vql_file.write_text("SELECT * FROM info()\n", encoding="utf-8")
        env = {ENV_BINARY: str(fake.script), ENV_API_CONFIG: str(live_env.api_config)}
        ok = _run_cli(
            ["query", "--db-uri", db_uri, "--vql-file", str(vql_file), "--artifact", "Info", "--upload-dir", str(tmp_path / "up")],
            env=env,
        )
        assert ok.returncode == 0, ok.stderr.decode()
        assert json.loads(ok.stdout)["rows"] == 2

        missing_file = _run_cli(
            ["query", "--db-uri", db_uri, "--vql-file", str(tmp_path / "nope.vql")],
            env=env,
        )
        assert missing_file.returncode == 2
        assert "cannot read --vql-file" in missing_file.stderr.decode()

        bad_env = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", "SELECT 1", "--env", "NOT_A_PAIR"],
            env=env,
        )
        assert bad_env.returncode == 2
        assert "--env values must be KEY=VALUE" in bad_env.stderr.decode()

        bad_spec = _run_cli(
            ["hunt", "--db-uri", db_uri, "--artifact", "Generic.Client.Info", "--spec", "{not json"],
            env=env,
        )
        assert bad_spec.returncode == 2
        assert "--spec must be valid JSON" in bad_spec.stderr.decode()

        bad_vql = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", ""],
            env=env,
        )
        assert bad_vql.returncode == 2
        assert "invalid_live_request" in bad_vql.stderr.decode()

    def test_hunt_and_hunt_results_round_trip(self, live_env, tmp_path):
        fake_query = live_env.configure(stdout=QUERY_STDOUT, name="query-fake")
        db_path, db_uri = _init_cli_db(tmp_path)
        env = {ENV_BINARY: str(fake_query.script), ENV_API_CONFIG: str(live_env.api_config)}
        created = _run_cli(
            [
                "query",
                "--db-uri",
                db_uri,
                "--vql",
                "SELECT * FROM info()",
                "--title",
                "CLI round trip",
                "--upload-dir",
                str(tmp_path / "up"),
            ],
            env=env,
        )
        assert created.returncode == 0, created.stderr.decode()
        case_key = json.loads(created.stdout)["case"]["case_key"]

        fake_hunt = live_env.configure(stdout=HUNT_STDOUT, name="hunt-fake")
        env[ENV_BINARY] = str(fake_hunt.script)
        hunt = _run_cli(
            [
                "hunt",
                "--db-uri",
                db_uri,
                "--artifact",
                "Windows.System.Pslist",
                "--description",
                "CLI hunt",
                "--tag",
                "cli",
                "--case-key",
                case_key,
            ],
            env=env,
        )
        assert hunt.returncode == 0, hunt.stderr.decode()
        hunt_payload = json.loads(hunt.stdout)
        assert hunt_payload["hunt"]["hunt_id"] == "H.ABC123DEF"
        assert hunt_payload["hunt"]["paused"] is True
        assert hunt_payload["case_key"] == case_key
        assert hunt_payload["case"]["case_key"] == case_key
        params = json.loads(_env_flag(_argv(fake_hunt), "HuntParams"))
        assert params["pause"] is True
        assert params["artifacts"] == ["Windows.System.Pslist"]
        assert params["tags"] == ["cli"]

        fake_results = live_env.configure(stdout=QUERY_STDOUT, name="results-fake")
        env[ENV_BINARY] = str(fake_results.script)
        results = _run_cli(
            [
                "hunt-results",
                "--db-uri",
                db_uri,
                "--hunt-id",
                "H.ABC123DEF",
                "--artifact",
                "Windows.System.Pslist",
                "--case-key",
                case_key,
                "--upload-dir",
                str(tmp_path / "up"),
            ],
            env=env,
        )
        assert results.returncode == 0, results.stderr.decode()
        results_payload = json.loads(results.stdout)
        assert results_payload["rows"] == 2
        assert results_payload["findings"] == 1
        assert results_payload["live"]["operation"] == "hunt_results"
        assert _env_flag(_argv(fake_results), "HuntId") == "H.ABC123DEF"

        with sqlite3.connect(db_path) as connection:
            events = [
                row[0]
                for row in connection.execute("SELECT event_type FROM timeline_event ORDER BY id").fetchall()
            ]
            assert "velociraptor.hunt.created" in events
            actions = [row[0] for row in connection.execute("SELECT action FROM audit_log").fetchall()]
            assert actions.count("velociraptor.live.hunt") == 1
            assert actions.count("velociraptor.live.hunt_results") == 1
            artifact_sources = [
                row[0]
                for row in connection.execute(
                    "SELECT json_extract(metadata_json, '$.ingest_source') FROM artifact ORDER BY id"
                ).fetchall()
            ]
            assert artifact_sources == ["live_cli", "live_cli"]

    def test_cli_failures_map_to_exit_codes(self, live_env, tmp_path):
        db_path, db_uri = _init_cli_db(tmp_path)
        fake = live_env.configure(stdout=QUERY_STDOUT, stderr="fatal: TLS handshake failed\n", exit_code=7)
        env = {ENV_BINARY: str(fake.script), ENV_API_CONFIG: str(live_env.api_config)}

        missing_cfg = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", "SELECT 1", "--api-config", ""],
            env={ENV_BINARY: str(fake.script)},
        )
        assert missing_cfg.returncode == 3
        assert "velociraptor_not_configured" in missing_cfg.stderr.decode()
        assert "fatal" not in missing_cfg.stderr.decode()

        upstream = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", "SELECT 1", "--verbose"],
            env=env,
        )
        assert upstream.returncode == 5
        stderr = upstream.stderr.decode()
        assert "velociraptor_query_failed" in stderr
        assert "fatal: TLS handshake failed" in stderr

        silent = _run_cli(["query", "--db-uri", db_uri, "--vql", "SELECT 1"], env=env)
        assert silent.returncode == 5
        assert "fatal: TLS handshake failed" not in silent.stderr.decode()

        missing_case = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", "SELECT 1", "--case-key", "CASE-NOPE"],
            env=env,
        )
        assert missing_case.returncode == 3
        assert "case not found" in missing_case.stderr.decode()

        with sqlite3.connect(db_path) as connection:
            connection.execute(
                "INSERT INTO dfir_case (case_key, tenant_id, title, status, severity, schema_version, created_at, updated_at) "
                "VALUES ('CASE-FOREIGN', 'other_tenant', 'Foreign', 'open', 'low', 'forensis-ecs-0.1', "
                "'2026-12-25 00:00:00', '2026-12-25 00:00:00')"
            )
        foreign = _run_cli(
            ["query", "--db-uri", db_uri, "--vql", "SELECT 1", "--case-key", "CASE-FOREIGN", "--tenant", "default"],
            env=env,
        )
        assert foreign.returncode == 3
        assert "case belongs to a different tenant" in foreign.stderr.decode()
