"""Velociraptor live API bridge.

Velociraptor's automation surface is a streaming gRPC API protected by mutual
TLS. The official ``velociraptor`` binary ships its own API client, so Forensis
does not have to vendor the protobuf definitions or a gRPC stack: every live
operation is a headless call to that client::

    velociraptor --api_config <api.config.yaml> query <VQL> --format jsonl [--env K=V]

The API config file carries the client certificate, key and CA created by
``velociraptor config api_client``; the VQL runs on the Velociraptor server and
the results stream back as JSONL. Three operations are exposed:

* ``query``: run an ad-hoc VQL query and ingest the rows with the same parser,
  limits and detection heuristics as the file adapter
  (``forensis.services.velociraptor_ingest``);
* ``hunt``: create a hunt through Velociraptor's ``hunt()`` VQL function;
* ``hunt_results``: read the results of an existing hunt through the
  ``hunt_results()`` VQL plugin and ingest them like a query.

Structured input (artifacts, spec, labels, ...) is serialised to JSON and passed
through VQL environment variables, then decoded with ``parse_json()`` inside a
constant query. Operator values are therefore never interpolated into VQL text.
The ad-hoc ``query`` operation is the exception by definition: the caller
supplies VQL, so it is restricted to Forensis admins and should be backed by a
least-privilege Velociraptor API user.

The subprocess is started without a shell, in a temporary working directory,
with a minimal environment, a hard timeout, a 5 MiB stdout cap and stderr kept
out of API responses (an excerpt is recorded in the audit event on failure).
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Dict, List, Optional, Tuple

import yaml

from forensis.audit import audit_log
from forensis.models import Case, TimelineEvent, db
from forensis.services.velociraptor_ingest import (
    MAX_ARTIFACT_NAME_LENGTH,
    MAX_CLIENT_LENGTH,
    MAX_INPUT_BYTES,
    MAX_TITLE_LENGTH,
    VqlIngestError,
    ingest_velociraptor_results,
    parse_velociraptor_results,
)

# Environment variables read from the Flask config first and then os.environ.
ENV_BINARY = "FORENSIS_VELOCIRAPTOR_BIN"
ENV_API_CONFIG = "FORENSIS_VELOCIRAPTOR_API_CONFIG"
ENV_TIMEOUT = "FORENSIS_VELOCIRAPTOR_TIMEOUT_SECONDS"

DEFAULT_BINARY = "velociraptor"
DEFAULT_TIMEOUT_SECONDS = 60
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 300
# Grace period on top of the VQL timeout so the CLI can flush output and exit.
PROCESS_GRACE_SECONDS = 15

MAX_QUERY_CHARS = 64 * 1024
MAX_OUTPUT_BYTES = MAX_INPUT_BYTES
MAX_STDERR_BYTES = 16 * 1024
MAX_STDERR_EXCERPT = 800
MAX_API_CONFIG_BYTES = 1024 * 1024
MAX_ENV_KEYS = 32
MAX_ENV_KEY_LENGTH = 64
MAX_ENV_VALUE_BYTES = 8 * 1024
MAX_ARTIFACTS = 32
MAX_SPEC_BYTES = 64 * 1024
MAX_LABEL_ITEMS = 32
MAX_LABEL_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 1024
MAX_HUNT_ID_LENGTH = 128
DEFAULT_HUNT_EXPIRES_HOURS = 24
MAX_HUNT_EXPIRES_HOURS = 720
MAX_HUNT_ROWS_RETURNED = 10
MAX_VQL_PREVIEW = 200

# Flag-out values for the child process. No Forensis secrets are forwarded.
_PASSTHROUGH_ENV = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "WINDIR",
    "USERPROFILE",
    "COMSPEC",
    "PATHEXT",
)

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
# Artifact names (and source-qualified names) never need quotes or VQL syntax.
_ARTIFACT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,127}$")
_HUNT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
# Velociraptor's built-in API client exits 0 when the server cancels a timed-out
# query; the timeout is only visible in the streamed log lines on stderr.
_TIMEOUT_MARKERS = (
    "Collection timed out",
    "Query API timeout reached",
    "Timeout Error",
)

_QUERY_KEYS = {"vql", "env", "case_id", "artifact", "client", "title", "timeout_seconds"}
_HUNT_KEYS = {
    "artifacts",
    "spec",
    "description",
    "tags",
    "include_labels",
    "exclude_labels",
    "expires_hours",
    "pause",
    "case_id",
    "timeout_seconds",
}
_HUNT_RESULTS_KEYS = {"hunt_id", "artifact", "source", "case_id", "title", "timeout_seconds"}

# Constant VQL: operator input only reaches the server through HuntParams.
_HUNT_VQL = (
    "LET params = parse_json(data=HuntParams)\n"
    "SELECT hunt(\n"
    "    description=params.description,\n"
    "    artifacts=params.artifacts,\n"
    "    spec=params.spec,\n"
    "    tags=params.tags,\n"
    "    include_labels=params.include_labels,\n"
    "    exclude_labels=params.exclude_labels,\n"
    "    expires=now() + params.expires_seconds,\n"
    "    pause=params.pause\n"
    ") FROM scope()"
)

_PUBLIC_DETAILS = {
    "velociraptor_not_configured": (
        "The Velociraptor live bridge is not configured. Set "
        "FORENSIS_VELOCIRAPTOR_API_CONFIG to a Velociraptor API client config file."
    ),
    "velociraptor_unavailable": (
        "The Velociraptor binary is not available on the Forensis host. "
        "Set FORENSIS_VELOCIRAPTOR_BIN to its path."
    ),
    "velociraptor_config_invalid": (
        "The Velociraptor API config is not a valid API client config (expected "
        "api_connection_string and name); refusing to run the query locally."
    ),
    "invalid_live_request": "The Velociraptor live request is invalid.",
    "velociraptor_timeout": "The Velociraptor query exceeded the configured timeout.",
    "velociraptor_query_failed": (
        "The Velociraptor API query failed. Check the Velociraptor server and the "
        "API client certificate roles."
    ),
    "velociraptor_output_too_large": "The Velociraptor query output exceeded the 5 MiB ingestion limit.",
    "velociraptor_invalid_output": (
        "Velociraptor returned output that could not be parsed as VQL result rows."
    ),
    "velociraptor_hunt_failed": (
        "Velociraptor did not return a hunt id; the hunt was not created. Check the "
        "API client roles and the requested artifacts."
    ),
}

_LIMITATIONS = (
    "Live operations use the official Velociraptor CLI API client (gRPC + mTLS) configured by api.config.yaml; the "
    "Forensis host needs the velociraptor binary and an API client certificate.",
    "Forensis admins can run ad-hoc VQL; the Velociraptor API user's roles are the real permission boundary. "
    "Use a least-privilege API user.",
    "Hunts are created paused by default; pass pause=false to start collection immediately.",
    "Hunt results are read one artifact (and optionally one source) at a time and fetched on demand; "
    "there is no automatic polling or wait.",
    "VFS file downloads and PushEvents event streaming are not exposed by this bridge.",
    "Tests exercise the bridge through a stub CLI; run status and a benign query against your "
    "Velociraptor server before enabling hunts.",
)


class VqlLiveError(ValueError):
    """Raised when a live Velociraptor operation is invalid, unavailable or fails."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "velociraptor_live_failed",
        status_code: int = 502,
        details: Optional[List[str]] = None,
        public_detail: Optional[str] = None,
        stderr_excerpt: str = "",
    ):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.details = list(details or [])
        self.detail = public_detail or _PUBLIC_DETAILS.get(code, "Velociraptor live request failed.")
        self.stderr_excerpt = (stderr_excerpt or "")[:MAX_STDERR_EXCERPT]


@dataclass(frozen=True)
class LiveBridgeConfig:
    """Effective live bridge settings."""

    binary: str = DEFAULT_BINARY
    api_config: str = ""
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS


# ---------------------------------------------------------------------------
# Configuration and status
# ---------------------------------------------------------------------------


def _config_value(source: Any, env_key: str, default: str) -> str:
    if source is not None:
        try:
            value = source.get(env_key)
        except AttributeError:
            value = None
        if value is not None:
            return str(value).strip()
    value = os.environ.get(env_key)
    if value is None:
        return default
    return str(value).strip()


def _clamp_timeout(value: Any) -> int:
    try:
        timeout = int(str(value).strip())
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS
    return max(MIN_TIMEOUT_SECONDS, min(MAX_TIMEOUT_SECONDS, timeout))


def live_bridge_config(source: Any = None) -> LiveBridgeConfig:
    """Resolve the live bridge settings from Flask config, then the environment."""
    binary = _config_value(source, ENV_BINARY, DEFAULT_BINARY) or DEFAULT_BINARY
    api_config = _config_value(source, ENV_API_CONFIG, "")
    timeout = _clamp_timeout(_config_value(source, ENV_TIMEOUT, str(DEFAULT_TIMEOUT_SECONDS)))
    return LiveBridgeConfig(binary=binary, api_config=api_config, timeout_seconds=timeout)


def _resolve_api_config(path_value: str) -> Optional[str]:
    text = str(path_value or "").strip()
    if not text:
        return None
    expanded = os.path.abspath(os.path.expanduser(text))
    if os.path.isfile(expanded):
        return expanded
    return None


def _api_config_is_valid(path: str) -> bool:
    """Verify the file is an API client config, not a server config.

    Velociraptor's CLI runs the query locally when ``--api_config`` does not
    yield a non-empty API client ``name``. Refusing anything that is not clearly
    an API client config keeps live operations from silently executing on the
    Forensis host.
    """
    try:
        if os.path.getsize(path) > MAX_API_CONFIG_BYTES:
            return False
        with open(path, "r", encoding="utf-8") as handle:
            document = yaml.safe_load(handle)
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return False
    if not isinstance(document, dict):
        return False
    connection = document.get("api_connection_string")
    name = document.get("name")
    return (
        isinstance(connection, str)
        and bool(connection.strip())
        and isinstance(name, str)
        and bool(name.strip())
    )


def _resolve_binary(binary: str) -> Optional[str]:
    text = str(binary or "").strip()
    if not text:
        return None
    if os.sep in text or (os.altsep and os.altsep in text):
        expanded = os.path.abspath(os.path.expanduser(text))
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
        return None
    return shutil.which(text)


def live_status(source: Any = None) -> Dict[str, Any]:
    """Return non-sensitive readiness information for the live bridge."""
    config = live_bridge_config(source)
    binary_path = _resolve_binary(config.binary)
    api_config_path = _resolve_api_config(config.api_config)
    api_config_valid = bool(api_config_path and _api_config_is_valid(api_config_path))
    return {
        "ready": bool(binary_path and api_config_valid),
        "binary_configured": bool(config.binary),
        "binary_found": bool(binary_path),
        "api_config_configured": bool(config.api_config),
        "api_config_found": bool(api_config_path),
        "api_config_valid": api_config_valid,
        "timeout_seconds": config.timeout_seconds,
        "operations": ["query", "hunt", "hunt_results"],
        "environment": {
            "binary": ENV_BINARY,
            "api_config": ENV_API_CONFIG,
            "timeout_seconds": ENV_TIMEOUT,
        },
        "limitations": list(_LIMITATIONS),
    }


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _invalid(details: List[str]) -> None:
    raise VqlLiveError("invalid live request", code="invalid_live_request", status_code=400, details=details)


def _validate_keys(payload: Any, allowed: set) -> None:
    if not isinstance(payload, dict):
        _invalid(["request body must be a JSON object"])
    unknown = sorted(set(payload) - allowed)
    if unknown:
        _invalid(["unknown field(s): " + ", ".join(unknown)])


def _parse_optional_string(value: Any, field: str, limit: int) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        _invalid([f"{field} must be a string or null"])
    text = value.strip()
    if not text:
        return None
    if "\x00" in text:
        _invalid([f"{field} must not contain NUL bytes"])
    if len(text) > limit:
        _invalid([f"{field} must be at most {limit} characters"])
    return text


def _parse_case_id(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        _invalid(["case_id must be a positive integer"])
    if isinstance(value, int):
        case_id = value
    elif isinstance(value, str) and value.strip().isdigit():
        case_id = int(value.strip())
    else:
        _invalid(["case_id must be a positive integer"])
    if case_id <= 0:
        _invalid(["case_id must be a positive integer"])
    return case_id


def _parse_timeout(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        _invalid([f"timeout_seconds must be an integer between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"])
    if not MIN_TIMEOUT_SECONDS <= value <= MAX_TIMEOUT_SECONDS:
        _invalid([f"timeout_seconds must be an integer between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"])
    return value


def _parse_env(value: Any) -> Dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        _invalid(["env must be a JSON object of string values"])
    if len(value) > MAX_ENV_KEYS:
        _invalid([f"env must contain at most {MAX_ENV_KEYS} variables"])
    parsed: Dict[str, str] = {}
    for raw_key, raw_value in value.items():
        key = str(raw_key or "").strip()
        if not key or not _ENV_KEY_RE.match(key):
            _invalid(["env keys must be VQL identifiers: letters, digits and underscore, not starting with a digit"])
        if len(key) > MAX_ENV_KEY_LENGTH:
            _invalid([f"env keys must be at most {MAX_ENV_KEY_LENGTH} characters"])
        if isinstance(raw_value, bool):
            converted = "true" if raw_value else "false"
        elif isinstance(raw_value, int):
            converted = str(raw_value)
        elif isinstance(raw_value, float):
            if not math.isfinite(raw_value):
                _invalid([f"env[{key}] must be a finite number"])
            converted = repr(raw_value)
        elif isinstance(raw_value, str):
            converted = raw_value
        else:
            _invalid(
                [
                    f"env[{key}] must be a string, number or boolean; JSON-encode structured "
                    "data and decode it with parse_json() in the VQL"
                ]
            )
        if "\x00" in converted:
            _invalid([f"env[{key}] must not contain NUL bytes"])
        if len(converted.encode("utf-8")) > MAX_ENV_VALUE_BYTES:
            _invalid([f"env[{key}] must be at most {MAX_ENV_VALUE_BYTES} bytes"])
        parsed[key] = converted
    return parsed


def _parse_artifacts(value: Any, field: str = "artifacts") -> List[str]:
    if value is None:
        _invalid([f"{field} is required"])
    if not isinstance(value, (list, tuple)):
        _invalid([f"{field} must be an array of Velociraptor artifact names"])
    if not value:
        _invalid([f"{field} must contain at least one Velociraptor artifact name"])
    if len(value) > MAX_ARTIFACTS:
        _invalid([f"{field} must contain at most {MAX_ARTIFACTS} artifacts"])
    names: List[str] = []
    for raw in value:
        if not isinstance(raw, str):
            _invalid([f"{field} entries must be strings"])
        name = raw.strip()
        if not name or not _ARTIFACT_RE.match(name):
            _invalid([f"{field} entries must be valid Velociraptor artifact names"])
        if name not in names:
            names.append(name)
    return names


def _parse_label_list(value: Any, field: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        _invalid([f"{field} must be an array of strings"])
    if len(value) > MAX_LABEL_ITEMS:
        _invalid([f"{field} must contain at most {MAX_LABEL_ITEMS} items"])
    items: List[str] = []
    for raw in value:
        if not isinstance(raw, str):
            _invalid([f"{field} entries must be strings"])
        text = raw.strip()
        if not text:
            _invalid([f"{field} entries must not be empty"])
        if "\x00" in text:
            _invalid([f"{field} entries must not contain NUL bytes"])
        if len(text) > MAX_LABEL_LENGTH:
            _invalid([f"{field} entries must be at most {MAX_LABEL_LENGTH} characters"])
        if text not in items:
            items.append(text)
    return items


def _parse_spec(value: Any, artifacts: List[str]) -> Dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        _invalid(["spec must be a JSON object keyed by artifact name"])
    parsed: Dict[str, Any] = {}
    for raw_name, params in value.items():
        name = str(raw_name or "").strip()
        if not name or not _ARTIFACT_RE.match(name):
            _invalid(["spec keys must be valid Velociraptor artifact names"])
        if name not in artifacts:
            _invalid([f"spec contains an artifact that is not listed in artifacts: {name}"])
        if params is None:
            params = {}
        if not isinstance(params, dict):
            _invalid([f"spec[{name}] must be a JSON object of artifact parameters"])
        parsed[name] = params
    try:
        encoded = json.dumps(parsed, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        _invalid(["spec must contain JSON-serializable values"])
    if len(encoded.encode("utf-8")) > MAX_SPEC_BYTES:
        _invalid([f"spec must be at most {MAX_SPEC_BYTES} bytes"])
    return parsed


def parse_live_query_request(payload: Any) -> Dict[str, Any]:
    """Validate an ad-hoc live query request."""
    _validate_keys(payload, _QUERY_KEYS)
    vql = payload.get("vql")
    if not isinstance(vql, str) or not vql.strip():
        _invalid(["vql is required and must be a non-empty string"])
    if "\x00" in vql:
        _invalid(["vql must not contain NUL bytes"])
    if len(vql) > MAX_QUERY_CHARS:
        _invalid([f"vql must be at most {MAX_QUERY_CHARS} characters"])
    return {
        "vql": vql,
        "env": _parse_env(payload.get("env")),
        "case_id": _parse_case_id(payload.get("case_id")),
        "artifact": _parse_optional_string(payload.get("artifact"), "artifact", MAX_ARTIFACT_NAME_LENGTH),
        "client": _parse_optional_string(payload.get("client"), "client", MAX_CLIENT_LENGTH),
        "title": _parse_optional_string(payload.get("title"), "title", MAX_TITLE_LENGTH),
        "timeout_seconds": _parse_timeout(payload.get("timeout_seconds")),
    }


def parse_hunt_request(payload: Any) -> Dict[str, Any]:
    """Validate a hunt creation request."""
    _validate_keys(payload, _HUNT_KEYS)
    artifacts = _parse_artifacts(payload.get("artifacts"))
    spec = _parse_spec(payload.get("spec"), artifacts)
    description = _parse_optional_string(payload.get("description"), "description", MAX_DESCRIPTION_LENGTH) or ""
    tags = _parse_label_list(payload.get("tags"), "tags")
    include_labels = _parse_label_list(payload.get("include_labels"), "include_labels")
    exclude_labels = _parse_label_list(payload.get("exclude_labels"), "exclude_labels")
    expires_hours = payload.get("expires_hours", DEFAULT_HUNT_EXPIRES_HOURS)
    if isinstance(expires_hours, bool) or not isinstance(expires_hours, int):
        _invalid([f"expires_hours must be an integer between 1 and {MAX_HUNT_EXPIRES_HOURS}"])
    if not 1 <= expires_hours <= MAX_HUNT_EXPIRES_HOURS:
        _invalid([f"expires_hours must be an integer between 1 and {MAX_HUNT_EXPIRES_HOURS}"])
    pause = payload.get("pause", True)
    if not isinstance(pause, bool):
        _invalid(["pause must be a boolean"])
    return {
        "artifacts": artifacts,
        "spec": spec,
        "description": description,
        "tags": tags,
        "include_labels": include_labels,
        "exclude_labels": exclude_labels,
        "expires_hours": expires_hours,
        "pause": pause,
        "case_id": _parse_case_id(payload.get("case_id")),
        "timeout_seconds": _parse_timeout(payload.get("timeout_seconds")),
    }


def parse_hunt_results_request(payload: Any) -> Dict[str, Any]:
    """Validate a hunt results retrieval request."""
    _validate_keys(payload, _HUNT_RESULTS_KEYS)
    raw_hunt_id = payload.get("hunt_id")
    if not isinstance(raw_hunt_id, str) or not raw_hunt_id.strip():
        _invalid(["hunt_id is required and must be a string"])
    hunt_id = raw_hunt_id.strip()
    if len(hunt_id) > MAX_HUNT_ID_LENGTH or not _HUNT_ID_RE.match(hunt_id):
        _invalid(["hunt_id is not a valid Velociraptor hunt id"])
    artifact = _parse_optional_string(payload.get("artifact"), "artifact", MAX_ARTIFACT_NAME_LENGTH)
    if artifact is not None and not _ARTIFACT_RE.match(artifact):
        _invalid(["artifact must be a valid Velociraptor artifact name"])
    source = _parse_optional_string(payload.get("source"), "source", MAX_ARTIFACT_NAME_LENGTH)
    if source is not None and not _ARTIFACT_RE.match(source):
        _invalid(["source must be a valid Velociraptor artifact source name"])
    if source and not artifact:
        _invalid(["source requires artifact"])
    return {
        "hunt_id": hunt_id,
        "artifact": artifact,
        "source": source,
        "case_id": _parse_case_id(payload.get("case_id")),
        "title": _parse_optional_string(payload.get("title"), "title", MAX_TITLE_LENGTH),
        "timeout_seconds": _parse_timeout(payload.get("timeout_seconds")),
    }


# ---------------------------------------------------------------------------
# Subprocess transport
# ---------------------------------------------------------------------------


def _child_environment() -> Dict[str, str]:
    return {key: os.environ[key] for key in _PASSTHROUGH_ENV if key in os.environ}


def build_query_args(
    config: LiveBridgeConfig,
    vql: str,
    *,
    env_vars: Optional[Dict[str, str]] = None,
    timeout_seconds: Optional[int] = None,
) -> List[str]:
    """Build the headless Velociraptor API client argv (no shell)."""
    binary_path = _resolve_binary(config.binary)
    api_config_path = _resolve_api_config(config.api_config)
    if api_config_path is None:
        raise VqlLiveError(
            "Velociraptor API config is not configured",
            code="velociraptor_not_configured",
            status_code=503,
        )
    if not _api_config_is_valid(api_config_path):
        raise VqlLiveError(
            "Velociraptor API config is not an API client config",
            code="velociraptor_config_invalid",
            status_code=503,
            details=[
                "The API config must be an API client config created by "
                "'velociraptor config api_client' (api_connection_string and name)."
            ],
        )
    if binary_path is None:
        raise VqlLiveError(
            "Velociraptor binary is not available",
            code="velociraptor_unavailable",
            status_code=503,
        )
    effective_timeout = config.timeout_seconds if timeout_seconds is None else timeout_seconds
    if isinstance(effective_timeout, bool) or not isinstance(effective_timeout, int):
        _invalid([f"timeout_seconds must be an integer between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"])
    if not MIN_TIMEOUT_SECONDS <= effective_timeout <= MAX_TIMEOUT_SECONDS:
        _invalid([f"timeout_seconds must be an integer between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"])
    args = [
        binary_path,
        "--api_config",
        api_config_path,
        "query",
        vql,
        "--format",
        "jsonl",
        "--timeout",
        str(effective_timeout),
    ]
    for key, value in (env_vars or {}).items():
        args.append(f"--env={key}={value}")
    return args


def _decode_excerpt(raw: bytes) -> str:
    return raw[:MAX_STDERR_BYTES].decode("utf-8", "replace").strip()


def run_live_query(
    config: LiveBridgeConfig,
    vql: str,
    *,
    env_vars: Optional[Dict[str, str]] = None,
    timeout_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute one VQL query against the Velociraptor API and return raw output.

    The child process runs without a shell in a temporary directory with a
    minimal environment. Non-zero exits, timeouts and oversized output raise
    ``VqlLiveError``; stderr is captured for the audit log but never returned in
    HTTP responses.
    """
    args = build_query_args(config, vql, env_vars=env_vars, timeout_seconds=timeout_seconds)
    # The program to execute is the configured, resolved Velociraptor binary;
    # operator input only travels in the remaining argv tokens (the VQL query
    # and --env flags). Passing ``executable=`` explicitly keeps the trusted
    # program path separate from the data arguments and makes that boundary
    # visible to static analysis.
    executable = _resolve_binary(config.binary)
    if executable is None:
        raise VqlLiveError(
            "Velociraptor binary is not available",
            code="velociraptor_unavailable",
            status_code=503,
        )
    effective_timeout = config.timeout_seconds if timeout_seconds is None else timeout_seconds
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="forensis-velociraptor-") as workdir:
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            try:
                process = subprocess.Popen(
                    args,
                    executable=executable,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout_file,
                    stderr=stderr_file,
                    cwd=workdir,
                    env=_child_environment(),
                )
            except OSError as exc:
                raise VqlLiveError(
                    "unable to start Velociraptor",
                    code="velociraptor_unavailable",
                    status_code=503,
                    details=[f"Could not execute the Velociraptor binary: {exc.strerror or 'start failed'}"],
                ) from exc
            try:
                exit_code = process.wait(timeout=effective_timeout + PROCESS_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:  # pragma: no cover - defensive
                    pass
                raise VqlLiveError(
                    "Velociraptor did not exit before the timeout",
                    code="velociraptor_timeout",
                    status_code=504,
                    details=[f"The Velociraptor client did not exit within {effective_timeout + PROCESS_GRACE_SECONDS} seconds."],
                )
            duration_ms = int((time.monotonic() - started) * 1000)
            stdout_file.seek(0)
            data = stdout_file.read(MAX_OUTPUT_BYTES + 1)
            stderr_file.seek(0)
            stderr_text = _decode_excerpt(stderr_file.read(MAX_STDERR_BYTES))

    if any(marker in stderr_text for marker in _TIMEOUT_MARKERS):
        raise VqlLiveError(
            "Velociraptor reported a collection timeout",
            code="velociraptor_timeout",
            status_code=504,
            details=[f"The VQL query did not complete within {effective_timeout} seconds."],
            stderr_excerpt=stderr_text,
        )
    if exit_code != 0:
        raise VqlLiveError(
            "Velociraptor API query failed",
            code="velociraptor_query_failed",
            status_code=502,
            details=[f"Velociraptor exited with code {exit_code}."],
            stderr_excerpt=stderr_text,
        )
    if len(data) > MAX_OUTPUT_BYTES:
        raise VqlLiveError(
            "Velociraptor query output exceeds the ingestion limit",
            code="velociraptor_output_too_large",
            status_code=413,
            details=[f"Query output exceeds the {MAX_OUTPUT_BYTES} byte ingestion limit."],
            stderr_excerpt=stderr_text,
        )
    return {
        "output": data,
        "stdout_bytes": len(data),
        "stderr_excerpt": stderr_text[:MAX_STDERR_EXCERPT],
        "duration_ms": duration_ms,
        "timeout_seconds": effective_timeout,
        "exit_code": exit_code,
    }


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _actor_context(
    actor: Any,
    actor_sub: Optional[str],
    actor_email: Optional[str],
    tenant_id: Optional[str],
) -> Tuple[str, Optional[str], str]:
    name: Optional[str] = None
    email = actor_email
    tenant = tenant_id
    if actor is not None:
        if isinstance(actor, str):
            name = actor.strip()[:150] or None
        else:
            name = str(getattr(actor, "username", "") or "").strip()[:150] or None
            email = email or getattr(actor, "email", None)
            tenant = tenant or getattr(actor, "tenant_id", None)
    name = name or (str(actor_sub or "").strip()[:150] or None) or "cli"
    return name, email, (str(tenant or "").strip() or "default")


def _resolve_case(case_id: Optional[int], tenant_id: str) -> Optional[Case]:
    if case_id is None:
        return None
    case = db.session.get(Case, int(case_id))
    if case is None:
        raise VqlIngestError(
            "case not found",
            code="case_not_found",
            status_code=404,
            details=["Case not found."],
        )
    if case.tenant_id != tenant_id:
        raise VqlIngestError(
            "case belongs to another tenant",
            code="forbidden",
            status_code=403,
            details=["Forbidden."],
        )
    return case


def _vql_sha256(vql: str) -> str:
    return sha256(vql.encode("utf-8")).hexdigest()


def _audit_live(
    action: str,
    status: str,
    *,
    actor_name: str,
    actor_email: Optional[str],
    tenant_id: str,
    metadata: Dict[str, Any],
    resource_type: Optional[str] = None,
    resource_id: Optional[Any] = None,
) -> None:
    audit_log(
        action,
        status,
        actor_sub=actor_name or "cli",
        actor_email=actor_email,
        tenant_id=tenant_id,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata=metadata,
    )


def _error_metadata(exc: Exception, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {
        "error": getattr(exc, "code", "error"),
        "transport": "velociraptor-cli-api",
    }
    excerpt = getattr(exc, "stderr_excerpt", "") or ""
    if excerpt:
        # Only the audit log sees raw stderr; HTTP responses carry a fixed detail.
        metadata["stderr_preview"] = excerpt[:500]
    if extra:
        metadata.update(extra)
    return metadata


def _hunt_id_from_mapping(mapping: Dict[str, Any]) -> Optional[str]:
    for key in ("HuntId", "hunt_id", "HuntID"):
        value = mapping.get(key)
        if isinstance(value, str) and _HUNT_ID_RE.match(value.strip()):
            return value.strip()
    return None


def _extract_hunt_id(rows: List[Dict[str, Any]]) -> Optional[str]:
    for row in rows:
        if not isinstance(row, dict):
            continue
        found = _hunt_id_from_mapping(row)
        if found:
            return found
        for value in row.values():
            candidate = value
            # Cleaned rows stringify nested objects; recover the HuntId if the
            # hunt() result came back as a nested Request object.
            if isinstance(candidate, str) and candidate.lstrip().startswith("{"):
                try:
                    candidate = json.loads(candidate)
                except ValueError:
                    continue
            if isinstance(candidate, dict):
                found = _hunt_id_from_mapping(candidate)
                if found:
                    return found
    return None


def _parse_live_output(data: bytes) -> Dict[str, Any]:
    """Parse JSONL stdout from Velociraptor, mapping bad upstream output to 502."""
    try:
        return parse_velociraptor_results(data, format="jsonl", allow_empty=True)
    except VqlIngestError as exc:
        if exc.code == "invalid_vql_payload":
            raise VqlLiveError(
                "Velociraptor returned output that could not be parsed",
                code="velociraptor_invalid_output",
                status_code=502,
                details=["Velociraptor output was not valid JSONL."],
            ) from exc
        raise


def _ingest_live_output(data: bytes, **kwargs: Any) -> Dict[str, Any]:
    """Ingest JSONL stdout, mapping malformed upstream output to a 502 error."""
    try:
        return ingest_velociraptor_results(data, format="jsonl", allow_empty=True, **kwargs)
    except VqlIngestError as exc:
        if exc.code == "invalid_vql_payload":
            raise VqlLiveError(
                "Velociraptor returned output that could not be parsed",
                code="velociraptor_invalid_output",
                status_code=502,
                details=["Velociraptor output was not valid JSONL."],
            ) from exc
        raise


def _record_hunt_on_case(
    case: Case,
    request: Dict[str, Any],
    hunt_id: str,
    actor_name: str,
) -> None:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    title = "Velociraptor hunt created: " + ", ".join(request["artifacts"])
    if len(title) > MAX_TITLE_LENGTH:
        title = title[: MAX_TITLE_LENGTH - 3] + "..."
    event = TimelineEvent(
        tenant_id=case.tenant_id,
        case_id=case.id,
        event_type="velociraptor.hunt.created",
        source="velociraptor",
        title=title,
        event_ts=now,
        created_at=now,
    )
    event.set_details(
        {
            "hunt_id": hunt_id,
            "artifacts": list(request["artifacts"]),
            "description": request["description"],
            "tags": list(request["tags"]),
            "include_labels": list(request["include_labels"]),
            "exclude_labels": list(request["exclude_labels"]),
            "pause": request["pause"],
            "expires_hours": request["expires_hours"],
            "live": True,
            "actor": actor_name,
            "source": "velociraptor_live",
        }
    )
    db.session.add(event)
    metadata = dict(case.get_metadata() or {})
    metadata["last_velociraptor_hunt"] = {
        "hunt_id": hunt_id,
        "artifacts": list(request["artifacts"]),
        "paused": request["pause"],
        "expires_hours": request["expires_hours"],
        "created_at": now.isoformat() + "Z",
    }
    case.set_metadata(metadata)
    case.updated_at = now
    db.session.add(case)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise


# ---------------------------------------------------------------------------
# Live operations
# ---------------------------------------------------------------------------


def live_query_and_ingest(
    payload: Any,
    *,
    config: Optional[LiveBridgeConfig] = None,
    actor: Any = None,
    actor_sub: Optional[str] = None,
    actor_email: Optional[str] = None,
    tenant_id: Optional[str] = None,
    upload_dir: Optional[str] = None,
    source: str = "live_api",
) -> Dict[str, Any]:
    """Run an ad-hoc VQL query through the API and ingest its rows."""
    request = parse_live_query_request(payload)
    actor_name, email, tenant = _actor_context(actor, actor_sub, actor_email, tenant_id)
    bridge_config = config or live_bridge_config()
    vql = request["vql"]
    try:
        _resolve_case(request["case_id"], tenant)
        execution = run_live_query(
            bridge_config,
            vql,
            env_vars=request["env"],
            timeout_seconds=request["timeout_seconds"],
        )
        artifact_label = request["artifact"] or "Velociraptor.LiveQuery"
        client_label = request["client"]
        default_title = f"Velociraptor live query: {artifact_label}"
        if client_label:
            default_title = f"{default_title} on {client_label}"
        result = _ingest_live_output(
            execution["output"],
            artifact_name=artifact_label,
            client=client_label,
            case_id=request["case_id"],
            title=request["title"] or default_title[:MAX_TITLE_LENGTH],
            tenant_id=tenant,
            actor=actor,
            actor_sub=actor_name,
            actor_email=email,
            upload_dir=upload_dir,
            source=source,
        )
    except (VqlLiveError, VqlIngestError) as exc:
        _audit_live(
            "velociraptor.live.query",
            "failed",
            actor_name=actor_name,
            actor_email=email,
            tenant_id=tenant,
            metadata=_error_metadata(
                exc,
                {
                    "case_id": request["case_id"],
                    "vql_sha256": _vql_sha256(vql),
                    "vql_chars": len(vql),
                    "vql_preview": vql[:MAX_VQL_PREVIEW],
                    "env_keys": sorted(request["env"]),
                },
            ),
        )
        raise

    live_info = {
        "operation": "query",
        "transport": "velociraptor-cli-api",
        "vql_sha256": _vql_sha256(vql),
        "vql_chars": len(vql),
        "env_keys": sorted(request["env"]),
        "timeout_seconds": execution["timeout_seconds"],
        "duration_ms": execution["duration_ms"],
        "stdout_bytes": execution["stdout_bytes"],
    }
    result["live"] = live_info
    case = result["case"]
    _audit_live(
        "velociraptor.live.query",
        "succeeded",
        actor_name=actor_name,
        actor_email=email,
        tenant_id=tenant,
        resource_type="case",
        resource_id=case["case_key"],
        metadata={
            **live_info,
            "case_id": case["id"],
            "case_key": case["case_key"],
            "artifact": result["artifact_name"],
            "client": result["client"],
            "vql_preview": vql[:MAX_VQL_PREVIEW],
            "rows": result["rows"],
            "findings": result["findings"],
            "timeline_events": result["timeline_events"],
            "ingest_source": source,
        },
    )
    return result


def create_live_hunt(
    payload: Any,
    *,
    config: Optional[LiveBridgeConfig] = None,
    actor: Any = None,
    actor_sub: Optional[str] = None,
    actor_email: Optional[str] = None,
    tenant_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a Velociraptor hunt via the constant ``hunt()`` VQL query."""
    request = parse_hunt_request(payload)
    actor_name, email, tenant = _actor_context(actor, actor_sub, actor_email, tenant_id)
    bridge_config = config or live_bridge_config()
    hunt_params = {
        "description": request["description"],
        "artifacts": list(request["artifacts"]),
        "spec": request["spec"],
        "tags": list(request["tags"]),
        "include_labels": list(request["include_labels"]),
        "exclude_labels": list(request["exclude_labels"]),
        "expires_seconds": request["expires_hours"] * 3600,
        "pause": request["pause"],
    }
    env_vars = {"HuntParams": json.dumps(hunt_params, sort_keys=True, separators=(",", ":"), allow_nan=False)}
    audit_base = {
        "artifacts": list(request["artifacts"]),
        "description": request["description"],
        "tags": list(request["tags"]),
        "include_labels": list(request["include_labels"]),
        "exclude_labels": list(request["exclude_labels"]),
        "pause": request["pause"],
        "expires_hours": request["expires_hours"],
        "spec_artifacts": sorted(request["spec"]),
        "case_id": request["case_id"],
    }
    try:
        case = _resolve_case(request["case_id"], tenant)
        execution = run_live_query(
            bridge_config,
            _HUNT_VQL,
            env_vars=env_vars,
            timeout_seconds=request["timeout_seconds"],
        )
        parsed = _parse_live_output(execution["output"])
        rows = parsed["rows"]
        hunt_id = _extract_hunt_id(rows)
        if hunt_id is None:
            raise VqlLiveError(
                "Velociraptor did not return a hunt id",
                code="velociraptor_hunt_failed",
                status_code=502,
                details=["The hunt() call did not return a HuntId; check the API client roles and artifacts."],
                stderr_excerpt=execution["stderr_excerpt"],
            )
        if case is not None:
            _record_hunt_on_case(case, request, hunt_id, actor_name)
    except (VqlLiveError, VqlIngestError) as exc:
        _audit_live(
            "velociraptor.live.hunt",
            "failed",
            actor_name=actor_name,
            actor_email=email,
            tenant_id=tenant,
            metadata=_error_metadata(
                exc,
                {**audit_base, "vql_sha256": _vql_sha256(_HUNT_VQL), "env_keys": sorted(env_vars)},
            ),
        )
        raise

    live_info = {
        "operation": "hunt",
        "transport": "velociraptor-cli-api",
        "vql_sha256": _vql_sha256(_HUNT_VQL),
        "env_keys": sorted(env_vars),
        "timeout_seconds": execution["timeout_seconds"],
        "duration_ms": execution["duration_ms"],
        "stdout_bytes": execution["stdout_bytes"],
    }
    case_payload = (
        {"id": case.id, "case_key": case.case_key, "tenant_id": case.tenant_id}
        if case is not None
        else None
    )
    _audit_live(
        "velociraptor.live.hunt",
        "succeeded",
        actor_name=actor_name,
        actor_email=email,
        tenant_id=tenant,
        resource_type="case" if case is not None else "velociraptor",
        resource_id=case.case_key if case is not None else hunt_id,
        metadata={**live_info, **audit_base, "hunt_id": hunt_id, "case_key": case.case_key if case else None},
    )
    return {
        "hunt": {
            "hunt_id": hunt_id,
            "paused": request["pause"],
            "artifacts": list(request["artifacts"]),
            "description": request["description"],
            "tags": list(request["tags"]),
            "include_labels": list(request["include_labels"]),
            "exclude_labels": list(request["exclude_labels"]),
            "expires_hours": request["expires_hours"],
            "case_id": request["case_id"],
        },
        "case": case_payload,
        "case_key": case.case_key if case is not None else None,
        "rows": rows[:MAX_HUNT_ROWS_RETURNED],
        "row_count": len(rows),
        "live": live_info,
    }


def live_hunt_results_and_ingest(
    payload: Any,
    *,
    config: Optional[LiveBridgeConfig] = None,
    actor: Any = None,
    actor_sub: Optional[str] = None,
    actor_email: Optional[str] = None,
    tenant_id: Optional[str] = None,
    upload_dir: Optional[str] = None,
    source: str = "live_hunt",
) -> Dict[str, Any]:
    """Read one artifact's hunt results through ``hunt_results()`` and ingest them."""
    request = parse_hunt_results_request(payload)
    actor_name, email, tenant = _actor_context(actor, actor_sub, actor_email, tenant_id)
    bridge_config = config or live_bridge_config()
    env_vars: Dict[str, str] = {"HuntId": request["hunt_id"]}
    vql_args = ["hunt_id=HuntId"]
    if request["artifact"]:
        env_vars["Artifact"] = request["artifact"]
        vql_args.append("artifact=Artifact")
    if request["source"]:
        env_vars["Source"] = request["source"]
        vql_args.append("source=Source")
    vql = "SELECT * FROM hunt_results(" + ", ".join(vql_args) + ")"
    artifact_label = (request["artifact"] or f"Velociraptor.Hunt.{request['hunt_id']}")[:MAX_ARTIFACT_NAME_LENGTH]
    default_title = f"Velociraptor hunt results: {request['hunt_id']}"
    if request["artifact"]:
        default_title = f"{default_title} ({request['artifact']})"
    audit_base = {
        "hunt_id": request["hunt_id"],
        "artifact_filter": request["artifact"],
        "source_filter": request["source"],
        "case_id": request["case_id"],
        "vql_sha256": _vql_sha256(vql),
        "vql_chars": len(vql),
        "env_keys": sorted(env_vars),
    }
    try:
        _resolve_case(request["case_id"], tenant)
        execution = run_live_query(
            bridge_config,
            vql,
            env_vars=env_vars,
            timeout_seconds=request["timeout_seconds"],
        )
        result = _ingest_live_output(
            execution["output"],
            artifact_name=artifact_label,
            case_id=request["case_id"],
            title=request["title"] or default_title[:MAX_TITLE_LENGTH],
            tenant_id=tenant,
            actor=actor,
            actor_sub=actor_name,
            actor_email=email,
            upload_dir=upload_dir,
            source=source,
        )
    except (VqlLiveError, VqlIngestError) as exc:
        _audit_live(
            "velociraptor.live.hunt_results",
            "failed",
            actor_name=actor_name,
            actor_email=email,
            tenant_id=tenant,
            metadata=_error_metadata(exc, audit_base),
        )
        raise

    live_info = {
        "operation": "hunt_results",
        "transport": "velociraptor-cli-api",
        "vql_sha256": _vql_sha256(vql),
        "vql_chars": len(vql),
        "env_keys": sorted(env_vars),
        "timeout_seconds": execution["timeout_seconds"],
        "duration_ms": execution["duration_ms"],
        "stdout_bytes": execution["stdout_bytes"],
    }
    result["live"] = live_info
    case = result["case"]
    _audit_live(
        "velociraptor.live.hunt_results",
        "succeeded",
        actor_name=actor_name,
        actor_email=email,
        tenant_id=tenant,
        resource_type="case",
        resource_id=case["case_key"],
        metadata={
            **live_info,
            **audit_base,
            "case_key": case["case_key"],
            "rows": result["rows"],
            "findings": result["findings"],
            "timeline_events": result["timeline_events"],
            "ingest_source": source,
        },
    )
    return result
