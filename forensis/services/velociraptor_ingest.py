"""Velociraptor VQL result ingestion.

Velociraptor's API bridge is not required to get VQL output into Forensis: the
operator exports query/artifact results (``velociraptor query --format json``,
VQL drilldown exports, or any JSON/JSONL/CSV file) and imports them here. The
import creates (or reuses) a case, stores the original payload as a hashed
artifact, records a completed analysis job, writes suspicious rows as
findings and adds a bounded set of rows to the case timeline.

The file adapter is deliberately strict: oversized payloads, malformed rows,
too many rows/columns and oversized rows are rejected with a clear error
instead of being silently dropped or truncated. See the README for the
accepted document shapes and the limits.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from forensis.audit import audit_log
from forensis.models import (
    AnalysisJob,
    Artifact,
    Case,
    Finding,
    TimelineEvent,
    db,
)
from forensis.services.job_service import build_case_key

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_ROWS = 5000
MAX_COLUMNS = 200
MAX_FIELD_CHARS = 1024
MAX_ROW_TIMELINE_EVENTS = 300
MAX_FINDINGS = 500
MAX_STORED_ROW_BYTES = 4096
MAX_ARTIFACT_NAME_LENGTH = 128
MAX_CLIENT_LENGTH = 128
MAX_TITLE_LENGTH = 255
MAX_FILENAME_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 4000

SUPPORTED_FORMATS = ("json", "jsonl", "csv")

_FORMAT_ALIASES = {
    "json": "json",
    "jsonl": "jsonl",
    "ndjson": "jsonl",
    "json-lines": "jsonl",
    "jsonlines": "jsonl",
    "json_lines": "jsonl",
    "csv": "csv",
}

_MIME_BY_FORMAT = {
    "json": "application/json",
    "jsonl": "application/x-ndjson",
    "csv": "text/csv",
}

_ROW_KEYS = ("rows", "items", "results", "data", "records")
_METADATA_KEYS = {
    "artifact",
    "artifact_name",
    "artifactName",
    "client",
    "client_id",
    "clientId",
    "hostname",
    "host",
    "columns",
    "format",
    "version",
    "generated_at",
    "generatedAt",
    "timestamp",
}
_TITLE_KEYS = (
    "title",
    "Title",
    "name",
    "Name",
    "summary",
    "Summary",
    "message",
    "Message",
    "reason",
    "Reason",
    "description",
    "Description",
)
_DESCRIPTION_KEYS = ("description", "Description", "details", "Details", "message", "Message", "reason", "Reason")
_INDICATOR_KEYS = ("indicator", "Indicator", "rule_id", "RuleId", "ruleId", "Rule", "rule")
_SEVERITY_KEYS = (
    "severity",
    "Severity",
    "level",
    "Level",
    "risk",
    "Risk",
    "risk_level",
    "riskLevel",
    "alert_level",
    "AlertLevel",
    "severity_level",
)
_FLAG_KEYS = (
    "suspicious",
    "Suspicious",
    "is_suspicious",
    "isSuspicious",
    "malicious",
    "Malicious",
    "is_malicious",
    "isMalicious",
    "detected",
    "Detected",
    "hit",
    "Hit",
)
_SCORE_KEYS = ("score", "Score", "risk_score", "riskScore")

_SEVERITY_ALIASES = {
    "info": "info",
    "informational": "info",
    "information": "info",
    "notice": "info",
    "low": "low",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "warn": "medium",
    "high": "high",
    "error": "high",
    "severe": "critical",
    "critical": "critical",
    "urgent": "critical",
}
_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_TRUTHY = {"1", "true", "t", "yes", "y", "on", "high", "critical", "malicious", "suspicious", "detected"}

# Ordered from the highest-impact categories to the lowest so the first
# keyword hit is the most specific signal when several patterns match a row.
_DETECTION_RULES: Tuple[Tuple[str, str, str, "re.Pattern[str]"], ...] = (
    (
        "malware",
        "critical",
        "Ransomware or malware indicator",
        re.compile(
            r"ransomware|ransom note|\.locked\b|vssadmin(?:\.exe)?\s+delete\s+shadows|"
            r"wbadmin\s+delete\s+catalog|cobalt\s*strike|meterpreter|beacon(?:ing)?|webshell|"
            r"mimikatz|sekurlsa|hashdump|procdump[^\n]*lsass|lsass[^\n]*(?:dump|minidump)|kerberoast",
            re.IGNORECASE,
        ),
    ),
    (
        "execution",
        "high",
        "Suspicious command execution",
        re.compile(
            r"powershell(?:\.exe)?\s+[^\n]*(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|"
            r"bypass|downloadstring|frombase64string)|frombase64string|invoke-expression|\biex\s*\(|"
            r"mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?\s+/s\s+/n\s+/u|"
            r"rundll32(?:\.exe)?\s+javascript|wscript(?:\.exe)?\s+[^\n]*\.(?:vbs|js)",
            re.IGNORECASE,
        ),
    ),
    (
        "persistence",
        "high",
        "Persistence mechanism",
        re.compile(
            r"schtasks(?:\.exe)?\s+/create|new-service\b|reg\s+add[^\n]*currentversion\\run\b|"
            r"currentversion\\run\b|startup\s+folder|crontab\s+-",
            re.IGNORECASE,
        ),
    ),
    (
        "defense_evasion",
        "high",
        "Defense evasion",
        re.compile(
            r"disable\s+(?:windows\s+)?defender|set-mppreference[^\n]*disable|amsi\s+bypass|"
            r"net\s+user\s+[^\n]*\/add|wevtutil\s+cl|eventlog\s+clear",
            re.IGNORECASE,
        ),
    ),
    (
        "lateral_movement",
        "high",
        "Lateral movement indicator",
        re.compile(r"psexec|wmic\s+\/node|winrs\b|smbexec|evil-winrm", re.IGNORECASE),
    ),
    (
        "exfiltration",
        "high",
        "Possible data exfiltration",
        re.compile(r"rclone\s+copy|mega(?:sync)?\s|curl\s+[^\n]*(?:-F|-T)\s+[^\n]*(?:@|/)", re.IGNORECASE),
    ),
)


class VqlIngestError(ValueError):
    """Raised when a VQL payload cannot be accepted."""

    def __init__(self, message: str, *, code: str = "invalid_vql_payload", status_code: int = 400, details: Optional[List[str]] = None):
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.details = list(details or [])


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def _clean_text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _slug(value: Any, limit: int = 64) -> str:
    text = re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")
    return (text or "detection")[:limit]


def _truncate(value: str, limit: int) -> Tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:max(0, limit - 3)].rstrip() + "...", True


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return str(value or "").strip().lower() in _TRUTHY


def _detect_format(raw_format: Any, *, filename: Any = None, content_type: Any = None, text: str = "") -> str:
    explicit = str(raw_format or "").strip().lower()
    if explicit:
        fmt = _FORMAT_ALIASES.get(explicit)
        if not fmt:
            raise VqlIngestError(
                "format must be one of: " + ", ".join(SUPPORTED_FORMATS),
                details=["Unsupported VQL format."],
            )
        return fmt
    name = str(filename or "").strip().lower()
    if name.endswith(".jsonl") or name.endswith(".ndjson"):
        return "jsonl"
    if name.endswith(".csv"):
        return "csv"
    if name.endswith(".json"):
        return "json"
    ctype = str(content_type or "").split(";", 1)[0].strip().lower()
    if ctype in {"application/x-ndjson", "application/ndjson", "application/jsonl"}:
        return "jsonl"
    if ctype == "text/csv":
        return "csv"
    if ctype == "application/json":
        return "json"
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("["):
        return "json"
    if stripped.startswith("{"):
        try:
            json.loads(stripped)
        except ValueError:
            return "jsonl"
        return "json"
    lines = text.splitlines()
    if lines and "," in lines[0]:
        return "csv"
    return "jsonl"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def _as_utf8_text(raw: Any) -> Tuple[str, bytes]:
    if isinstance(raw, bytes):
        original_size = len(raw)
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise VqlIngestError("VQL payload must be UTF-8 encoded", details=["Invalid UTF-8 input."]) from exc
    elif isinstance(raw, str):
        original_size = len(raw.encode("utf-8"))
        text = raw
        if text.startswith("\ufeff"):
            text = text[1:]
    else:
        raise VqlIngestError("VQL payload must be text or bytes", details=["Unsupported payload type."])
    if not text.strip():
        raise VqlIngestError("VQL payload is empty", code="empty_vql_payload")
    if original_size > MAX_INPUT_BYTES or len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise VqlIngestError(
            f"VQL payload exceeds the {MAX_INPUT_BYTES} byte limit",
            code="payload_too_large",
            status_code=413,
        )
    return text, text.encode("utf-8")


def _client_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, dict):
        for key in ("hostname", "client_id", "clientId", "fqdn", "id", "name", "host"):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return _clean_text(candidate, MAX_CLIENT_LENGTH)
        return _clean_text(json.dumps(value, sort_keys=True, default=str), MAX_CLIENT_LENGTH)
    return _clean_text(value, MAX_CLIENT_LENGTH) or None


def _envelope_metadata(document: Dict[str, Any]) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {}
    for key in ("artifact", "artifact_name", "artifactName"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            metadata["artifact"] = _clean_text(value, MAX_ARTIFACT_NAME_LENGTH)
            break
    for key in ("client", "client_id", "clientId", "hostname", "host"):
        if key in document:
            client = _client_text(document.get(key))
            if client:
                metadata["client"] = client
                break
    return metadata


def _rows_from_container(container: Any, columns: Any, *, label: str) -> List[Dict[str, Any]]:
    if not isinstance(container, list):
        raise VqlIngestError(f"{label} must be a JSON array", details=["Expected a list of VQL rows."])
    if not container:
        return []
    column_list: Optional[List[str]] = None
    if isinstance(columns, list) and columns and all(isinstance(col, str) for col in columns):
        column_list = [col.strip() for col in columns]
    if all(isinstance(row, list) for row in container):
        if not column_list:
            raise VqlIngestError(
                f"{label} rows are arrays but no column headers were provided",
                details=["Provide a columns array next to the rows."],
            )
        if len(column_list) > MAX_COLUMNS:
            raise VqlIngestError(
                f"{label} has more than {MAX_COLUMNS} columns",
                code="too_many_columns",
                status_code=413,
            )
        rows: List[Dict[str, Any]] = []
        for position, row in enumerate(container):
            if len(row) > len(column_list):
                raise VqlIngestError(
                    f"{label} row {position + 1} has more values than columns",
                    details=["Row/column counts do not match."],
                )
            rows.append({column_list[index]: (row[index] if index < len(row) else None) for index in range(len(column_list))})
        return rows
    rows = []
    for position, row in enumerate(container):
        if not isinstance(row, dict):
            raise VqlIngestError(
                f"{label} row {position + 1} is not a JSON object",
                details=["Every VQL row must be an object with named columns."],
            )
        rows.append(row)
    return rows


def _extract_rows(document: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    if isinstance(document, list):
        return _rows_from_container(document, None, label="payload"), {}
    if not isinstance(document, dict):
        raise VqlIngestError(
            "VQL JSON must be an object or an array of rows",
            details=["Supported inputs: row array, {rows/items/results/data/records}, or a single row object."],
        )
    metadata = _envelope_metadata(document)
    columns = document.get("columns")
    for key in _ROW_KEYS:
        if key in document:
            rows = _rows_from_container(document.get(key), columns, label=key)
            return rows, metadata
    artifacts = document.get("artifacts")
    if isinstance(artifacts, list) and artifacts:
        combined: List[Dict[str, Any]] = []
        names: List[str] = []
        for index, entry in enumerate(artifacts):
            if not isinstance(entry, dict):
                raise VqlIngestError(
                    f"artifacts entry {index + 1} is not a JSON object",
                    details=["Each artifacts entry needs rows/items/results."],
                )
            entry_rows, entry_meta = _extract_rows(entry)
            name = entry_meta.get("artifact") or _clean_text(entry.get("name") or entry.get("artifact") or "", MAX_ARTIFACT_NAME_LENGTH)
            if name:
                names.append(name)
            for row in entry_rows:
                if name and not row.get("_vql_artifact"):
                    row = {**row, "_vql_artifact": name}
                combined.append(row)
        if names and not metadata.get("artifact"):
            metadata["artifact"] = _clean_text(", ".join(dict.fromkeys(names)), MAX_ARTIFACT_NAME_LENGTH)
        if names:
            metadata["artifacts"] = list(dict.fromkeys(names))
        return combined, metadata
    if set(document) and set(document) <= _METADATA_KEYS:
        raise VqlIngestError(
            "VQL JSON object has no rows",
            details=["Add a rows/items/results/data/records array or use the CSV/JSONL formats."],
        )
    # A bare object with no row container is treated as a single VQL row.
    return [document], metadata


def _clean_row(row: Dict[str, Any], *, position: int) -> Tuple[Dict[str, Any], int]:
    if not isinstance(row, dict):
        raise VqlIngestError(
            f"row {position} is not an object",
            details=["Every VQL row must be an object with named columns."],
        )
    if len(row) > MAX_COLUMNS:
        raise VqlIngestError(
            f"row {position} has more than {MAX_COLUMNS} columns",
            code="too_many_columns",
            status_code=413,
        )
    cleaned: Dict[str, Any] = {}
    truncated = 0
    for raw_key, raw_value in row.items():
        key = str(raw_key or "").strip()
        if not key:
            continue
        key = key[:128]
        value = raw_value
        if isinstance(value, str):
            value, was_cut = _truncate(value, MAX_FIELD_CHARS)
            truncated += int(was_cut)
        elif isinstance(value, (dict, list)):
            text = json.dumps(value, sort_keys=True, default=str)
            value, was_cut = _truncate(text, MAX_FIELD_CHARS)
            truncated += int(was_cut)
        elif isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            value = str(value)
        elif value is not None and not isinstance(value, (str, int, float, bool)):
            value, was_cut = _truncate(str(value), MAX_FIELD_CHARS)
            truncated += int(was_cut)
        cleaned[key] = value
    return cleaned, truncated


def _parse_jsonl(text: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    position = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        position += 1
        if position > MAX_ROWS:
            raise VqlIngestError(
                f"VQL payload contains more than {MAX_ROWS} rows",
                code="too_many_rows",
                status_code=413,
            )
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise VqlIngestError(
                f"invalid JSON on JSONL line {line_number}",
                details=["Every non-empty line must be a JSON object."],
            ) from exc
        if not isinstance(row, dict):
            raise VqlIngestError(
                f"JSONL line {line_number} is not a JSON object",
                details=["Every non-empty line must be a JSON object."],
            )
        rows.append(row)
    return rows


def _parse_csv(text: str) -> List[Dict[str, Any]]:
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        header = next(reader, None)
    except csv.Error as exc:
        raise VqlIngestError("invalid CSV payload", details=["The CSV header could not be parsed."]) from exc
    if not header:
        raise VqlIngestError("CSV payload has no header row", details=["Add a header row with column names."])
    columns = [str(item or "").strip() for item in header]
    if len(columns) > MAX_COLUMNS:
        raise VqlIngestError(
            f"CSV payload has more than {MAX_COLUMNS} columns",
            code="too_many_columns",
            status_code=413,
        )
    if any(not column for column in columns):
        raise VqlIngestError("CSV header contains an empty column name", details=["Every CSV column needs a name."])
    lowered = [column.lower() for column in columns]
    if len(set(lowered)) != len(lowered):
        raise VqlIngestError("CSV header contains duplicate column names", details=["Column names must be unique."])
    rows: List[Dict[str, Any]] = []
    try:
        for line_number, values in enumerate(reader, start=2):
            if not values or all(not str(value).strip() for value in values):
                continue
            if len(values) > len(columns):
                raise VqlIngestError(
                    f"CSV row {line_number} has more values than columns",
                    details=["Row and header column counts do not match."],
                )
            if len(rows) >= MAX_ROWS:
                raise VqlIngestError(
                    f"VQL payload contains more than {MAX_ROWS} rows",
                    code="too_many_rows",
                    status_code=413,
                )
            row = {columns[index]: (values[index] if index < len(values) else "") for index in range(len(columns))}
            rows.append(row)
    except csv.Error as exc:
        raise VqlIngestError("invalid CSV payload", details=["A CSV row could not be parsed."]) from exc
    return rows


def parse_velociraptor_results(
    raw: Any,
    *,
    format: Any = None,
    filename: Any = None,
    content_type: Any = None,
    artifact: Any = None,
    client: Any = None,
    allow_empty: bool = False,
) -> Dict[str, Any]:
    """Parse VQL output into cleaned rows plus envelope metadata.

    Raises ``VqlIngestError`` with an HTTP-oriented ``status_code`` and a
    stable ``code`` for every invalid or oversized input. ``allow_empty`` is
    used by the live bridge: a live query that legitimately returns zero rows
    is still recorded as an artifact/job instead of being rejected.
    """
    try:
        text, raw_bytes = _as_utf8_text(raw)
    except VqlIngestError as exc:
        if allow_empty and exc.code == "empty_vql_payload":
            text, raw_bytes = "", b""
        else:
            raise
    fmt = _detect_format(format, filename=filename, content_type=content_type, text=text)
    metadata: Dict[str, Any] = {}
    if fmt == "json":
        try:
            document = json.loads(text)
        except ValueError as exc:
            raise VqlIngestError(
                "invalid JSON payload",
                details=["The payload is not valid JSON."],
            ) from exc
        raw_rows, metadata = _extract_rows(document)
    elif fmt == "jsonl":
        raw_rows = _parse_jsonl(text)
    else:
        raw_rows = _parse_csv(text)

    if len(raw_rows) > MAX_ROWS:
        raise VqlIngestError(
            f"VQL payload contains more than {MAX_ROWS} rows",
            code="too_many_rows",
            status_code=413,
        )

    rows: List[Dict[str, Any]] = []
    truncated_fields = 0
    skipped_rows = 0
    for position, raw_row in enumerate(raw_rows, start=1):
        cleaned, truncated = _clean_row(raw_row, position=position)
        truncated_fields += truncated
        if not cleaned:
            skipped_rows += 1
            continue
        rows.append(cleaned)
    if not rows and not allow_empty:
        raise VqlIngestError("VQL payload contains no usable rows", details=["Rows were empty or contained no columns."])

    artifact_name = _clean_text(artifact, MAX_ARTIFACT_NAME_LENGTH) or metadata.get("artifact") or "VQL"
    client_name = _client_text(client) or metadata.get("client")
    return {
        "rows": rows,
        "metadata": {
            "format": fmt,
            "artifact": artifact_name,
            "client": client_name,
            "filename": _clean_text(filename, MAX_FILENAME_LENGTH) or None,
            "artifacts": metadata.get("artifacts") or [],
            "rows": len(rows),
            "declared_rows": len(raw_rows),
            "skipped_rows": skipped_rows,
            "truncated_fields": truncated_fields,
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "size_bytes": len(raw_bytes),
        },
        "_content_bytes": raw_bytes,
    }


# ---------------------------------------------------------------------------
# Detection heuristics
# ---------------------------------------------------------------------------


def _explicit_severity(row: Dict[str, Any]) -> Optional[str]:
    for key in _SEVERITY_KEYS:
        if key not in row:
            continue
        text = str(row.get(key) or "").strip().lower()
        if text in _SEVERITY_ALIASES:
            return _SEVERITY_ALIASES[text]
    return None


def _explicit_flag(row: Dict[str, Any]) -> bool:
    return any(_truthy(row.get(key)) for key in _FLAG_KEYS if key in row)


def _haystack(row: Dict[str, Any]) -> str:
    parts = []
    for value in row.values():
        if value is None:
            continue
        if isinstance(value, str):
            parts.append(value)
        else:
            parts.append(str(value))
    return " ".join(parts)


def _row_title(row: Dict[str, Any], fallback: str) -> str:
    for key in _TITLE_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return _clean_text(value, MAX_TITLE_LENGTH)
    return _clean_text(fallback, MAX_TITLE_LENGTH)


def _row_indicator(row: Dict[str, Any], rule_label: Optional[str]) -> str:
    for key in _INDICATOR_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return _clean_text(value, 255)
    suffix = _slug(rule_label or "detection")
    return f"velociraptor:{suffix}"[:255]


def _row_score(row: Dict[str, Any]) -> int:
    for key in _SCORE_KEYS:
        value = row.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return max(0, min(100, int(value)))
        if isinstance(value, str):
            try:
                return max(0, min(100, int(float(value))))
            except ValueError:
                continue
    return 0


def _bounded_row(row: Dict[str, Any]) -> Tuple[Any, bool]:
    try:
        serialized = json.dumps(row, sort_keys=True, default=str)
    except (TypeError, ValueError):
        serialized = str(row)
    if len(serialized.encode("utf-8")) <= MAX_STORED_ROW_BYTES:
        return row, False
    preview = serialized[:MAX_STORED_ROW_BYTES]
    return {"_truncated": True, "preview": preview}, True


def detect_row(
    row: Dict[str, Any],
    *,
    artifact_name: str,
    row_index: int,
) -> Optional[Dict[str, Any]]:
    """Return a finding candidate for one VQL row, or ``None``.

    A row becomes a finding when it carries an explicit medium/high/critical
    severity, an explicit suspicious/detected flag, or text matching one of the
    documented behavioural indicators. Rows without those signals stay in the
    artifact and timeline only.
    """
    explicit = _explicit_severity(row)
    flagged = _explicit_flag(row)
    haystack = _haystack(row)
    best: Optional[Dict[str, str]] = None
    matched: List[Dict[str, str]] = []
    for category, severity, label, pattern in _DETECTION_RULES:
        if pattern.search(haystack):
            match = {"category": category, "severity": severity, "label": label}
            matched.append(match)
            if best is None or _SEVERITY_RANK[severity] > _SEVERITY_RANK[best["severity"]]:
                best = match
    severity = explicit if explicit in _SEVERITY_RANK else "info"
    if flagged:
        severity = "high" if _SEVERITY_RANK[severity] < _SEVERITY_RANK["high"] else severity
    if best and _SEVERITY_RANK[best["severity"]] > _SEVERITY_RANK[severity]:
        severity = best["severity"]
    if best is None and not flagged and _SEVERITY_RANK.get(severity, 0) < _SEVERITY_RANK["medium"]:
        return None

    category = best["category"] if best else "alert"
    rule_label = best["label"] if best else None
    title_fallback = (
        f"{rule_label}: {artifact_name}" if rule_label else f"Velociraptor detection: {artifact_name}"
    )
    title = _row_title(row, title_fallback)
    description = None
    for key in _DESCRIPTION_KEYS:
        value = row.get(key)
        if isinstance(value, str) and value.strip() and _clean_text(value, MAX_TITLE_LENGTH) != title:
            description = _truncate(value.strip(), MAX_DESCRIPTION_LENGTH)[0]
            break
    if not description:
        description = _truncate(json.dumps(row, sort_keys=True, default=str), MAX_DESCRIPTION_LENGTH)[0]
    bounded, row_truncated = _bounded_row(row)
    return {
        "category": category,
        "severity": severity,
        "indicator": _row_indicator(row, rule_label),
        "title": title,
        "description": description,
        "score": _row_score(row),
        "event_ref": f"row:{row_index}",
        "raw": {
            "source": "velociraptor_vql",
            "artifact": artifact_name,
            "row_index": row_index,
            "row": bounded,
            "row_truncated": row_truncated,
            "matched_rules": matched,
            "explicit_severity": explicit,
            "flagged": flagged,
        },
    }


# ---------------------------------------------------------------------------
# Ingestion
# ---------------------------------------------------------------------------


def _safe_filename_component(value: Any, fallback: str, limit: int = 80) -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value or "")).strip("-._")
    return (text or fallback)[:limit]


def _default_upload_dir() -> str:
    configured = (os.getenv("FORENSIS_UPLOAD_DIR", "") or "").strip()
    if configured:
        return configured
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    return os.path.join(repo_root, "uploads")


def _unique_path(directory: str, stem: str, extension: str) -> str:
    candidate = os.path.join(directory, f"{stem}.{extension}")
    counter = 2
    while os.path.exists(candidate):
        candidate = os.path.join(directory, f"{stem}-{counter}.{extension}")
        counter += 1
    return candidate


def _write_artifact_file(directory: str, stem: str, extension: str, data: bytes) -> str:
    os.makedirs(directory, exist_ok=True)
    path = _unique_path(directory, stem, extension)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


def ingest_velociraptor_results(
    raw: Any,
    *,
    format: Any = None,
    filename: Any = None,
    content_type: Any = None,
    case_id: Any = None,
    artifact_name: Any = None,
    client: Any = None,
    title: Any = None,
    tenant_id: Any = None,
    actor: Any = None,
    actor_user_id: Any = None,
    actor_sub: Optional[str] = None,
    actor_email: Optional[str] = None,
    upload_dir: Optional[str] = None,
    source: str = "api",
    allow_empty: bool = False,
) -> Dict[str, Any]:
    """Import VQL results into a case and return a JSON-serializable summary.

    The caller must invoke this inside a Flask application context. ``actor``
    may be a ``User`` object (HTTP API) or omitted for the CLI, in which case
    ``actor_user_id``/``actor_sub`` are used.
    """
    parsed = parse_velociraptor_results(
        raw,
        format=format,
        filename=filename,
        content_type=content_type,
        artifact=artifact_name,
        client=client,
        allow_empty=allow_empty,
    )
    meta = parsed["metadata"]
    rows = parsed["rows"]
    payload_bytes = parsed.pop("_content_bytes", None)
    if payload_bytes is None:
        payload_bytes = raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
    fmt = meta["format"]
    resolved_artifact = meta["artifact"]
    resolved_client = meta.get("client")
    input_sha = meta["sha256"]

    actor_username = None
    if actor is not None and not isinstance(actor, str):
        actor_user_id = actor_user_id or getattr(actor, "id", None)
        actor_username = getattr(actor, "username", None)
        actor_email = actor_email or getattr(actor, "email", None)
        tenant_id = tenant_id or getattr(actor, "tenant_id", None)
    elif isinstance(actor, str):
        actor_username = actor
    if actor_username and not actor_sub:
        actor_sub = actor_username

    # Pre-compute detections so the auto-created case can carry the highest
    # severity and the job summary has accurate counts before any write.
    detections: List[Tuple[int, Dict[str, Any]]] = []
    detections_truncated = False
    for index, row in enumerate(rows, start=1):
        candidate = detect_row(row, artifact_name=resolved_artifact, row_index=index)
        if candidate is None:
            continue
        if len(detections) >= MAX_FINDINGS:
            detections_truncated = True
            continue
        detections.append((index, candidate))

    tenant = str(tenant_id or "default")
    resolved_upload_dir = upload_dir or _default_upload_dir()
    extension = "ndjson" if fmt == "jsonl" else fmt
    now = _naive_utc(_now_utc())

    created_case = False
    artifact_path: Optional[str] = None
    try:
        case: Optional[Case] = None
        if case_id is not None:
            try:
                case = db.session.get(Case, int(case_id))
            except (TypeError, ValueError):
                raise VqlIngestError("case_id must be an integer", details=["Invalid case_id."])
            if case is None:
                raise VqlIngestError("case not found", code="case_not_found", status_code=404)
            if case.tenant_id != tenant:
                raise VqlIngestError("case belongs to another tenant", code="forbidden", status_code=403)
        else:
            highest = "low"
            for _, candidate in detections:
                if _SEVERITY_RANK[candidate["severity"]] > _SEVERITY_RANK[highest]:
                    highest = candidate["severity"]
            default_title = f"Velociraptor ingestion: {resolved_artifact}"
            if resolved_client:
                default_title = f"Velociraptor ingestion: {resolved_artifact} on {resolved_client}"
            case = Case(
                case_key=build_case_key("VR"),
                tenant_id=tenant,
                title=_clean_text(title, MAX_TITLE_LENGTH) or _clean_text(default_title, MAX_TITLE_LENGTH),
                description=(
                    f"VQL results imported from {meta.get('filename') or 'inline content'} "
                    f"({fmt.upper()}, {len(rows)} rows, {len(detections)} findings)."
                ),
                status="open",
                severity=highest,
                owner_user_id=actor_user_id,
            )
            case.set_metadata(
                {
                    "source": "velociraptor_ingest",
                    "artifact": resolved_artifact,
                    "client": resolved_client,
                    "format": fmt,
                    "rows": len(rows),
                    "findings": len(detections),
                    "input_sha256": input_sha,
                }
            )
            db.session.add(case)
            db.session.flush()
            created_case = True

        safe_stem = f"vr-{_safe_filename_component(case.case_key, f'case-{case.id}', limit=48)}-{input_sha[:12]}"
        artifact_path = _write_artifact_file(resolved_upload_dir, safe_stem, extension, payload_bytes)
        resolved_size = os.path.getsize(artifact_path)
        artifact_filename = _clean_text(
            f"{_safe_filename_component(meta.get('filename'), resolved_artifact, limit=120)}"
            if meta.get("filename")
            else f"{safe_stem}.{extension}",
            MAX_FILENAME_LENGTH,
        )
        artifact = Artifact(
            tenant_id=case.tenant_id,
            case_id=case.id,
            uploaded_by_user_id=actor_user_id,
            artifact_type="velociraptor_vql",
            filename=artifact_filename,
            storage_backend="local",
            storage_path=artifact_path,
            mime_type=_MIME_BY_FORMAT.get(fmt, "application/octet-stream"),
            size_bytes=resolved_size,
            sha256=input_sha,
            created_at=now,
        )
        artifact.set_metadata(
            {
                "source": "velociraptor_ingest",
                "ingest_source": source,
                "artifact": resolved_artifact,
                "client": resolved_client,
                "format": fmt,
                "rows": len(rows),
                "declared_rows": meta["declared_rows"],
                "skipped_rows": meta["skipped_rows"],
                "truncated_fields": meta["truncated_fields"],
                "original_filename": meta.get("filename"),
                "input_sha256": input_sha,
            }
        )
        db.session.add(artifact)
        db.session.flush()

        timeline_events = 0
        job = AnalysisJob(
            tenant_id=case.tenant_id,
            case_id=case.id,
            artifact_id=artifact.id,
            submitted_by_user_id=actor_user_id,
            job_type="velociraptor",
            queue_name="velociraptor",
            state="succeeded",
            stage="complete",
            progress=100,
            created_at=now,
            started_at=now,
            finished_at=now,
            updated_at=now,
        )
        job.set_result_summary(
            {
                "artifact": resolved_artifact,
                "client": resolved_client,
                "format": fmt,
                "rows": len(rows),
                "findings": len(detections),
                "timeline_rows": min(len(rows), MAX_ROW_TIMELINE_EVENTS),
                "detections_truncated": detections_truncated,
                "input_sha256": input_sha,
            }
        )
        db.session.add(job)
        db.session.flush()

        for row_index, candidate in detections:
            finding = Finding(
                tenant_id=case.tenant_id,
                case_id=case.id,
                analysis_job_id=job.id,
                source_type="velociraptor",
                category=candidate["category"],
                severity=candidate["severity"],
                indicator=candidate["indicator"],
                title=candidate["title"],
                description=candidate["description"],
                score=candidate["score"],
                event_ref=candidate["event_ref"],
                status="open",
                created_at=now,
                updated_at=now,
            )
            finding.set_raw({**candidate["raw"], "artifact_sha256": input_sha, "row_index": row_index})
            db.session.add(finding)

        summary_event = TimelineEvent(
            tenant_id=case.tenant_id,
            case_id=case.id,
            analysis_job_id=job.id,
            event_type="velociraptor.ingest",
            source="velociraptor",
            title=_clean_text(
                f"Velociraptor VQL ingested: {resolved_artifact} ({len(rows)} rows, {len(detections)} findings)",
                MAX_TITLE_LENGTH,
            ),
            event_ts=now,
            created_at=now,
        )
        summary_event.set_details(
            {
                "artifact": resolved_artifact,
                "client": resolved_client,
                "format": fmt,
                "rows": len(rows),
                "findings": len(detections),
                "detections_truncated": detections_truncated,
                "timeline_rows": min(len(rows), MAX_ROW_TIMELINE_EVENTS),
                "artifact_id": artifact.id,
                "artifact_sha256": input_sha,
                "job_id": job.id,
                "source": "velociraptor_ingest",
            }
        )
        db.session.add(summary_event)
        timeline_events += 1

        for row_index, row in enumerate(rows[:MAX_ROW_TIMELINE_EVENTS], start=1):
            bounded, row_truncated = _bounded_row(row)
            event = TimelineEvent(
                tenant_id=case.tenant_id,
                case_id=case.id,
                analysis_job_id=job.id,
                event_type="velociraptor.vql.row",
                source="velociraptor",
                title=_row_title(row, f"{resolved_artifact} row {row_index}"),
                event_ts=now,
                created_at=now,
            )
            event.set_details(
                {
                    "artifact": resolved_artifact,
                    "client": resolved_client,
                    "row_index": row_index,
                    "row": bounded,
                    "row_truncated": row_truncated,
                    "artifact_sha256": input_sha,
                }
            )
            db.session.add(event)
            timeline_events += 1

        existing_metadata = dict(case.get_metadata() or {})
        existing_metadata["last_velociraptor_ingest"] = {
            "artifact": resolved_artifact,
            "client": resolved_client,
            "format": fmt,
            "rows": len(rows),
            "findings": len(detections),
            "artifact_id": artifact.id,
            "job_id": job.id,
            "input_sha256": input_sha,
            "ingested_at": now.isoformat() + "Z",
        }
        case.set_metadata(existing_metadata)
        case.updated_at = now
        db.session.add(case)
        db.session.commit()
    except VqlIngestError:
        db.session.rollback()
        if artifact_path and os.path.exists(artifact_path):
            try:
                os.unlink(artifact_path)
            except OSError:
                pass
        raise
    except Exception:
        db.session.rollback()
        if artifact_path and os.path.exists(artifact_path):
            try:
                os.unlink(artifact_path)
            except OSError:
                pass
        raise

    by_severity = {severity: 0 for severity in ("info", "low", "medium", "high", "critical")}
    for _, candidate in detections:
        by_severity[candidate["severity"]] += 1

    summary = {
        "case": {
            "id": case.id,
            "case_key": case.case_key,
            "title": case.title,
            "severity": case.severity,
            "tenant_id": case.tenant_id,
            "created": created_case,
        },
        "artifact": {
            "id": artifact.id,
            "artifact_type": artifact.artifact_type,
            "filename": artifact.filename,
            "sha256": artifact.sha256,
            "size_bytes": artifact.size_bytes,
        },
        "job": {
            "id": job.id,
            "job_type": job.job_type,
            "state": job.state,
            "stage": job.stage,
        },
        "format": fmt,
        "artifact_name": resolved_artifact,
        "client": resolved_client,
        "rows": len(rows),
        "findings": len(detections),
        "timeline_events": timeline_events,
        "timeline_row_events": min(len(rows), MAX_ROW_TIMELINE_EVENTS),
        "detections_truncated": detections_truncated,
        "by_severity": by_severity,
        "by_status": {"open": len(detections)},
        "skipped_rows": meta["skipped_rows"],
        "truncated_fields": meta["truncated_fields"],
        "input_sha256": input_sha,
        "source": source,
    }
    audit_log(
        "velociraptor.ingest",
        "succeeded",
        actor_sub=actor_sub or actor_username or "cli",
        actor_email=actor_email,
        tenant_id=tenant,
        resource_type="case",
        resource_id=case.case_key,
        metadata={
            "case_id": case.id,
            "artifact": resolved_artifact,
            "client": resolved_client,
            "format": fmt,
            "rows": len(rows),
            "findings": len(detections),
            "detections_truncated": detections_truncated,
            "artifact_id": artifact.id,
            "artifact_sha256": input_sha,
            "job_id": job.id,
            "ingest_source": source,
        },
    )
    return summary
