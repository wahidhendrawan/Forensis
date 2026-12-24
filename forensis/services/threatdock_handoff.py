"""ThreatDock case-handoff receiver.

ThreatDock delivers a ``threatdock.case.handoff`` envelope that wraps a
``security-findings`` v0.1 bundle. This module validates the envelope, creates
one Forensis case per handoff, stores the original envelope as a hashed
artifact (evidence chain of custody), imports bundle findings into the triage
lifecycle and records the handoff in the case timeline and audit log.

The receiver is intentionally transport-agnostic: the HTTP route authenticates
the caller and passes the raw bytes here, and the same function can be used
from tests or an offline adapter. Contract details and limits are documented in
the README.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.exc import IntegrityError

from forensis.audit import audit_log
from forensis.models import (
    AnalysisJob,
    Artifact,
    Case,
    DEFAULT_TENANT_ID,
    FINDING_STATUSES,
    Finding,
    TimelineEvent,
    db,
)

SCHEMA_VERSION = "0.1"
EXPECTED_EVENT = "threatdock.case.handoff"
TOOL_NAME = "Forensis"
TOOL_VERSION = "2.0.0"
TOOL_URL = "https://github.com/wahidhendrawan/Forensis"

MAX_HANDOFF_BYTES = 10 * 1024 * 1024
MAX_HANDOFF_FINDINGS = 500
MAX_HANDOFF_EVIDENCE = 1000
MAX_CASE_KEY_LENGTH = 64
MAX_TITLE_LENGTH = 255
MAX_HANDOFF_TITLE_LENGTH = 200
MAX_HANDOFF_NOTES_LENGTH = 2000
MAX_DESCRIPTION_LENGTH = 8192
MAX_REMEDIATION_LENGTH = 8192
MAX_ASSET_ID_LENGTH = 1024

SEVERITIES = ("info", "low", "medium", "high", "critical")
CATEGORIES = (
    "audit",
    "configuration",
    "vulnerability",
    "malware",
    "secret",
    "supply_chain",
    "alert",
    "other",
)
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
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_ASSET_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_HASH_RE = re.compile(r"^(sha256|sha512|sha1|md5):[0-9a-f]+$")
_CASE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

_ALLOWED_ASSET_KEYS = {"type", "id", "name", "location"}
_ALLOWED_SOURCE_KEYS = {"tool", "version", "url"}
_ALLOWED_FINDING_KEYS = {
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
_ALLOWED_EVIDENCE_KEYS = {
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


class HandoffValidationError(ValueError):
    """Raised when a handoff envelope or bundle violates the contract."""

    def __init__(self, details: List[str], message: str = "Invalid ThreatDock handoff", *, code: str = "invalid_handoff", status_code: int = 400):
        super().__init__(message)
        self.details = list(details or [])
        self.code = code
        self.status_code = status_code


class HandoffConflictError(RuntimeError):
    """Raised when the handoff case key already exists."""

    def __init__(self, case_key: str, existing_case_id: Optional[int] = None):
        super().__init__(f"case {case_key} already exists")
        self.case_key = case_key
        self.existing_case_id = existing_case_id
        self.code = "case_exists"
        self.status_code = 409


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_id(value: Any, *, limit: int = 256) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= limit and bool(_ID_RE.match(value))


def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise HandoffValidationError([f"{field} must be an RFC 3339 timestamp"])
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise HandoffValidationError([f"{field} must be an RFC 3339 timestamp"]) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _validate_asset(asset: Any, field: str) -> List[str]:
    errors: List[str] = []
    if not isinstance(asset, dict):
        return [f"{field} must be an object"]
    unknown = set(asset) - _ALLOWED_ASSET_KEYS
    if unknown:
        errors.append(f"{field} has unknown field(s): {', '.join(sorted(unknown))}")
    if not isinstance(asset.get("type"), str) or not _ASSET_TYPE_RE.match(asset.get("type") or "") or len(asset["type"]) > 64:
        errors.append(f"{field}.type must be a lower-case token")
    if not isinstance(asset.get("id"), str) or not (1 <= len(asset.get("id") or "") <= MAX_ASSET_ID_LENGTH):
        errors.append(f"{field}.id must be a string of 1-{MAX_ASSET_ID_LENGTH} characters")
    if "name" in asset and (not isinstance(asset["name"], str) or not (1 <= len(asset["name"]) <= 512)):
        errors.append(f"{field}.name must be a string of 1-512 characters")
    if "location" in asset and (not isinstance(asset["location"], str) or not (1 <= len(asset["location"]) <= MAX_ASSET_ID_LENGTH)):
        errors.append(f"{field}.location must be a string of 1-{MAX_ASSET_ID_LENGTH} characters")
    return errors


def _validate_source(source: Any, field: str) -> List[str]:
    errors: List[str] = []
    if not isinstance(source, dict):
        return [f"{field} must be an object"]
    unknown = set(source) - _ALLOWED_SOURCE_KEYS
    if unknown:
        errors.append(f"{field} has unknown field(s): {', '.join(sorted(unknown))}")
    if not isinstance(source.get("tool"), str) or not (1 <= len(source.get("tool") or "") <= 128):
        errors.append(f"{field}.tool must be a string of 1-128 characters")
    if "version" in source and (not isinstance(source["version"], str) or not (1 <= len(source["version"]) <= 64)):
        errors.append(f"{field}.version must be a string of 1-64 characters")
    if "url" in source:
        url = source["url"]
        if not isinstance(url, str) or len(url) > 2048 or not url.startswith(("http://", "https://")):
            errors.append(f"{field}.url must be an http(s) URL")
    return errors


def _validate_bundle(bundle: Any) -> Tuple[Dict[str, Any], List[str]]:
    errors: List[str] = []
    if not isinstance(bundle, dict):
        return {}, ["bundle must be an object"]
    if bundle.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"bundle.schema_version must be {SCHEMA_VERSION!r}")
    source_errors = _validate_source(bundle.get("source"), "bundle.source")
    errors.extend(source_errors)
    try:
        _parse_timestamp(bundle.get("generated_at"), "bundle.generated_at")
    except HandoffValidationError as exc:
        errors.extend(exc.details)
    if "attributes" in bundle and not isinstance(bundle["attributes"], dict):
        errors.append("bundle.attributes must be an object")

    findings = bundle.get("findings")
    evidence = bundle.get("evidence")
    if not isinstance(findings, list):
        errors.append("bundle.findings must be an array")
        findings = []
    if not isinstance(evidence, list):
        errors.append("bundle.evidence must be an array")
        evidence = []
    if len(findings) > MAX_HANDOFF_FINDINGS:
        raise HandoffValidationError(
            [f"bundle.findings supports at most {MAX_HANDOFF_FINDINGS} records per handoff"],
            code="too_many_findings",
            status_code=413,
        )
    if len(evidence) > MAX_HANDOFF_EVIDENCE:
        raise HandoffValidationError(
            [f"bundle.evidence supports at most {MAX_HANDOFF_EVIDENCE} records per handoff"],
            code="too_many_evidence",
            status_code=413,
        )

    evidence_ids: List[str] = []
    for index, record in enumerate(evidence):
        field = f"bundle.evidence[{index}]"
        if not isinstance(record, dict):
            errors.append(f"{field} must be an object")
            continue
        unknown = set(record) - _ALLOWED_EVIDENCE_KEYS
        if unknown:
            errors.append(f"{field} has unknown field(s): {', '.join(sorted(unknown))}")
        if record.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"{field}.schema_version must be {SCHEMA_VERSION!r}")
        if not _valid_id(record.get("id")):
            errors.append(f"{field}.id is invalid")
        else:
            if record["id"] in evidence_ids:
                errors.append(f"{field}.id duplicates {record['id']!r}")
            evidence_ids.append(record["id"])
        if record.get("kind") not in EVIDENCE_KINDS:
            errors.append(f"{field}.kind must be one of: {', '.join(sorted(EVIDENCE_KINDS))}")
        if not isinstance(record.get("source_tool"), str) or not (1 <= len(record.get("source_tool") or "") <= 128):
            errors.append(f"{field}.source_tool must be a string of 1-128 characters")
        try:
            _parse_timestamp(record.get("collected_at"), f"{field}.collected_at")
        except HandoffValidationError as exc:
            errors.extend(exc.details)
        if not isinstance(record.get("summary"), str) or not (1 <= len(record.get("summary") or "") <= 2048):
            errors.append(f"{field}.summary must be a string of 1-2048 characters")
        errors.extend(_validate_asset(record.get("asset"), f"{field}.asset"))
        if "content" in record and not isinstance(record["content"], str):
            errors.append(f"{field}.content must be a string")
        if "hash" in record and (not isinstance(record["hash"], str) or not _HASH_RE.match(record["hash"])):
            errors.append(f"{field}.hash must look like <algorithm>:<hex>")
        if "size_bytes" in record and (not _is_int(record["size_bytes"]) or record["size_bytes"] < 0):
            errors.append(f"{field}.size_bytes must be a non-negative integer")
        if "metadata" in record and not isinstance(record["metadata"], dict):
            errors.append(f"{field}.metadata must be an object")

    referenced: set = set()
    finding_ids: List[str] = []
    evidence_set = set(evidence_ids)
    all_findings: List[Dict[str, Any]] = []
    for index, finding in enumerate(findings):
        field = f"bundle.findings[{index}]"
        if not isinstance(finding, dict):
            errors.append(f"{field} must be an object")
            continue
        unknown = set(finding) - _ALLOWED_FINDING_KEYS
        if unknown:
            errors.append(f"{field} has unknown field(s): {', '.join(sorted(unknown))}")
        if finding.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"{field}.schema_version must be {SCHEMA_VERSION!r}")
        if not _valid_id(finding.get("id")):
            errors.append(f"{field}.id is invalid")
        else:
            if finding["id"] in finding_ids:
                errors.append(f"{field}.id duplicates {finding['id']!r}")
            finding_ids.append(finding["id"])
        errors.extend(_validate_source(finding.get("source"), f"{field}.source"))
        title = finding.get("title")
        if not isinstance(title, str) or not (1 <= len(title) <= 512):
            errors.append(f"{field}.title must be a string of 1-512 characters")
        if "description" in finding:
            description = finding["description"]
            if not isinstance(description, str) or not (1 <= len(description) <= MAX_DESCRIPTION_LENGTH):
                errors.append(f"{field}.description must be a string of 1-{MAX_DESCRIPTION_LENGTH} characters")
        if finding.get("severity") not in SEVERITIES:
            errors.append(f"{field}.severity must be one of: {', '.join(SEVERITIES)}")
        if finding.get("status") not in FINDING_STATUSES:
            errors.append(f"{field}.status must be one of: {', '.join(FINDING_STATUSES)}")
        if finding.get("category") not in CATEGORIES:
            errors.append(f"{field}.category must be one of: {', '.join(CATEGORIES)}")
        try:
            _parse_timestamp(finding.get("created_at"), f"{field}.created_at")
        except HandoffValidationError as exc:
            errors.extend(exc.details)
        if "updated_at" in finding:
            try:
                _parse_timestamp(finding.get("updated_at"), f"{field}.updated_at")
            except HandoffValidationError as exc:
                errors.extend(exc.details)
        errors.extend(_validate_asset(finding.get("asset"), f"{field}.asset"))
        if "identifiers" in finding and not isinstance(finding["identifiers"], dict):
            errors.append(f"{field}.identifiers must be an object")
        if "attributes" in finding and not isinstance(finding["attributes"], dict):
            errors.append(f"{field}.attributes must be an object")
        if "remediation" in finding:
            remediation = finding["remediation"]
            if not isinstance(remediation, str) or not (1 <= len(remediation) <= MAX_REMEDIATION_LENGTH):
                errors.append(f"{field}.remediation must be a string of 1-{MAX_REMEDIATION_LENGTH} characters")
        if "references" in finding:
            refs = finding["references"]
            if not isinstance(refs, list) or any(
                not isinstance(ref, str) or not ref.startswith(("http://", "https://")) or len(ref) > 2048
                for ref in refs
            ):
                errors.append(f"{field}.references must be an array of http(s) URLs")
        refs = finding.get("evidence")
        if not isinstance(refs, list) or not refs:
            errors.append(f"{field}.evidence must be a non-empty array of evidence ids")
        else:
            if len(set(refs)) != len(refs):
                errors.append(f"{field}.evidence contains duplicate references")
            for ref in refs:
                if ref not in evidence_set:
                    errors.append(f"{field}.evidence references unknown evidence {ref!r}")
                else:
                    referenced.add(ref)
        all_findings.append(finding)

    for evidence_id in evidence_ids:
        if evidence_id not in referenced:
            errors.append(f"bundle.evidence {evidence_id!r} is not referenced by any finding")
    for index, record in enumerate(evidence):
        if not isinstance(record, dict):
            continue
        record_id = record.get("id")
        finding_id = record.get("finding_id")
        if finding_id is not None:
            if finding_id not in finding_ids:
                errors.append(f"bundle.evidence[{index}].finding_id must name a finding in the bundle")
            else:
                matching = next((item for item in all_findings if item.get("id") == finding_id), None)
                if matching is not None and record_id not in (matching.get("evidence") or []):
                    errors.append(f"bundle.evidence[{index}].finding_id does not reference this evidence")

    summary = bundle.get("summary")
    if not isinstance(summary, dict):
        errors.append("bundle.summary must be an object")
    else:
        if summary.get("total") != len(findings):
            errors.append("bundle.summary.total must equal the number of findings")
        by_status = summary.get("by_status")
        by_severity = summary.get("by_severity")
        if not isinstance(by_status, dict):
            errors.append("bundle.summary.by_status must be an object")
        else:
            counts = {status: 0 for status in FINDING_STATUSES}
            for item in all_findings:
                counts[item["status"]] = counts.get(item["status"], 0) + 1
            for status, expected in counts.items():
                actual = by_status.get(status, 0)
                if actual != expected:
                    errors.append(f"bundle.summary.by_status.{status} must be {expected}")
        if not isinstance(by_severity, dict):
            errors.append("bundle.summary.by_severity must be an object")
        else:
            counts = {severity: 0 for severity in SEVERITIES}
            for item in all_findings:
                counts[item["severity"]] = counts.get(item["severity"], 0) + 1
            for severity, expected in counts.items():
                actual = by_severity.get(severity, 0)
                if actual != expected:
                    errors.append(f"bundle.summary.by_severity.{severity} must be {expected}")
    return {"findings": all_findings, "evidence": evidence}, errors


def validate_handoff_envelope(payload: Any) -> Dict[str, Any]:
    """Validate a ``threatdock.case.handoff`` envelope and return its parts."""
    errors: List[str] = []
    if not isinstance(payload, dict):
        raise HandoffValidationError(["request body must be a JSON object"])
    if payload.get("event") != EXPECTED_EVENT:
        raise HandoffValidationError([f"event must be {EXPECTED_EVENT!r}"])
    handoff = payload.get("handoff")
    if not isinstance(handoff, dict):
        raise HandoffValidationError(["handoff must be an object"])

    case_key = handoff.get("case_key")
    if not isinstance(case_key, str) or not (1 <= len(case_key) <= MAX_CASE_KEY_LENGTH) or not _CASE_KEY_RE.match(case_key):
        errors.append(f"handoff.case_key must match {_CASE_KEY_RE.pattern} and be at most {MAX_CASE_KEY_LENGTH} characters")
    if "version" in handoff and (not isinstance(handoff["version"], str) or len(handoff["version"]) > 16):
        errors.append("handoff.version must be a short string")
    if "title" in handoff and handoff["title"] is not None:
        if not isinstance(handoff["title"], str) or len(handoff["title"].strip()) > MAX_HANDOFF_TITLE_LENGTH:
            errors.append(f"handoff.title must be a string of at most {MAX_HANDOFF_TITLE_LENGTH} characters")
    if "notes" in handoff and handoff["notes"] is not None:
        if not isinstance(handoff["notes"], str) or len(handoff["notes"]) > MAX_HANDOFF_NOTES_LENGTH:
            errors.append(f"handoff.notes must be a string of at most {MAX_HANDOFF_NOTES_LENGTH} characters")
    if "severity" in handoff and handoff["severity"] is not None and handoff["severity"] not in SEVERITIES:
        errors.append(f"handoff.severity must be one of: {', '.join(SEVERITIES)}")
    if "created_at" in handoff and handoff["created_at"] is not None:
        try:
            _parse_timestamp(handoff["created_at"], "handoff.created_at")
        except HandoffValidationError as exc:
            errors.extend(exc.details)
    if "created_by" in handoff and handoff["created_by"] is not None and not isinstance(handoff["created_by"], str):
        errors.append("handoff.created_by must be a string")
    if "destination" in handoff and handoff["destination"] is not None and not isinstance(handoff["destination"], str):
        errors.append("handoff.destination must be a string")
    if "alert_count" in handoff and handoff["alert_count"] is not None and (not _is_int(handoff["alert_count"]) or handoff["alert_count"] < 0):
        errors.append("handoff.alert_count must be a non-negative integer")
    if "source_alert_ids" in handoff and handoff["source_alert_ids"] is not None:
        ids = handoff["source_alert_ids"]
        if not isinstance(ids, list) or any(not _is_int(item) for item in ids):
            errors.append("handoff.source_alert_ids must be an array of integers")
    if "filters" in handoff and handoff["filters"] is not None and not isinstance(handoff["filters"], dict):
        errors.append("handoff.filters must be an object")
    if "summary" in handoff and handoff["summary"] is not None and not isinstance(handoff["summary"], dict):
        errors.append("handoff.summary must be an object")
    if "source" in handoff and handoff["source"] is not None and not isinstance(handoff["source"], dict):
        errors.append("handoff.source must be an object")

    bundle_input = payload.get("bundle") if isinstance(payload.get("bundle"), dict) else {}
    bundle_valid, bundle_errors = _validate_bundle(payload.get("bundle"))
    errors.extend(bundle_errors)
    if errors:
        raise HandoffValidationError(errors)
    return {
        "event": EXPECTED_EVENT,
        "handoff": handoff,
        "bundle": {**bundle_input, **bundle_valid},
    }


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


def _clean_text(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _bounded_lines(value: Any, limit: int) -> Optional[str]:
    text = str(value or "").strip()
    if not text:
        return None
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _naive_utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def _safe_component(value: Any, fallback: str, limit: int = 80) -> str:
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


def _case_severity(handoff: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    declared = handoff.get("severity")
    if declared in SEVERITIES:
        return "low" if declared == "info" else declared
    highest = "low"
    for finding in findings:
        candidate = finding.get("severity")
        if candidate in SEVERITY_RANK and SEVERITY_RANK[candidate] > SEVERITY_RANK[highest]:
            highest = candidate
    return "low" if highest == "info" else highest


def _finding_indicator(finding: Dict[str, Any]) -> str:
    identifiers = finding.get("identifiers") if isinstance(finding.get("identifiers"), dict) else {}
    for key in ("alert_id", "rule_id", "advisory", "cve", "ghsa", "control_id", "package"):
        value = identifiers.get(key)
        if isinstance(value, str) and value.strip():
            return _clean_text(value, 255)
        if isinstance(value, list) and value and isinstance(value[0], str) and value[0].strip():
            return _clean_text(value[0], 255)
    asset = finding.get("asset") if isinstance(finding.get("asset"), dict) else {}
    return _clean_text(asset.get("id") or "", 255)


def _finding_assignee(finding: Dict[str, Any]) -> Optional[str]:
    attributes = finding.get("attributes") if isinstance(finding.get("attributes"), dict) else {}
    value = attributes.get("assignee")
    if isinstance(value, str) and value.strip():
        return _clean_text(value, 255)
    return None


def _evidence_map(bundle: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    mapping: Dict[str, Dict[str, Any]] = {}
    for record in bundle.get("evidence") or []:
        if isinstance(record, dict) and isinstance(record.get("id"), str):
            mapping[record["id"]] = record
    return mapping


def _build_case_metadata(handoff: Dict[str, Any], bundle: Dict[str, Any], *, artifact_id: int, artifact_sha: str, job_id: int, findings: int, evidence: int) -> Dict[str, Any]:
    handoff_meta = {
        "version": handoff.get("version"),
        "case_key": handoff.get("case_key"),
        "title": handoff.get("title"),
        "destination": handoff.get("destination"),
        "notes": handoff.get("notes"),
        "severity": handoff.get("severity"),
        "created_at": handoff.get("created_at"),
        "created_by": handoff.get("created_by"),
        "alert_count": handoff.get("alert_count"),
        "source_alert_ids": list(handoff.get("source_alert_ids") or [])[:MAX_HANDOFF_FINDINGS],
        "filters": handoff.get("filters") if isinstance(handoff.get("filters"), dict) else None,
        "summary": handoff.get("summary") if isinstance(handoff.get("summary"), dict) else None,
        "source": handoff.get("source") if isinstance(handoff.get("source"), dict) else None,
    }
    bundle_meta = {
        "schema_version": bundle.get("schema_version"),
        "generated_at": bundle.get("generated_at"),
        "source": bundle.get("source") if isinstance(bundle.get("source"), dict) else None,
        "summary": bundle.get("summary") if isinstance(bundle.get("summary"), dict) else None,
        "findings": findings,
        "evidence": evidence,
    }
    return {
        "source": "threatdock_handoff",
        "handoff": handoff_meta,
        "bundle": bundle_meta,
        "artifact_id": artifact_id,
        "artifact_sha256": artifact_sha,
        "job_id": job_id,
    }


def import_threatdock_handoff(
    envelope: Any,
    *,
    raw_bytes: Optional[bytes] = None,
    tenant_id: Optional[str] = None,
    upload_dir: Optional[str] = None,
    actor_user_id: Optional[int] = None,
    source: str = "api",
) -> Dict[str, Any]:
    """Validate and import a handoff envelope as a new Forensis case.

    The handoff ``case_key`` becomes the Forensis ``case_key``; a duplicate key
    raises ``HandoffConflictError`` (HTTP 409) and leaves the existing case
    untouched. The caller must invoke this inside a Flask application context.
    """
    validated = validate_handoff_envelope(envelope)
    handoff = validated["handoff"]
    bundle = validated["bundle"]
    findings = bundle["findings"]
    evidence = bundle["evidence"]
    case_key = handoff["case_key"]
    tenant = str(tenant_id or DEFAULT_TENANT_ID)

    existing = Case.query.filter_by(case_key=case_key).first()
    if existing is not None:
        raise HandoffConflictError(case_key, existing.id)

    if raw_bytes is None:
        raw_bytes = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    elif isinstance(raw_bytes, str):
        raw_bytes = raw_bytes.encode("utf-8")
    if len(raw_bytes) > MAX_HANDOFF_BYTES:
        raise HandoffValidationError(
            [f"handoff payload exceeds the {MAX_HANDOFF_BYTES} byte limit"],
            code="payload_too_large",
            status_code=413,
        )
    input_sha = hashlib.sha256(raw_bytes).hexdigest()

    now = _naive_utc(datetime.now(timezone.utc))
    title = _clean_text(handoff.get("title") or "", MAX_TITLE_LENGTH) or f"ThreatDock handoff {case_key}"
    notes = _bounded_lines(handoff.get("notes"), MAX_HANDOFF_NOTES_LENGTH)
    case_severity = _case_severity(handoff, findings)
    resolved_upload_dir = upload_dir or _default_upload_dir()
    artifact_path: Optional[str] = None
    case: Optional[Case] = None
    try:
        case = Case(
            case_key=case_key,
            tenant_id=tenant,
            title=title,
            description=notes or f"Case handed off from ThreatDock ({len(findings)} findings).",
            status="open",
            severity=case_severity,
            owner_user_id=actor_user_id,
        )
        db.session.add(case)
        db.session.flush()

        # The stored file name is a random token; the caller-supplied case_key
        # and payload hash never become part of a filesystem path. Both values
        # are recorded in the artifact metadata and the SHA-256 column instead.
        stem = f"handoff-{secrets.token_hex(12)}"
        os.makedirs(resolved_upload_dir, exist_ok=True)
        artifact_path = _unique_path(resolved_upload_dir, stem, "json")
        with open(artifact_path, "wb") as handle:
            handle.write(raw_bytes)
        artifact = Artifact(
            tenant_id=tenant,
            case_id=case.id,
            uploaded_by_user_id=actor_user_id,
            artifact_type="threatdock_handoff",
            filename=f"{_safe_component(case_key, 'handoff', limit=60)}-handoff.json",
            storage_backend="local",
            storage_path=artifact_path,
            mime_type="application/json",
            size_bytes=len(raw_bytes),
            sha256=input_sha,
            created_at=now,
        )
        artifact.set_metadata(
            {
                "source": "threatdock_handoff",
                "ingest_source": source,
                "event": validated["event"],
                "case_key": case_key,
                "handoff_created_at": handoff.get("created_at"),
                "handoff_created_by": handoff.get("created_by"),
                "handoff_destination": handoff.get("destination"),
                "alert_count": handoff.get("alert_count"),
                "findings": len(findings),
                "evidence": len(evidence),
                "bundle_generated_at": bundle.get("generated_at"),
                "bundle_source": bundle.get("source"),
                "input_sha256": input_sha,
            }
        )
        db.session.add(artifact)
        db.session.flush()

        job = AnalysisJob(
            tenant_id=tenant,
            case_id=case.id,
            artifact_id=artifact.id,
            submitted_by_user_id=actor_user_id,
            job_type="threatdock_handoff",
            queue_name="handoff",
            state="succeeded",
            stage="complete",
            progress=100,
            created_at=now,
            started_at=now,
            finished_at=now,
            updated_at=now,
        )
        by_status = {status: 0 for status in FINDING_STATUSES}
        by_severity = {severity: 0 for severity in SEVERITIES}
        for item in findings:
            by_status[item["status"]] += 1
            by_severity[item["severity"]] += 1
        job.set_result_summary(
            {
                "source": "threatdock_handoff",
                "handoff_case_key": case_key,
                "findings": len(findings),
                "evidence": len(evidence),
                "by_status": by_status,
                "by_severity": by_severity,
                "input_sha256": input_sha,
            }
        )
        db.session.add(job)
        db.session.flush()

        evidence_by_id = _evidence_map(bundle)
        for item in findings:
            created_at = _naive_utc(_parse_timestamp(item.get("created_at"), "created_at"))
            updated_at = _naive_utc(_parse_timestamp(item["updated_at"], "updated_at")) if item.get("updated_at") else created_at
            status = item["status"]
            triaged = status != "open"
            remediation = _bounded_lines(item.get("remediation"), MAX_REMEDIATION_LENGTH)
            raw_payload = {
                "source": "threatdock_handoff",
                "handoff_case_key": case_key,
                "bundle_finding_id": item.get("id"),
                "finding": item,
                "evidence": [evidence_by_id[ref] for ref in item.get("evidence") or [] if ref in evidence_by_id],
            }
            finding = Finding(
                tenant_id=tenant,
                case_id=case.id,
                analysis_job_id=job.id,
                source_type="threatdock",
                category=item["category"],
                severity=item["severity"],
                indicator=_finding_indicator(item),
                title=_clean_text(item.get("title"), 255),
                description=_bounded_lines(item.get("description") or item.get("title"), MAX_DESCRIPTION_LENGTH),
                score=0,
                event_ref=str(item.get("id") or "")[:255],
                status=status,
                assignee=_finding_assignee(item),
                remediation=remediation,
                triage_note=None,
                triaged_at=updated_at if triaged else None,
                triaged_by="ThreatDock" if triaged else None,
                created_at=created_at,
                updated_at=updated_at,
            )
            finding.set_raw(raw_payload)
            db.session.add(finding)

        timeline = TimelineEvent(
            tenant_id=tenant,
            case_id=case.id,
            analysis_job_id=job.id,
            event_type="threatdock.handoff.received",
            source="threatdock",
            title=_clean_text(f"ThreatDock case handoff received: {case_key}", 255),
            event_ts=now,
            created_at=now,
        )
        timeline.set_details(
            {
                "source": "threatdock_handoff",
                "case_key": case_key,
                "handoff": {
                    "version": handoff.get("version"),
                    "title": handoff.get("title"),
                    "destination": handoff.get("destination"),
                    "created_at": handoff.get("created_at"),
                    "created_by": handoff.get("created_by"),
                    "alert_count": handoff.get("alert_count"),
                    "severity": handoff.get("severity"),
                    "notes": handoff.get("notes"),
                },
                "findings": len(findings),
                "evidence": len(evidence),
                "by_status": by_status,
                "by_severity": by_severity,
                "artifact_id": artifact.id,
                "artifact_sha256": input_sha,
                "job_id": job.id,
            }
        )
        db.session.add(timeline)

        case.set_metadata(
            _build_case_metadata(
                handoff,
                bundle,
                artifact_id=artifact.id,
                artifact_sha=input_sha,
                job_id=job.id,
                findings=len(findings),
                evidence=len(evidence),
            )
        )
        case.updated_at = now
        db.session.add(case)
        db.session.commit()
    except HandoffConflictError:
        db.session.rollback()
        raise
    except IntegrityError as exc:
        db.session.rollback()
        if artifact_path and os.path.exists(artifact_path):
            try:
                os.unlink(artifact_path)
            except OSError:
                pass
        existing = Case.query.filter_by(case_key=case_key).first()
        raise HandoffConflictError(case_key, existing.id if existing else None) from exc
    except Exception:
        db.session.rollback()
        if artifact_path and os.path.exists(artifact_path):
            try:
                os.unlink(artifact_path)
            except OSError:
                pass
        raise

    summary = {
        "event": validated["event"],
        "case": {
            "id": case.id,
            "case_key": case.case_key,
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "severity": case.severity,
            "tenant_id": case.tenant_id,
            "created_at": case.created_at.isoformat() + "Z" if case.created_at else None,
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
        "imported": {
            "findings": len(findings),
            "evidence": len(evidence),
            "timeline_events": 1,
            "by_status": by_status,
            "by_severity": by_severity,
        },
        "handoff": {
            "case_key": case_key,
            "title": handoff.get("title"),
            "created_by": handoff.get("created_by"),
            "created_at": handoff.get("created_at"),
            "destination": handoff.get("destination"),
        },
        "bundle": {
            "schema_version": bundle.get("schema_version"),
            "generated_at": bundle.get("generated_at"),
            "source": bundle.get("source"),
        },
        "input_sha256": input_sha,
    }
    audit_log(
        "handoff.received",
        "succeeded",
        actor_sub="threatdock",
        tenant_id=tenant,
        resource_type="case",
        resource_id=case.case_key,
        metadata={
            "case_id": case.id,
            "case_key": case.case_key,
            "source": "threatdock_handoff",
            "findings": len(findings),
            "evidence": len(evidence),
            "by_status": by_status,
            "by_severity": by_severity,
            "artifact_id": artifact.id,
            "artifact_sha256": input_sha,
            "job_id": job.id,
            "created_by": handoff.get("created_by"),
            "destination": handoff.get("destination"),
            "handoff_created_at": handoff.get("created_at"),
            "ingest_source": source,
        },
    )
    return summary
