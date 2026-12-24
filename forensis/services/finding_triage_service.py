"""Finding triage lifecycle helpers.

A ``Finding`` starts in the ``open`` status and moves through the shared
``security-findings`` v0.1 status vocabulary (``open``, ``triaged``,
``in_progress``, ``resolved``, ``accepted``, ``false_positive``). Each triage
update can also set the assignee, the remediation text and an analyst note.

The HTTP API and the ``security-findings`` export both read these helpers, so
the stored lifecycle is the single source of truth for what is exported.
Every successful change is written to the audit log under the
``finding.triage_updated`` action.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import or_

from forensis.audit import audit_log
from forensis.models import AuditLog, FINDING_STATUSES, Finding, db

TRIAGE_STATUSES: Tuple[str, ...] = tuple(FINDING_STATUSES)
DEFAULT_STATUS = "open"
MAX_ASSIGNEE_LENGTH = 255
MAX_REMEDIATION_LENGTH = 4000
MAX_NOTE_LENGTH = 2000
HISTORY_LIMIT_DEFAULT = 100
HISTORY_LIMIT_MAX = 500

_AUDIT_ACTION = "finding.triage_updated"

STATUS_ALIASES = {
    "new": "open",
    "untriaged": "open",
    "pending": "open",
    "triage": "triaged",
    "investigating": "in_progress",
    "in progress": "in_progress",
    "in-progress": "in_progress",
    "inprogress": "in_progress",
    "closed": "resolved",
    "fixed": "resolved",
    "mitigated": "resolved",
    "accepted risk": "accepted",
    "accepted-risk": "accepted",
    "risk accepted": "accepted",
    "risk_accepted": "accepted",
    "false positive": "false_positive",
    "false-positive": "false_positive",
    "falsepositive": "false_positive",
}

_ALLOWED_PAYLOAD_KEYS = {"status", "assignee", "remediation", "note", "triage_note"}
_SIGNAL_FIELDS = ("status", "assignee", "remediation", "triage_note")
_FIELD_LABELS = {
    "status": "status",
    "assignee": "assignee",
    "remediation": "remediation",
    "triage_note": "triage_note",
}


class TriageValidationError(ValueError):
    """Raised when a triage update payload is invalid."""

    def __init__(self, details: List[str], message: str = "Invalid triage update"):
        super().__init__(message)
        self.details = list(details or [])


# ---------------------------------------------------------------------------
# Normalization and validation
# ---------------------------------------------------------------------------


def normalize_finding_status(value: Any, default: str = DEFAULT_STATUS) -> str:
    """Best-effort status normalization used for display and exports."""
    text = str(value or "").strip().lower()
    text = STATUS_ALIASES.get(text, text)
    if text in TRIAGE_STATUSES:
        return text
    return default if default in TRIAGE_STATUSES else DEFAULT_STATUS


def parse_finding_status(value: Any) -> str:
    """Strict status parsing for triage updates; raises on unknown values."""
    text = str(value or "").strip().lower() if isinstance(value, str) else ""
    text = STATUS_ALIASES.get(text, text)
    if text not in TRIAGE_STATUSES:
        raise TriageValidationError(
            [
                "status must be one of: " + ", ".join(TRIAGE_STATUSES),
            ]
        )
    return text


def _parse_optional_text(value: Any, field: str, limit: int) -> Optional[str]:
    label = _FIELD_LABELS.get(field, field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise TriageValidationError([f"{label} must be a string or null"])
    text = value.strip()
    if not text:
        return None
    if len(text) > limit:
        raise TriageValidationError([f"{label} must be at most {limit} characters"])
    return text


def parse_triage_payload(payload: Any) -> Dict[str, Any]:
    """Validate an update payload and return normalized field updates.

    Empty strings (or ``null``) clear ``assignee``, ``remediation`` and
    ``triage_note``. ``status`` is always a valid lifecycle value, and at least
    one known field must be present. Unknown fields are rejected so typos are
    never silently ignored.
    """
    if not isinstance(payload, dict):
        raise TriageValidationError(["request body must be a JSON object"])
    unknown = sorted(set(payload) - _ALLOWED_PAYLOAD_KEYS)
    if unknown:
        raise TriageValidationError(
            ["unknown field(s): " + ", ".join(unknown)]
        )
    if "note" in payload and "triage_note" in payload:
        left = payload.get("note")
        right = payload.get("triage_note")
        if (left or "") != (right or ""):
            raise TriageValidationError(["note and triage_note must not differ"])
    updates: Dict[str, Any] = {}
    if "status" in payload:
        updates["status"] = parse_finding_status(payload.get("status"))
    if "assignee" in payload:
        updates["assignee"] = _parse_optional_text(
            payload.get("assignee"), "assignee", MAX_ASSIGNEE_LENGTH
        )
    if "remediation" in payload:
        updates["remediation"] = _parse_optional_text(
            payload.get("remediation"), "remediation", MAX_REMEDIATION_LENGTH
        )
    if "note" in payload or "triage_note" in payload:
        raw_note = payload.get("triage_note") if "triage_note" in payload else payload.get("note")
        updates["triage_note"] = _parse_optional_text(
            raw_note, "triage_note", MAX_NOTE_LENGTH
        )
    if not updates:
        raise TriageValidationError(
            ["at least one of status, assignee, remediation or note is required"]
        )
    return updates


def _as_utc(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return None


def _rfc3339(value: Any) -> Optional[str]:
    dt = _as_utc(value)
    if dt is None:
        return None
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _actor_name(actor: Any) -> Optional[str]:
    if actor is None:
        return None
    if isinstance(actor, str):
        return actor.strip()[:150] or None
    username = getattr(actor, "username", None)
    return str(username).strip()[:150] if username else None


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def finding_summary(finding: Finding, *, include_raw: bool = False) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "id": finding.id,
        "case_id": finding.case_id,
        "tenant_id": finding.tenant_id,
        "analysis_job_id": finding.analysis_job_id,
        "source_type": finding.source_type,
        "category": finding.category,
        "severity": finding.severity,
        "indicator": finding.indicator,
        "title": finding.title,
        "description": finding.description,
        "score": finding.score,
        "event_ref": finding.event_ref,
        "status": normalize_finding_status(finding.status),
        "assignee": finding.assignee,
        "remediation": finding.remediation,
        "triage_note": finding.triage_note,
        "triaged_at": _rfc3339(finding.triaged_at),
        "triaged_by": finding.triaged_by,
        "created_at": _rfc3339(finding.created_at),
        "updated_at": _rfc3339(finding.updated_at),
    }
    if include_raw:
        payload["raw"] = finding.get_raw()
    return payload


def triage_summary(findings: Iterable[Finding]) -> Dict[str, Any]:
    counts = {status: 0 for status in TRIAGE_STATUSES}
    total = 0
    assigned = 0
    with_remediation = 0
    for finding in findings:
        total += 1
        counts[normalize_finding_status(finding.status)] += 1
        if finding.assignee:
            assigned += 1
        if finding.remediation:
            with_remediation += 1
    return {
        "total": total,
        "by_status": counts,
        "assigned": assigned,
        "unassigned": total - assigned,
        "with_remediation": with_remediation,
    }


def finding_history(finding: Finding, *, limit: int = HISTORY_LIMIT_DEFAULT) -> List[Dict[str, Any]]:
    """Return triage audit events for a finding, newest first."""
    limit = max(1, min(int(limit or HISTORY_LIMIT_DEFAULT), HISTORY_LIMIT_MAX))
    rows = (
        AuditLog.query.filter_by(
            tenant_id=finding.tenant_id,
            resource_type="finding",
            resource_id=str(finding.id),
            action=_AUDIT_ACTION,
        )
        .order_by(AuditLog.ts.desc(), AuditLog.id.desc())
        .limit(limit)
        .all()
    )
    return [row.to_dict() for row in rows]


# ---------------------------------------------------------------------------
# Listing helpers
# ---------------------------------------------------------------------------


def _split_values(raw: Any) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        values = raw.split(",")
    elif isinstance(raw, (list, tuple, set)):
        values = raw
    else:
        values = [raw]
    result: List[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in result:
            result.append(text)
    return result


def apply_finding_filters(
    query,
    *,
    case_id: Any = None,
    status: Any = None,
    severity: Any = None,
    assignee: Any = None,
    source_type: Any = None,
    q: Any = None,
    unassigned: Any = None,
):
    """Apply the shared list filters to a ``Finding`` query."""
    if case_id is not None:
        try:
            query = query.filter(Finding.case_id == int(case_id))
        except (TypeError, ValueError):
            raise TriageValidationError(["case_id must be an integer"])
    statuses = []
    for item in _split_values(status):
        text = STATUS_ALIASES.get(item.lower(), item.lower())
        if text not in TRIAGE_STATUSES:
            raise TriageValidationError(
                ["status must be one of: " + ", ".join(TRIAGE_STATUSES)]
            )
        if text not in statuses:
            statuses.append(text)
    if statuses:
        query = query.filter(Finding.status.in_(statuses))
    severities = [item.lower() for item in _split_values(severity)]
    if severities:
        query = query.filter(Finding.severity.in_(severities))
    assignees = _split_values(assignee)
    if assignees:
        query = query.filter(Finding.assignee.in_(assignees))
    sources = [item.lower() for item in _split_values(source_type)]
    if sources:
        query = query.filter(Finding.source_type.in_(sources))
    text = str(q or "").strip()
    if text:
        like = f"%{text}%"
        query = query.filter(
            or_(
                Finding.title.ilike(like),
                Finding.description.ilike(like),
                Finding.indicator.ilike(like),
                Finding.assignee.ilike(like),
                Finding.remediation.ilike(like),
                Finding.triage_note.ilike(like),
            )
        )
    text_unassigned = str(unassigned or "").strip().lower()
    if text_unassigned in {"1", "true", "yes", "on"}:
        query = query.filter(or_(Finding.assignee.is_(None), Finding.assignee == ""))
    return query


# ---------------------------------------------------------------------------
# Mutation and audit
# ---------------------------------------------------------------------------


def apply_finding_triage(
    finding: Finding,
    payload: Any,
    *,
    actor: Any = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Validate and store a triage update, returning the change set.

    The caller is responsible for writing the audit event (see
    ``record_triage_audit``) so the API can commit the finding and audit entry
    through the same request flow.
    """
    updates = parse_triage_payload(payload)
    changes: Dict[str, Dict[str, Any]] = {}
    for field in _SIGNAL_FIELDS:
        if field not in updates:
            continue
        previous = getattr(finding, field)
        if field == "status":
            previous = normalize_finding_status(previous)
        new_value = updates[field]
        if previous != new_value:
            changes[field] = {"from": previous, "to": new_value}
    if not changes:
        return {
            "changed": False,
            "changes": {},
            "updated_fields": [],
            "finding": finding,
        }

    triage_time = _as_utc(now) or datetime.now(timezone.utc)
    for field, change in changes.items():
        setattr(finding, field, change["to"])
    if "status" not in updates:
        finding.status = normalize_finding_status(finding.status)
    finding.triaged_at = triage_time.replace(tzinfo=None)
    finding.triaged_by = _actor_name(actor)
    finding.updated_at = triage_time.replace(tzinfo=None)
    db.session.add(finding)
    db.session.commit()
    return {
        "changed": True,
        "changes": changes,
        "updated_fields": sorted(changes),
        "finding": finding,
    }


def _audit_changes(changes: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    recorded: Dict[str, Any] = {}
    for field, change in changes.items():
        if field in {"remediation", "triage_note"}:
            before = change.get("from")
            after = change.get("to")
            recorded[field] = {
                "from_set": before is not None,
                "to_set": after is not None,
                "from_length": len(before or ""),
                "to_length": len(after or ""),
                "preview": (after or "")[:200],
            }
        else:
            recorded[field] = {"from": change.get("from"), "to": change.get("to")}
    return recorded


def record_triage_audit(
    finding: Finding,
    result: Dict[str, Any],
    *,
    case_key: Optional[str] = None,
    actor: Any = None,
) -> bool:
    """Write ``finding.triage_updated`` for a successful triage change."""
    if not result or not result.get("changed"):
        return False
    changes = result.get("changes") or {}
    actor_sub = _actor_name(actor)
    actor_email = getattr(actor, "email", None) if not isinstance(actor, str) else None
    tenant_id = getattr(actor, "tenant_id", None) if not isinstance(actor, str) else None
    return audit_log(
        _AUDIT_ACTION,
        "succeeded",
        actor_sub=actor_sub or "system",
        actor_email=actor_email,
        tenant_id=tenant_id or finding.tenant_id,
        resource_type="finding",
        resource_id=finding.id,
        metadata={
            "finding_id": finding.id,
            "case_id": finding.case_id,
            "case_key": case_key,
            "status": normalize_finding_status(finding.status),
            "assignee": finding.assignee,
            "updated_fields": list(result.get("updated_fields") or []),
            "changes": _audit_changes(changes),
        },
    )
