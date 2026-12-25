"""Finding triage lifecycle helpers.

A ``Finding`` starts in the ``open`` status and moves through the shared
``security-findings`` v0.1 status vocabulary (``open``, ``triaged``,
``in_progress``, ``resolved``, ``accepted``, ``false_positive``). Each triage
update can also set the assignee, the remediation text, an analyst note and
the remediation deadline (``due_at``).

The deadline powers the derived SLA view: ``none`` (no due date), ``on_track``,
``due_soon`` (within 24 hours), ``overdue`` and ``closed`` (the finding is in a
closed status, so the clock no longer runs). SLA state is always computed from
the stored fields and the current time, never persisted.

The HTTP API and the ``security-findings`` export both read these helpers, so
the stored lifecycle is the single source of truth for what is exported.
Every successful change is written to the audit log under the
``finding.triage_updated`` action, including bulk triage updates, which
additionally tag the audit metadata with their batch context.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import and_, or_

from forensis.audit import audit_log
from forensis.models import AuditLog, Case, FINDING_STATUSES, Finding, db

TRIAGE_STATUSES: Tuple[str, ...] = tuple(FINDING_STATUSES)
DEFAULT_STATUS = "open"
MAX_ASSIGNEE_LENGTH = 255
MAX_REMEDIATION_LENGTH = 4000
MAX_NOTE_LENGTH = 2000
MAX_DUE_AT_LENGTH = 64
MAX_BULK_FINDINGS = 200
HISTORY_LIMIT_DEFAULT = 100
HISTORY_LIMIT_MAX = 500

SLA_STATES: Tuple[str, ...] = ("none", "on_track", "due_soon", "overdue", "closed")
SLA_CLOSED_STATUSES = frozenset({"resolved", "accepted", "false_positive"})
SLA_DUE_SOON_HOURS = 24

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

_ALLOWED_PAYLOAD_KEYS = {"status", "assignee", "remediation", "note", "triage_note", "due_at"}
_SIGNAL_FIELDS = ("status", "assignee", "remediation", "triage_note", "due_at")
_BULK_ALLOWED_KEYS = {"ids", "updates"}
_FIELD_LABELS = {
    "status": "status",
    "assignee": "assignee",
    "remediation": "remediation",
    "triage_note": "triage_note",
    "due_at": "due_at",
}

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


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


def parse_due_at(value: Any) -> Optional[datetime]:
    """Validate a remediation deadline and return a naive UTC datetime.

    ``None`` (or an empty string) clears the deadline. A date-only value
    (``YYYY-MM-DD``) means the end of that day in UTC. A datetime value must
    carry a timezone (``Z`` or an offset); naive datetimes are rejected so the
    stored deadline is never ambiguous. The result is stored as naive UTC,
    matching every other timestamp column in the database.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise TriageValidationError(["due_at must be an ISO-8601 string or null"])
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_DUE_AT_LENGTH:
        raise TriageValidationError([f"due_at must be at most {MAX_DUE_AT_LENGTH} characters"])
    if _DATE_ONLY_RE.match(text):
        try:
            day = datetime.strptime(text, "%Y-%m-%d")
        except ValueError:
            raise TriageValidationError(
                ["due_at must be a valid ISO-8601 date (YYYY-MM-DD) or datetime"]
            )
        return day.replace(hour=23, minute=59, second=59, microsecond=999999)
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise TriageValidationError(
            [
                "due_at must be an ISO-8601 date or datetime with timezone, "
                "e.g. 2026-12-31 or 2026-12-31T17:00:00Z"
            ]
        )
    if parsed.tzinfo is None:
        raise TriageValidationError(
            ["due_at datetime must include a timezone offset (e.g. Z or +07:00)"]
        )
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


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
    if "due_at" in payload:
        updates["due_at"] = parse_due_at(payload.get("due_at"))
    if not updates:
        raise TriageValidationError(
            ["at least one of status, assignee, remediation, note or due_at is required"]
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
# SLA / due date
# ---------------------------------------------------------------------------


def _sla_state(*, status: Any, due_at: Any, now: Any = None) -> str:
    """Return the derived SLA state for a finding's status and deadline."""
    due = _as_utc(due_at)
    if due is None:
        return "none"
    if normalize_finding_status(status) in SLA_CLOSED_STATUSES:
        return "closed"
    current = _as_utc(now) or datetime.now(timezone.utc)
    remaining = (due - current).total_seconds()
    if remaining < 0:
        return "overdue"
    if remaining <= SLA_DUE_SOON_HOURS * 3600:
        return "due_soon"
    return "on_track"


def finding_sla(finding: Finding, *, now: Any = None) -> Dict[str, Any]:
    """Return the derived SLA payload for one finding."""
    current = _as_utc(now) or datetime.now(timezone.utc)
    due = _as_utc(finding.due_at)
    state = _sla_state(status=finding.status, due_at=finding.due_at, now=current)
    remaining = int((due - current).total_seconds()) if due is not None else None
    return {
        "due_at": _rfc3339(finding.due_at),
        "state": state,
        "is_overdue": state == "overdue",
        "due_soon": state == "due_soon",
        "remaining_seconds": remaining,
        "due_soon_hours": SLA_DUE_SOON_HOURS,
    }


def sla_summary(rows: Iterable[Any], *, now: Any = None) -> Dict[str, Any]:
    """Aggregate SLA states for ``(status, due_at, assignee)`` rows."""
    current = _as_utc(now) or datetime.now(timezone.utc)
    by_state = {state: 0 for state in SLA_STATES}
    unassigned_overdue = 0
    for status, due_at, assignee in rows:
        state = _sla_state(status=status, due_at=due_at, now=current)
        by_state[state] += 1
        if state == "overdue" and not str(assignee or "").strip():
            unassigned_overdue += 1
    return {
        "by_state": by_state,
        "with_due": by_state["on_track"] + by_state["due_soon"] + by_state["overdue"] + by_state["closed"],
        "overdue": by_state["overdue"],
        "due_soon": by_state["due_soon"],
        "unassigned_overdue": unassigned_overdue,
    }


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
        "due_at": _rfc3339(finding.due_at),
        "sla": finding_sla(finding),
        "created_at": _rfc3339(finding.created_at),
        "updated_at": _rfc3339(finding.updated_at),
    }
    if include_raw:
        payload["raw"] = finding.get_raw()
    return payload


def triage_summary(findings: Iterable[Finding], *, now: Any = None) -> Dict[str, Any]:
    counts = {status: 0 for status in TRIAGE_STATUSES}
    total = 0
    assigned = 0
    with_remediation = 0
    sla_rows: List[Tuple[Any, Any, Any]] = []
    for finding in findings:
        total += 1
        counts[normalize_finding_status(finding.status)] += 1
        if finding.assignee:
            assigned += 1
        if finding.remediation:
            with_remediation += 1
        sla_rows.append((finding.status, finding.due_at, finding.assignee))
    return {
        "total": total,
        "by_status": counts,
        "assigned": assigned,
        "unassigned": total - assigned,
        "with_remediation": with_remediation,
        "sla": sla_summary(sla_rows, now=now),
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
    sla: Any = None,
    overdue: Any = None,
    now: Any = None,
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
    current = _as_utc(now) or datetime.now(timezone.utc)
    now_naive = current.replace(tzinfo=None)
    due_soon_cutoff = now_naive + timedelta(hours=SLA_DUE_SOON_HOURS)
    closed_statuses = tuple(SLA_CLOSED_STATUSES)

    def _sla_condition(state: str):
        if state == "none":
            return Finding.due_at.is_(None)
        if state == "closed":
            return and_(Finding.due_at.isnot(None), Finding.status.in_(closed_statuses))
        open_due = and_(Finding.due_at.isnot(None), ~Finding.status.in_(closed_statuses))
        if state == "overdue":
            return and_(open_due, Finding.due_at < now_naive)
        if state == "due_soon":
            return and_(open_due, Finding.due_at >= now_naive, Finding.due_at <= due_soon_cutoff)
        return and_(open_due, Finding.due_at > due_soon_cutoff)

    sla_states: List[str] = []
    for item in _split_values(sla):
        state = item.lower()
        if state not in SLA_STATES:
            raise TriageValidationError(["sla must be one of: " + ", ".join(SLA_STATES)])
        if state not in sla_states:
            sla_states.append(state)
    if sla_states:
        query = query.filter(or_(*[_sla_condition(state) for state in sla_states]))
    if str(overdue or "").strip().lower() in {"1", "true", "yes", "on"}:
        query = query.filter(_sla_condition("overdue"))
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
    commit: bool = True,
) -> Dict[str, Any]:
    """Validate and store a triage update, returning the change set.

    The caller is responsible for writing the audit event (see
    ``record_triage_audit``) so the API can commit the finding and audit entry
    through the same request flow. Pass ``commit=False`` to stage several
    findings and commit them together (used by bulk triage).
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
        if field == "due_at":
            if _as_utc(previous) == _as_utc(new_value):
                continue
            changes[field] = {"from": previous, "to": new_value}
            continue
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
    if commit:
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
        elif field == "due_at":
            recorded[field] = {
                "from": _rfc3339(change.get("from")),
                "to": _rfc3339(change.get("to")),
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
    extra_metadata: Optional[Dict[str, Any]] = None,
) -> bool:
    """Write ``finding.triage_updated`` for a successful triage change."""
    if not result or not result.get("changed"):
        return False
    changes = result.get("changes") or {}
    actor_sub = _actor_name(actor)
    actor_email = getattr(actor, "email", None) if not isinstance(actor, str) else None
    tenant_id = getattr(actor, "tenant_id", None) if not isinstance(actor, str) else None
    metadata: Dict[str, Any] = {}
    if extra_metadata:
        metadata.update(extra_metadata)
    metadata.update(
        {
            "finding_id": finding.id,
            "case_id": finding.case_id,
            "case_key": case_key,
            "status": normalize_finding_status(finding.status),
            "assignee": finding.assignee,
            "due_at": _rfc3339(finding.due_at),
            "sla_state": _sla_state(status=finding.status, due_at=finding.due_at),
            "updated_fields": list(result.get("updated_fields") or []),
            "changes": _audit_changes(changes),
        }
    )
    return audit_log(
        _AUDIT_ACTION,
        "succeeded",
        actor_sub=actor_sub or "system",
        actor_email=actor_email,
        tenant_id=tenant_id or finding.tenant_id,
        resource_type="finding",
        resource_id=finding.id,
        metadata=metadata,
    )


# ---------------------------------------------------------------------------
# Bulk triage
# ---------------------------------------------------------------------------


def _parse_finding_id(value: Any) -> int:
    if isinstance(value, bool):
        raise TriageValidationError(["ids must contain positive integer finding ids"])
    if isinstance(value, int):
        finding_id = value
    elif isinstance(value, str) and value.strip().isdigit():
        finding_id = int(value.strip())
    else:
        raise TriageValidationError(["ids must contain positive integer finding ids"])
    if finding_id <= 0:
        raise TriageValidationError(["ids must contain positive integer finding ids"])
    return finding_id


def parse_bulk_ids(value: Any) -> List[int]:
    """Validate the ``ids`` array for bulk triage, preserving request order."""
    if not isinstance(value, (list, tuple)):
        raise TriageValidationError(["ids must be an array of finding ids"])
    if not value:
        raise TriageValidationError(["ids must contain at least one finding id"])
    if len(value) > MAX_BULK_FINDINGS:
        raise TriageValidationError([f"ids must contain at most {MAX_BULK_FINDINGS} findings"])
    ids: List[int] = []
    for raw in value:
        finding_id = _parse_finding_id(raw)
        if finding_id in ids:
            raise TriageValidationError(["ids must not contain duplicates"])
        ids.append(finding_id)
    return ids


def parse_bulk_triage_payload(payload: Any) -> Dict[str, Any]:
    """Validate ``{"ids": [...], "updates": {...}}`` for bulk triage."""
    if not isinstance(payload, dict):
        raise TriageValidationError(["request body must be a JSON object"])
    unknown = sorted(set(payload) - _BULK_ALLOWED_KEYS)
    if unknown:
        raise TriageValidationError(["unknown field(s): " + ", ".join(unknown)])
    if "ids" not in payload:
        raise TriageValidationError(["ids is required"])
    if "updates" not in payload:
        raise TriageValidationError(["updates is required"])
    return {
        "ids": parse_bulk_ids(payload.get("ids")),
        "updates": parse_triage_payload(payload.get("updates")),
    }


def apply_finding_bulk_triage(
    findings: Iterable[Finding],
    payload: Any,
    *,
    actor: Any = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Apply one validated triage payload to the requested findings.

    ``findings`` must contain every id listed in ``payload["ids"]``; access
    control stays with the caller so the service never widens visibility.
    Finding updates are staged and committed in one transaction, then one
    audit event per changed finding is written with bulk metadata.
    """
    parsed = parse_bulk_triage_payload(payload)
    ids: List[int] = parsed["ids"]
    updates: Dict[str, Any] = parsed["updates"]
    raw_updates = payload.get("updates") if isinstance(payload, dict) else None
    by_id = {finding.id: finding for finding in findings}
    missing = [finding_id for finding_id in ids if finding_id not in by_id]
    if missing:
        raise TriageValidationError(
            ["finding(s) not provided for bulk update: " + ", ".join(str(item) for item in missing)]
        )
    ordered = [by_id[finding_id] for finding_id in ids]
    triage_time = _as_utc(now) or datetime.now(timezone.utc)
    results: List[Dict[str, Any]] = []
    changed: List[Finding] = []
    for finding in ordered:
        result = apply_finding_triage(
            finding, raw_updates, actor=actor, now=triage_time, commit=False
        )
        results.append(result)
        if result["changed"]:
            changed.append(finding)
    try:
        if changed:
            db.session.commit()
    except Exception:
        db.session.rollback()
        raise

    case_ids = {finding.case_id for finding in changed if finding.case_id}
    case_keys: Dict[int, str] = {}
    if case_ids:
        case_keys = {
            row[0]: row[1]
            for row in db.session.query(Case.id, Case.case_key).filter(Case.id.in_(case_ids)).all()
        }
    bulk_metadata = {"bulk": True, "bulk_size": len(ordered), "bulk_requested_ids": ids}
    items: List[Dict[str, Any]] = []
    for finding, result in zip(ordered, results):
        summary = finding_summary(finding)
        summary["case_key"] = case_keys.get(finding.case_id)
        summary["changed"] = result["changed"]
        summary["updated_fields"] = result["updated_fields"]
        items.append(summary)
        if result["changed"]:
            record_triage_audit(
                finding,
                result,
                case_key=case_keys.get(finding.case_id),
                actor=actor,
                extra_metadata=bulk_metadata,
            )
    return {
        "requested": len(ordered),
        "updated": len(changed),
        "unchanged": len(ordered) - len(changed),
        "updated_ids": [finding.id for finding in changed],
        "updated_fields": sorted(updates),
        "results": items,
    }
