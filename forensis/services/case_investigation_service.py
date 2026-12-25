"""Case investigation workspace helpers.

This module turns the normalized investigation records (cases, artifacts,
analysis jobs, findings, Sigma rule matches and timeline events) into three
analyst-facing outputs:

* ``build_case_timeline``: one chronological timeline across every source in a
  case, with a deterministic integrity hash on each event.
* ``build_evidence_manifest``: the chain-of-custody view for case artifacts,
  including live SHA-256 re-verification of the stored evidence files.
* ``build_security_findings_bundle``: a ``security-findings`` v0.1 bundle that
  maps Forensis findings and Sigma rule matches to the shared
  Finding/Evidence/Bundle contract.

The functions query the database through the regular ORM models, so both the
HTTP API and the offline CLI use the exact same mapping.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from forensis.models import (
    AnalysisJob,
    Artifact,
    Case,
    Finding,
    RuleDraft,
    RuleMatch,
    TimelineEvent,
    User,
)
from forensis.services.finding_triage_service import (
    finding_summary as triage_finding_summary,
    finding_sla,
    normalize_finding_status,
    triage_summary,
)

SCHEMA_VERSION = "0.1"
TOOL_NAME = "Forensis"
TOOL_VERSION = "2.0.0"
TOOL_URL = "https://github.com/wahidhendrawan/Forensis"

SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = (
    "open",
    "triaged",
    "in_progress",
    "resolved",
    "accepted",
    "false_positive",
)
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

DEFAULT_TIMELINE_LIMIT = 200
MAX_TIMELINE_LIMIT = 1000
MAX_EVIDENCE_CONTENT_CHARS = 16 * 1024
MAX_ID_LENGTH = 256
MAX_TITLE_LENGTH = 512
MAX_DESCRIPTION_LENGTH = 8192
MAX_ASSET_ID_LENGTH = 1024
MAX_ASSET_NAME_LENGTH = 512
MAX_REFERENCE_LENGTH = 2048

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

_SEVERITY_ALIASES = {
    "informational": "info",
    "information": "info",
    "notice": "info",
    "warning": "medium",
    "warn": "medium",
    "moderate": "medium",
    "error": "high",
    "severe": "critical",
    "urgent": "critical",
    "unknown": "medium",
}

_CATEGORY_HINTS = (
    ("malware", ("malware", "yara", "virus", "rootkit", "trojan", "ransom", "mimikatz", "webshell", "shellcode")),
    ("secret", ("secret", "api_key", "apikey", "private_key", "password", "token")),
    ("vulnerability", ("vulnerab", "exploit", "cve-", "sqli", "xss", "rce", "lfi", "rfi")),
    ("supply_chain", ("supply_chain", "supply chain", "dependency", "package")),
    ("audit", ("audit", "compliance", "control")),
    ("configuration", ("config", "misconfig", "baseline")),
    (
        "alert",
        (
            "alert",
            "detection",
            "anomaly",
            "sigma",
            "threat_intel",
            "intel",
            "injection",
            "execution",
            "persistence",
            "discovery",
            "recon",
            "evasion",
            "command",
            "impact",
            "exfil",
            "lateral",
            "beacon",
            "brute",
            "scan",
            "suspicious",
            "credential_access",
        ),
    ),
)


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _as_utc(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return None


def to_rfc3339(value: Any) -> Optional[str]:
    """Render a datetime as an RFC 3339 UTC timestamp with fixed microseconds."""
    dt = _as_utc(value)
    if dt is None:
        return None
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse_timestamp_param(raw: Any) -> Optional[datetime]:
    """Parse an RFC 3339 / ISO 8601 query value; naive values are treated as UTC."""
    if isinstance(raw, datetime):
        return _as_utc(raw)
    text = str(raw or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid timestamp: {raw!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _clean_text(value: Any, limit: Optional[int] = None) -> str:
    text = " ".join(str(value or "").split())
    if not text:
        return ""
    if limit is not None and len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _stable_digest(*parts: Any, length: int = 16) -> str:
    payload = "\x00".join(str(part) for part in parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:length]


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: str) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _unique_id(base: str, used: Set[str]) -> str:
    candidate = base[:MAX_ID_LENGTH]
    suffix = 2
    while candidate in used:
        tail = f"-{suffix}"
        candidate = base[: MAX_ID_LENGTH - len(tail)] + tail
        suffix += 1
    used.add(candidate)
    return candidate


def normalize_severity(value: Any, default: str = "medium") -> str:
    """Map a tool severity onto the shared five-level scale."""
    text = str(value or "").strip().lower()
    if text in SEVERITIES:
        return text
    if text in _SEVERITY_ALIASES:
        return _SEVERITY_ALIASES[text]
    return default if default in SEVERITIES else "medium"


def normalize_category(value: Any, source_type: Any = "", title: Any = "") -> str:
    """Map a Forensis finding category onto the shared category enum.

    Forensis categories are ATT&CK-style (``execution``, ``credential_access``,
    ``yara_detection``, ``threat_intel``, ``baseline_deviation`` ...). The
    original value is kept in the finding's ``attributes`` so nothing is lost.
    """
    raw = str(value or "").strip().lower()
    if raw in CATEGORIES:
        return raw
    haystack = f"{raw} {source_type or ''} {title or ''}".lower()
    for category, hints in _CATEGORY_HINTS:
        if any(hint in haystack for hint in hints):
            return category
    return "other"


def normalize_source(value: Any) -> str:
    text = str(value or "").strip().lower()
    if not text:
        return "case"
    if text in {"log", "logs"}:
        return "logs"
    if text in {"network", "pcap", "pcapng"}:
        return "network"
    if text.startswith("memory"):
        return "memory"
    return text


def _split_filter(raw: Any, normalizer) -> Set[str]:
    if raw is None:
        return set()
    values: Iterable[Any]
    if isinstance(raw, str):
        values = raw.split(",")
    elif isinstance(raw, (list, tuple, set)):
        values = raw
    else:
        values = [raw]
    result = set()
    for value in values:
        text = str(value or "").strip()
        if text:
            result.add(normalizer(text.lower()))
    return result


def case_summary(case: Case) -> Dict[str, Any]:
    return {
        "id": case.id,
        "case_key": case.case_key,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "severity": case.severity,
        "owner_user_id": case.owner_user_id,
        "tenant_id": case.tenant_id,
        "schema_version": case.schema_version,
        "created_at": to_rfc3339(case.created_at),
        "updated_at": to_rfc3339(case.updated_at),
    }


def case_counts(case: Case) -> Dict[str, int]:
    return {
        "artifacts": Artifact.query.filter_by(case_id=case.id).count(),
        "jobs": AnalysisJob.query.filter_by(case_id=case.id).count(),
        "findings": Finding.query.filter_by(case_id=case.id).count(),
        "rule_matches": RuleMatch.query.filter_by(case_id=case.id).count(),
        "timeline_events": TimelineEvent.query.filter_by(case_id=case.id).count(),
    }


def _job_label(job: AnalysisJob) -> str:
    return _clean_text(job.job_type, 32).title() or "Analysis"


def _artifact_metadata(artifact: Artifact) -> Dict[str, Any]:
    metadata = artifact.get_metadata()
    return metadata if isinstance(metadata, dict) else {}


def _artifact_asset(case: Case, artifact: Artifact) -> Dict[str, str]:
    identifier = (artifact.sha256 or "").strip().lower()
    asset: Dict[str, str] = {
        "type": "artifact",
        "id": (identifier or f"artifact-{artifact.id}")[:MAX_ASSET_ID_LENGTH],
    }
    name = _clean_text(artifact.filename, MAX_ASSET_NAME_LENGTH)
    if name:
        asset["name"] = name
    if case and case.case_key:
        asset["location"] = f"case:{case.case_key}"[:MAX_ASSET_ID_LENGTH]
    return asset


def _case_asset(case: Case) -> Dict[str, str]:
    asset: Dict[str, str] = {
        "type": "case",
        "id": str(case.case_key or f"case-{case.id}")[:MAX_ASSET_ID_LENGTH],
    }
    title = _clean_text(case.title, MAX_ASSET_NAME_LENGTH)
    if title:
        asset["name"] = title
    return asset


def _asset_for_job(
    case: Case,
    job: Optional[AnalysisJob],
    artifacts_by_id: Dict[int, Artifact],
) -> Tuple[Dict[str, str], Optional[Artifact]]:
    if job is not None and job.artifact_id:
        artifact = artifacts_by_id.get(job.artifact_id)
        if artifact is not None:
            return _artifact_asset(case, artifact), artifact
    return _case_asset(case), None


# ---------------------------------------------------------------------------
# Unified case timeline
# ---------------------------------------------------------------------------


def _timeline_search_text(event: Dict[str, Any]) -> str:
    try:
        details = json.dumps(event.get("details") or {}, sort_keys=True, default=str)
    except (TypeError, ValueError):
        details = str(event.get("details") or "")
    return " ".join(
        [
            str(event.get("title") or ""),
            str(event.get("event_type") or ""),
            str(event.get("source") or ""),
            str(event.get("kind") or ""),
            details,
        ]
    ).lower()


def _event_integrity_hash(event: Dict[str, Any]) -> str:
    canonical = {
        key: value
        for key, value in event.items()
        if key not in {"_ts", "search_text", "integrity_hash"}
    }
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _raw_timeline_events(case: Case) -> List[Dict[str, Any]]:
    artifacts = (
        Artifact.query.filter_by(case_id=case.id)
        .order_by(Artifact.created_at.asc(), Artifact.id.asc())
        .all()
    )
    jobs = (
        AnalysisJob.query.filter_by(case_id=case.id)
        .order_by(AnalysisJob.created_at.asc(), AnalysisJob.id.asc())
        .all()
    )
    findings = (
        Finding.query.filter_by(case_id=case.id)
        .order_by(Finding.created_at.asc(), Finding.id.asc())
        .all()
    )
    rule_matches = (
        RuleMatch.query.filter_by(case_id=case.id)
        .order_by(RuleMatch.created_at.asc(), RuleMatch.id.asc())
        .all()
    )
    timeline_rows = (
        TimelineEvent.query.filter_by(case_id=case.id)
        .order_by(TimelineEvent.created_at.asc(), TimelineEvent.id.asc())
        .all()
    )

    events: List[Dict[str, Any]] = []

    def append_event(
        *,
        event_id: str,
        timestamp: Any,
        kind: str,
        source: str,
        event_type: str,
        title: str,
        severity: Optional[str] = None,
        refs: Optional[Dict[str, Any]] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        ts = _as_utc(timestamp) or _as_utc(case.updated_at) or _now_utc()
        events.append(
            {
                "id": event_id,
                "timestamp": to_rfc3339(ts),
                "_ts": ts,
                "kind": kind,
                "source": source,
                "event_type": event_type,
                "title": title,
                "severity": severity,
                "refs": refs or {},
                "details": details or {},
            }
        )

    for artifact in artifacts:
        append_event(
            event_id=f"artifact:{artifact.id}",
            timestamp=artifact.created_at,
            kind="artifact",
            source="artifact",
            event_type="artifact.registered",
            title=_clean_text(f"Artifact registered: {artifact.filename}", 255) or "Artifact registered",
            refs={"artifact_id": artifact.id},
            details={
                "filename": artifact.filename,
                "artifact_type": artifact.artifact_type,
                "storage_backend": artifact.storage_backend,
                "size_bytes": artifact.size_bytes,
                "sha256": f"sha256:{artifact.sha256}" if artifact.sha256 else None,
                "uploaded_by_user_id": artifact.uploaded_by_user_id,
                "metadata": _artifact_metadata(artifact),
            },
        )

    timeline_job_ids = {
        row.analysis_job_id for row in timeline_rows if row.analysis_job_id is not None
    }
    for job in jobs:
        label = _job_label(job)
        append_event(
            event_id=f"job:{job.id}:queued",
            timestamp=job.created_at,
            kind="job",
            source=normalize_source(job.job_type),
            event_type="job.queued",
            title=f"{label} analysis queued",
            refs={
                "job_id": job.id,
                "artifact_id": job.artifact_id,
                "history_id": job.history_id,
            },
            details={
                "job_type": job.job_type,
                "queue": job.queue_name,
                "state": job.state,
                "progress": job.progress,
            },
        )
        if job.started_at:
            append_event(
                event_id=f"job:{job.id}:started",
                timestamp=job.started_at,
                kind="job",
                source=normalize_source(job.job_type),
                event_type="job.started",
                title=f"{label} analysis started",
                refs={
                    "job_id": job.id,
                    "artifact_id": job.artifact_id,
                    "history_id": job.history_id,
                },
                details={
                    "job_type": job.job_type,
                    "queue": job.queue_name,
                    "state": job.state,
                },
            )
        # A completed/partial job normally also writes a TimelineEvent; only
        # emit a job terminal event when that marker is missing or the job failed.
        # Running/queued jobs are represented by their queued/started events.
        if job.state in {"failed", "succeeded", "partial"} and (
            job.state == "failed" or job.id not in timeline_job_ids
        ):
            state = str(job.state or "unknown")
            terminal_type = {
                "failed": "job.failed",
                "partial": "job.partial",
                "succeeded": "job.completed",
            }.get(state, f"job.{state}")
            append_event(
                event_id=f"job:{job.id}:terminal",
                timestamp=job.finished_at or job.updated_at or job.created_at,
                kind="job",
                source=normalize_source(job.job_type),
                event_type=terminal_type,
                title=f"{label} analysis {state}",
                refs={
                    "job_id": job.id,
                    "artifact_id": job.artifact_id,
                    "history_id": job.history_id,
                },
                details={
                    "job_type": job.job_type,
                    "state": state,
                    "stage": job.stage,
                    "progress": job.progress,
                    "error_message": job.error_message,
                    "summary": job.get_result_summary(),
                },
            )

    for finding in findings:
        append_event(
            event_id=f"finding:{finding.id}",
            timestamp=finding.created_at,
            kind="finding",
            source=normalize_source(finding.source_type),
            event_type="finding.detected",
            title=_clean_text(finding.title, 255) or "Detection finding",
            severity=normalize_severity(finding.severity),
            refs={
                "finding_id": finding.id,
                "job_id": finding.analysis_job_id,
            },
            details={
                "category": finding.category,
                "indicator": finding.indicator,
                "score": finding.score,
                "event_ref": finding.event_ref,
                "status": normalize_finding_status(finding.status),
                "assignee": finding.assignee,
                "due_at": to_rfc3339(finding.due_at),
                "sla_state": finding_sla(finding)["state"],
            },
        )

    for rule_match in rule_matches:
        engine = normalize_source(rule_match.rule_engine or "sigma")
        append_event(
            event_id=f"rule_match:{rule_match.id}",
            timestamp=rule_match.created_at,
            kind="rule_match",
            source=engine,
            event_type=f"{engine}.match",
            title=_clean_text(rule_match.rule_title, 255) or "Rule match",
            severity=normalize_severity(rule_match.rule_level),
            refs={
                "rule_match_id": rule_match.id,
                "finding_id": rule_match.finding_id,
                "job_id": rule_match.analysis_job_id,
            },
            details={
                "rule_engine": rule_match.rule_engine,
                "rule_id": rule_match.rule_id,
                "rule_level": rule_match.rule_level,
                "event_index": rule_match.event_index,
            },
        )

    for row in timeline_rows:
        append_event(
            event_id=f"timeline:{row.id}",
            timestamp=row.event_ts or row.created_at,
            kind="analysis",
            source=normalize_source(row.source or "case"),
            event_type=_clean_text(row.event_type, 64) or "timeline.event",
            title=_clean_text(row.title, 255) or "Timeline event",
            refs={"timeline_event_id": row.id, "job_id": row.analysis_job_id},
            details=row.get_details(),
        )

    for event in events:
        event["search_text"] = _timeline_search_text(event)
    return events


def build_case_timeline(
    case: Case,
    *,
    sources: Any = None,
    kinds: Any = None,
    severities: Any = None,
    query: Any = None,
    since: Any = None,
    until: Any = None,
    limit: Any = None,
    order: str = "asc",
) -> Dict[str, Any]:
    """Merge artifacts, jobs, findings, rule matches and analysis markers.

    Filters are applied after the merge so events from every source share one
    ordering. ``since``/``until`` accept RFC 3339 timestamps (naive values are
    treated as UTC). ``order`` is ``asc`` (default) or ``desc``.
    """
    order = str(order or "asc").strip().lower()
    if order not in {"asc", "desc"}:
        raise ValueError("order must be 'asc' or 'desc'")
    since_dt = parse_timestamp_param(since)
    until_dt = parse_timestamp_param(until)
    if since_dt and until_dt and since_dt > until_dt:
        raise ValueError("since must not be later than until")

    try:
        limit_value = int(limit) if limit not in (None, "") else DEFAULT_TIMELINE_LIMIT
    except (TypeError, ValueError):
        limit_value = DEFAULT_TIMELINE_LIMIT
    limit_value = max(1, min(MAX_TIMELINE_LIMIT, limit_value))

    source_filter = _split_filter(sources, normalize_source)
    kind_filter = _split_filter(kinds, lambda value: value)
    severity_filter = _split_filter(severities, lambda value: normalize_severity(value, default=""))
    severity_filter.discard("")
    query_text = str(query or "").strip().lower()

    events = _raw_timeline_events(case)
    selected: List[Dict[str, Any]] = []
    for event in events:
        event_source = normalize_source(event["source"])
        if source_filter and event_source not in source_filter:
            continue
        if kind_filter and str(event["kind"]).lower() not in kind_filter:
            continue
        if severity_filter and str(event.get("severity") or "").lower() not in severity_filter:
            continue
        timestamp = event["_ts"]
        if since_dt and timestamp < since_dt:
            continue
        if until_dt and timestamp > until_dt:
            continue
        if query_text and query_text not in event["search_text"]:
            continue
        selected.append(event)

    selected.sort(key=lambda item: (item["_ts"], str(item["kind"]), str(item["id"])))
    if order == "desc":
        selected.reverse()

    total = len(selected)
    page = selected[:limit_value]
    items: List[Dict[str, Any]] = []
    for event in page:
        event["integrity_hash"] = _event_integrity_hash(event)
        output = {key: value for key, value in event.items() if key not in {"_ts", "search_text"}}
        items.append(output)

    return {
        "case": case_summary(case),
        "generated_at": to_rfc3339(_now_utc()),
        "count": len(items),
        "total": total,
        "limit": limit_value,
        "order": order,
        "filters": {
            "source": sorted(source_filter),
            "kind": sorted(kind_filter),
            "severity": sorted(severity_filter),
            "q": query_text,
            "since": to_rfc3339(since_dt),
            "until": to_rfc3339(until_dt),
        },
        "items": items,
    }


# ---------------------------------------------------------------------------
# Evidence chain-of-custody manifest
# ---------------------------------------------------------------------------


def _username_map(user_ids: Iterable[Optional[int]]) -> Dict[int, str]:
    ids = sorted({int(user_id) for user_id in user_ids if user_id is not None})
    if not ids:
        return {}
    rows = User.query.filter(User.id.in_(ids)).all()
    return {user.id: user.username for user in rows}


def _artifact_integrity(artifact: Artifact, *, verify: bool) -> Dict[str, Any]:
    recorded = (artifact.sha256 or "").strip().lower() or None
    storage_path = artifact.storage_path or ""
    stored_present = bool(storage_path) and os.path.isfile(storage_path)
    computed: Optional[str] = None
    if verify and stored_present:
        try:
            computed = _sha256_file(storage_path)
        except OSError:
            computed = None

    if not verify:
        status = "skipped"
    elif not recorded:
        status = "unhashed"
    elif not stored_present or computed is None:
        status = "unavailable"
    elif computed == recorded:
        status = "verified"
    else:
        status = "mismatch"

    return {
        "algorithm": "sha256",
        "recorded_sha256": recorded,
        "computed_sha256": computed,
        "status": status,
        "verified": status == "verified",
        "stored_file_present": stored_present,
    }


def build_evidence_manifest(case: Case, *, verify: bool = True) -> Dict[str, Any]:
    """Return chain-of-custody details for every artifact in a case.

    When ``verify`` is true, the SHA-256 recorded at ingestion is re-computed
    from the stored file. A changed or missing file is reported as ``mismatch``
    or ``unavailable`` instead of being silently accepted.
    """
    artifacts = (
        Artifact.query.filter_by(case_id=case.id)
        .order_by(Artifact.created_at.asc(), Artifact.id.asc())
        .all()
    )
    jobs = (
        AnalysisJob.query.filter_by(case_id=case.id)
        .order_by(AnalysisJob.created_at.asc(), AnalysisJob.id.asc())
        .all()
    )
    jobs_by_artifact: Dict[int, List[AnalysisJob]] = defaultdict(list)
    for job in jobs:
        if job.artifact_id is not None:
            jobs_by_artifact[job.artifact_id].append(job)

    usernames = _username_map(
        [artifact.uploaded_by_user_id for artifact in artifacts]
        + [job.submitted_by_user_id for job in jobs]
    )

    summary = {
        "artifacts": 0,
        "verified": 0,
        "mismatch": 0,
        "unavailable": 0,
        "unhashed": 0,
        "skipped": 0,
    }
    items: List[Dict[str, Any]] = []
    for artifact in artifacts:
        integrity = _artifact_integrity(artifact, verify=verify)
        status = integrity["status"]
        summary["artifacts"] += 1
        if status in summary:
            summary[status] += 1

        related_jobs = jobs_by_artifact.get(artifact.id, [])
        custody: List[Dict[str, Any]] = [
            {
                "event": "artifact.registered",
                "at": to_rfc3339(artifact.created_at),
                "actor_user_id": artifact.uploaded_by_user_id,
                "actor_username": usernames.get(artifact.uploaded_by_user_id),
            }
        ]
        for job in related_jobs:
            actor = {
                "actor_user_id": job.submitted_by_user_id,
                "actor_username": usernames.get(job.submitted_by_user_id),
            }
            custody.append(
                {
                    "event": "job.submitted",
                    "at": to_rfc3339(job.created_at),
                    "job_id": job.id,
                    "job_type": job.job_type,
                    "state": job.state,
                    **actor,
                }
            )
            if job.finished_at:
                custody.append(
                    {
                        "event": f"job.{job.state}",
                        "at": to_rfc3339(job.finished_at),
                        "job_id": job.id,
                        "job_type": job.job_type,
                        "state": job.state,
                        **actor,
                    }
                )

        items.append(
            {
                "evidence_ref": f"artifact:{artifact.id}",
                "artifact_id": artifact.id,
                "filename": artifact.filename,
                "artifact_type": artifact.artifact_type,
                "sha256": integrity["recorded_sha256"],
                "size_bytes": artifact.size_bytes,
                "created_at": to_rfc3339(artifact.created_at),
                "uploaded_by": {
                    "user_id": artifact.uploaded_by_user_id,
                    "username": usernames.get(artifact.uploaded_by_user_id),
                },
                "storage": {
                    "backend": artifact.storage_backend,
                    "reference": artifact.filename,
                    "stored_file_present": integrity["stored_file_present"],
                },
                "integrity": integrity,
                "custody": custody,
                "jobs": [
                    {
                        "id": job.id,
                        "job_type": job.job_type,
                        "state": job.state,
                        "created_at": to_rfc3339(job.created_at),
                        "finished_at": to_rfc3339(job.finished_at),
                        "history_id": job.history_id,
                    }
                    for job in related_jobs
                ],
                "metadata": _artifact_metadata(artifact),
            }
        )

    return {
        "case": case_summary(case),
        "generated_at": to_rfc3339(_now_utc()),
        "verify": bool(verify),
        "count": len(items),
        "summary": {
            **summary,
            "all_verified": bool(items) and summary["verified"] == len(items),
            "tamper_detected": summary["mismatch"] > 0,
        },
        "items": items,
    }


# ---------------------------------------------------------------------------
# security-findings v0.1 export
# ---------------------------------------------------------------------------


def _source() -> Dict[str, str]:
    return {"tool": TOOL_NAME, "version": TOOL_VERSION, "url": TOOL_URL}


def _generated_at_value(value: Any) -> str:
    dt = _as_utc(value)
    return to_rfc3339(dt or _now_utc())


def _bundle_text(value: Any, limit: int) -> Optional[str]:
    """Strip and cap free text for a bundle field without collapsing newlines."""
    text = str(value or "").strip()
    if not text:
        return None
    if len(text) > limit:
        return text[: max(0, limit - 3)].rstrip() + "..."
    return text


def _finding_content(case: Case, finding: Finding) -> Tuple[str, bool, int]:
    payload = {
        "record": "forensis_finding",
        "case_key": case.case_key,
        "finding": {
            "id": finding.id,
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
            "triaged_at": to_rfc3339(finding.triaged_at),
            "triaged_by": finding.triaged_by,
            "due_at": to_rfc3339(finding.due_at),
            "sla": finding_sla(finding),
            "updated_at": to_rfc3339(finding.updated_at),
            "created_at": to_rfc3339(finding.created_at),
            "raw": finding.get_raw(),
        },
    }
    return _serialize_evidence_content(payload)


def _rule_match_content(rule_match: RuleMatch) -> Tuple[str, bool, int]:
    payload = {
        "record": "forensis_rule_match",
        "rule_match": {
            "id": rule_match.id,
            "rule_engine": rule_match.rule_engine,
            "rule_id": rule_match.rule_id,
            "rule_title": rule_match.rule_title,
            "rule_level": rule_match.rule_level,
            "event_index": rule_match.event_index,
            "created_at": to_rfc3339(rule_match.created_at),
            "match": rule_match.get_match(),
        },
    }
    return _serialize_evidence_content(payload)


def _serialize_evidence_content(payload: Dict[str, Any]) -> Tuple[str, bool, int]:
    text = json.dumps(payload, indent=2, sort_keys=True, default=str)
    original_chars = len(text)
    truncated = False
    if original_chars > MAX_EVIDENCE_CONTENT_CHARS:
        text = text[:MAX_EVIDENCE_CONTENT_CHARS]
        truncated = True
    return text, truncated, original_chars


def _evidence_record(
    *,
    evidence_id: str,
    kind: str,
    collected_at: str,
    summary: str,
    asset: Dict[str, str],
    finding_id: Optional[str] = None,
    content: Optional[str] = None,
    reference: Optional[str] = None,
    content_hash: Optional[str] = None,
    size_bytes: Optional[int] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "id": evidence_id,
        "kind": kind,
        "source_tool": TOOL_NAME,
        "collected_at": collected_at,
        "summary": _clean_text(summary, 2048) or "Forensis evidence record",
        "asset": asset,
    }
    if finding_id:
        record["finding_id"] = finding_id
    if content is not None:
        record["content"] = content
        record["hash"] = content_hash or _sha256_text(content)
        record["size_bytes"] = size_bytes if size_bytes is not None else len(content.encode("utf-8"))
    else:
        if content_hash is not None:
            record["hash"] = content_hash
        if size_bytes is not None:
            record["size_bytes"] = max(0, int(size_bytes))
    if reference:
        record["reference"] = reference[:MAX_REFERENCE_LENGTH]
    if metadata:
        record["metadata"] = metadata
    return record


def build_security_findings_bundle(
    case: Case,
    *,
    generated_by: Optional[str] = None,
    generated_at: Any = None,
) -> Dict[str, Any]:
    """Build a security-findings v0.1 bundle for a Forensis case.

    Forensis findings and Sigma rule matches both become bundle findings. Each
    finding references at least one evidence record: the serialized detection
    record, plus the case artifact (with its ingestion SHA-256) when the
    detection belongs to an artifact-backed analysis job.
    """
    generated_at_text = _generated_at_value(generated_at)
    artifacts = (
        Artifact.query.filter_by(case_id=case.id)
        .order_by(Artifact.created_at.asc(), Artifact.id.asc())
        .all()
    )
    jobs = (
        AnalysisJob.query.filter_by(case_id=case.id)
        .order_by(AnalysisJob.created_at.asc(), AnalysisJob.id.asc())
        .all()
    )
    findings = (
        Finding.query.filter_by(case_id=case.id)
        .order_by(Finding.created_at.asc(), Finding.id.asc())
        .all()
    )
    rule_matches = (
        RuleMatch.query.filter_by(case_id=case.id)
        .order_by(RuleMatch.created_at.asc(), RuleMatch.id.asc())
        .all()
    )

    artifacts_by_id = {artifact.id: artifact for artifact in artifacts}
    jobs_by_id = {job.id: job for job in jobs}

    bundle_findings: List[Dict[str, Any]] = []
    bundle_evidence: List[Dict[str, Any]] = []
    used_finding_ids: Set[str] = set()
    used_evidence_ids: Set[str] = set()
    record_evidence: Dict[str, List[str]] = {}
    finding_record_by_db_id: Dict[int, Dict[str, Any]] = {}
    artifact_evidence_ids: Dict[int, str] = {}

    def artifact_evidence(artifact: Artifact) -> str:
        existing = artifact_evidence_ids.get(artifact.id)
        if existing:
            return existing
        recorded = (artifact.sha256 or "").strip().lower()
        content_hash = f"sha256:{recorded}" if _HEX64.match(recorded) else None
        evidence_id = _unique_id(
            "ev:artifact:" + _stable_digest(case.case_key or f"case-{case.id}", artifact.id, length=16),
            used_evidence_ids,
        )
        asset = _artifact_asset(case, artifact)
        metadata: Dict[str, Any] = {
            "forensis_artifact_id": artifact.id,
            "artifact_type": artifact.artifact_type,
            "storage_backend": artifact.storage_backend,
            "case_key": case.case_key,
            "uploaded_by_user_id": artifact.uploaded_by_user_id,
            "recorded_sha256": recorded or None,
            "artifact_metadata": _artifact_metadata(artifact),
        }
        record = _evidence_record(
            evidence_id=evidence_id,
            kind="artifact",
            collected_at=to_rfc3339(artifact.created_at) or generated_at_text,
            summary=f"Artifact {artifact.filename} registered for case {case.case_key}",
            asset=asset,
            reference=f"artifact:{artifact.id} {artifact.filename}",
            content_hash=content_hash,
            size_bytes=artifact.size_bytes,
            metadata=metadata,
        )
        bundle_evidence.append(record)
        artifact_evidence_ids[artifact.id] = evidence_id
        return evidence_id

    def evidence_metadata_base(
        *,
        forensis_key: str,
        forensis_id: int,
        job: Optional[AnalysisJob],
        artifact: Optional[Artifact],
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {
            "case_key": case.case_key,
            forensis_key: forensis_id,
            "analysis_job_id": job.id if job else None,
            "artifact_id": artifact.id if artifact else None,
            "artifact_sha256": artifact.sha256 if artifact else None,
        }
        if extra:
            metadata.update(extra)
        return metadata

    for finding in findings:
        job = jobs_by_id.get(finding.analysis_job_id) if finding.analysis_job_id else None
        asset, artifact = _asset_for_job(case, job, artifacts_by_id)
        created_at = to_rfc3339(finding.created_at) or generated_at_text
        title = _clean_text(finding.title, MAX_TITLE_LENGTH) or "Detection finding"
        category = normalize_category(finding.category, finding.source_type, title)
        severity = normalize_severity(finding.severity)
        finding_id = _unique_id(
            "forensis:finding:"
            + _stable_digest(
                case.case_key or f"case-{case.id}",
                finding.source_type,
                finding.category,
                title,
                finding.indicator,
                length=16,
            ),
            used_finding_ids,
        )

        content, truncated, original_chars = _finding_content(case, finding)
        evidence_id = _unique_id(
            "ev:" + _stable_digest(finding_id, "detection", finding.id, length=16),
            used_evidence_ids,
        )
        evidence = _evidence_record(
            evidence_id=evidence_id,
            kind="match",
            collected_at=created_at,
            summary=f"Forensis {finding.source_type} detection: {title}",
            asset=asset,
            finding_id=finding_id,
            content=content,
            reference=f"case:{case.case_key} finding:{finding.id}",
            metadata=evidence_metadata_base(
                forensis_key="forensis_finding_id",
                forensis_id=finding.id,
                job=job,
                artifact=artifact,
                extra={
                    "source_type": finding.source_type,
                    "category": finding.category,
                    "indicator": finding.indicator,
                    "event_ref": finding.event_ref,
                    "content_truncated": truncated,
                    "original_content_chars": original_chars,
                },
            ),
        )
        bundle_evidence.append(evidence)
        evidence_ids = [evidence_id]
        if artifact is not None:
            evidence_ids.append(artifact_evidence(artifact))

        triage_status = normalize_finding_status(finding.status)
        record: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "id": finding_id,
            "source": _source(),
            "title": title,
            "severity": severity,
            "status": triage_status,
            "category": category,
            "created_at": created_at,
            "asset": asset,
            "evidence": evidence_ids,
            "attributes": {
                "forensis_finding_id": finding.id,
                "case_key": case.case_key,
                "source_type": finding.source_type,
                "original_category": finding.category,
                "indicator": finding.indicator,
                "score": finding.score,
                "event_ref": finding.event_ref,
                "analysis_job_id": finding.analysis_job_id,
                "artifact_id": artifact.id if artifact else None,
                "artifact_sha256": artifact.sha256 if artifact else None,
                "history_id": job.history_id if job else None,
            },
        }
        description = _clean_text(finding.description, MAX_DESCRIPTION_LENGTH)
        if description and description != title:
            record["description"] = description
        remediation = _bundle_text(finding.remediation, 8192)
        if remediation:
            record["remediation"] = remediation
        if finding.assignee:
            record["attributes"]["assignee"] = str(finding.assignee)[:255]
        if finding.triage_note:
            record["attributes"]["triage_note"] = str(finding.triage_note)[:2000]
        if finding.triaged_by:
            record["attributes"]["triaged_by"] = str(finding.triaged_by)[:150]
        if finding.triaged_at:
            record["attributes"]["triaged_at"] = to_rfc3339(finding.triaged_at)
        if finding.due_at:
            record["attributes"]["due_at"] = to_rfc3339(finding.due_at)
            record["attributes"]["sla_state"] = finding_sla(finding)["state"]
        triage_touched = bool(
            triage_status != "open"
            or finding.assignee
            or finding.remediation
            or finding.triage_note
            or finding.triaged_at
            or finding.due_at
        )
        if triage_touched:
            updated_at = to_rfc3339(finding.updated_at or finding.triaged_at or finding.created_at)
            if updated_at:
                record["updated_at"] = updated_at
        identifiers: Dict[str, Any] = {}
        indicator = _clean_text(finding.indicator, 256)
        if indicator:
            identifiers["alert_id"] = indicator
        if identifiers:
            record["identifiers"] = identifiers

        bundle_findings.append(record)
        finding_record_by_db_id[finding.id] = record
        record_evidence[record["id"]] = list(evidence_ids)

    for rule_match in rule_matches:
        job = jobs_by_id.get(rule_match.analysis_job_id) if rule_match.analysis_job_id else None
        asset, artifact = _asset_for_job(case, job, artifacts_by_id)
        created_at = to_rfc3339(rule_match.created_at) or generated_at_text
        title = _clean_text(rule_match.rule_title, MAX_TITLE_LENGTH) or "Sigma rule match"

        linked_record = finding_record_by_db_id.get(rule_match.finding_id) if rule_match.finding_id else None
        if linked_record is not None:
            # The rule match belongs to a finding Forensis already emitted. Keep
            # the match as supporting evidence instead of a duplicate finding.
            content, truncated, original_chars = _rule_match_content(rule_match)
            evidence_id = _unique_id(
                "ev:" + _stable_digest(linked_record["id"], "rule_match", rule_match.id, length=16),
                used_evidence_ids,
            )
            evidence = _evidence_record(
                evidence_id=evidence_id,
                kind="match",
                collected_at=created_at,
                summary=f"Forensis {rule_match.rule_engine} match: {title}",
                asset=asset,
                finding_id=linked_record["id"],
                content=content,
                reference=f"case:{case.case_key} rule_match:{rule_match.id}",
                metadata=evidence_metadata_base(
                    forensis_key="forensis_rule_match_id",
                    forensis_id=rule_match.id,
                    job=job,
                    artifact=artifact,
                    extra={
                        "rule_engine": rule_match.rule_engine,
                        "rule_id": rule_match.rule_id,
                        "rule_level": rule_match.rule_level,
                        "event_index": rule_match.event_index,
                        "content_truncated": truncated,
                        "original_content_chars": original_chars,
                    },
                ),
            )
            bundle_evidence.append(evidence)
            linked_ids = record_evidence[linked_record["id"]]
            if evidence_id not in linked_ids:
                linked_ids.append(evidence_id)
            if artifact is not None:
                artifact_id = artifact_evidence(artifact)
                if artifact_id not in linked_ids:
                    linked_ids.append(artifact_id)
            continue

        finding_id = _unique_id(
            "forensis:rule:"
            + _stable_digest(
                case.case_key or f"case-{case.id}",
                rule_match.rule_engine,
                rule_match.rule_id,
                title,
                rule_match.event_index,
                json.dumps(rule_match.get_match(), sort_keys=True, default=str),
                length=16,
            ),
            used_finding_ids,
        )
        content, truncated, original_chars = _rule_match_content(rule_match)
        evidence_id = _unique_id(
            "ev:" + _stable_digest(finding_id, "detection", rule_match.id, length=16),
            used_evidence_ids,
        )
        evidence = _evidence_record(
            evidence_id=evidence_id,
            kind="match",
            collected_at=created_at,
            summary=f"Forensis {rule_match.rule_engine or 'sigma'} match: {title}",
            asset=asset,
            finding_id=finding_id,
            content=content,
            reference=f"case:{case.case_key} rule_match:{rule_match.id}",
            metadata=evidence_metadata_base(
                forensis_key="forensis_rule_match_id",
                forensis_id=rule_match.id,
                job=job,
                artifact=artifact,
                extra={
                    "rule_engine": rule_match.rule_engine,
                    "rule_id": rule_match.rule_id,
                    "rule_level": rule_match.rule_level,
                    "event_index": rule_match.event_index,
                    "content_truncated": truncated,
                    "original_content_chars": original_chars,
                },
            ),
        )
        bundle_evidence.append(evidence)
        evidence_ids = [evidence_id]
        if artifact is not None:
            evidence_ids.append(artifact_evidence(artifact))

        rule_description_parts = []
        if rule_match.rule_id:
            rule_description_parts.append(f"rule_id={rule_match.rule_id}")
        if rule_match.event_index is not None:
            rule_description_parts.append(f"event_index={rule_match.event_index}")
        if rule_match.rule_level:
            rule_description_parts.append(f"rule_level={rule_match.rule_level}")

        record = {
            "schema_version": SCHEMA_VERSION,
            "id": finding_id,
            "source": _source(),
            "title": title,
            "description": (
                "Detection reported by the Forensis "
                f"{rule_match.rule_engine or 'sigma'} rule engine"
                + (f" ({', '.join(rule_description_parts)})." if rule_description_parts else ".")
            ),
            "severity": normalize_severity(rule_match.rule_level),
            "status": "open",
            "category": "alert",
            "created_at": created_at,
            "asset": asset,
            "evidence": evidence_ids,
            "attributes": {
                "forensis_rule_match_id": rule_match.id,
                "case_key": case.case_key,
                "rule_engine": rule_match.rule_engine,
                "rule_id": rule_match.rule_id,
                "rule_level": rule_match.rule_level,
                "event_index": rule_match.event_index,
                "analysis_job_id": rule_match.analysis_job_id,
                "artifact_id": artifact.id if artifact else None,
                "artifact_sha256": artifact.sha256 if artifact else None,
                "history_id": job.history_id if job else None,
            },
        }
        rule_id = _clean_text(rule_match.rule_id, 256)
        if rule_id:
            record["identifiers"] = {"rule_id": rule_id}

        bundle_findings.append(record)
        record_evidence[record["id"]] = list(evidence_ids)

    # Attach the final evidence lists. Rule matches linked to an existing
    # finding may have appended evidence after that finding was created.
    for record in bundle_findings:
        ids: List[str] = []
        for evidence_id in record_evidence.get(record["id"], []):
            if evidence_id not in ids:
                ids.append(evidence_id)
        record["evidence"] = ids

    by_status = {status: 0 for status in STATUSES}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for record in bundle_findings:
        by_status[record["status"]] += 1
        by_severity[record["severity"]] += 1

    attributes: Dict[str, Any] = {
        "case": {
            "id": case.id,
            "case_key": case.case_key,
            "title": case.title,
            "status": case.status,
            "severity": case.severity,
            "tenant_id": case.tenant_id,
            "schema_version": case.schema_version,
        },
        "counts": {
            "findings": len(bundle_findings),
            "evidence": len(bundle_evidence),
            "forensis_findings": len(findings),
            "rule_matches": len(rule_matches),
            "artifacts": len(artifacts),
        },
        "mapping": {
            "status": (
                "Forensis findings export their triage lifecycle status (open, "
                "triaged, in_progress, resolved, accepted, false_positive). "
                "Standalone Sigma rule matches have no finding lifecycle row and "
                "are exported as 'open'."
            ),
            "remediation": (
                "The finding remediation text is exported when an analyst has "
                "recorded one; assignee, triage note and triage metadata stay in "
                "attributes."
            ),
            "evidence_content_limit_chars": MAX_EVIDENCE_CONTENT_CHARS,
            "artifact_hash": (
                "Artifact SHA-256 is recorded at ingestion. Re-verify stored "
                "files through the case evidence endpoint before relying on it."
            ),
        },
    }
    if generated_by:
        attributes["generated_by"] = str(generated_by)[:150]

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": generated_at_text,
        "source": _source(),
        "findings": bundle_findings,
        "evidence": bundle_evidence,
        "summary": {
            "total": len(bundle_findings),
            "by_status": by_status,
            "by_severity": by_severity,
        },
        "attributes": attributes,
    }


# ---------------------------------------------------------------------------
# Case detail used by the workspace API
# ---------------------------------------------------------------------------


def build_case_detail(case: Case) -> Dict[str, Any]:
    artifacts = (
        Artifact.query.filter_by(case_id=case.id)
        .order_by(Artifact.created_at.asc(), Artifact.id.asc())
        .all()
    )
    jobs = (
        AnalysisJob.query.filter_by(case_id=case.id)
        .order_by(AnalysisJob.created_at.asc(), AnalysisJob.id.asc())
        .all()
    )
    findings = (
        Finding.query.filter_by(case_id=case.id)
        .order_by(Finding.created_at.asc(), Finding.id.asc())
        .all()
    )
    rule_matches = (
        RuleMatch.query.filter_by(case_id=case.id)
        .order_by(RuleMatch.created_at.asc(), RuleMatch.id.asc())
        .all()
    )
    rule_drafts = (
        RuleDraft.query.filter_by(case_id=case.id)
        .order_by(RuleDraft.rule_engine.asc(), RuleDraft.created_at.asc(), RuleDraft.id.asc())
        .all()
    )
    usernames = _username_map(
        [case.owner_user_id]
        + [artifact.uploaded_by_user_id for artifact in artifacts]
        + [job.submitted_by_user_id for job in jobs]
    )

    return {
        "case": case_summary(case),
        "owner": {
            "user_id": case.owner_user_id,
            "username": usernames.get(case.owner_user_id),
        },
        "counts": case_counts(case),
        "artifacts": [
            {
                "id": artifact.id,
                "artifact_type": artifact.artifact_type,
                "filename": artifact.filename,
                "storage_backend": artifact.storage_backend,
                "size_bytes": artifact.size_bytes,
                "sha256": (artifact.sha256 or "").lower() or None,
                "created_at": to_rfc3339(artifact.created_at),
                "uploaded_by": {
                    "user_id": artifact.uploaded_by_user_id,
                    "username": usernames.get(artifact.uploaded_by_user_id),
                },
                "metadata": _artifact_metadata(artifact),
            }
            for artifact in artifacts
        ],
        "jobs": [job.as_status() for job in jobs],
        "findings": [
            {
                **triage_finding_summary(finding),
                "severity": normalize_severity(finding.severity),
                "job_id": finding.analysis_job_id,
            }
            for finding in findings
        ],
        "finding_triage": triage_summary(findings),
        "rule_matches": [
            {
                "id": rule_match.id,
                "rule_engine": rule_match.rule_engine,
                "rule_id": rule_match.rule_id,
                "rule_title": rule_match.rule_title,
                "rule_level": rule_match.rule_level,
                "event_index": rule_match.event_index,
                "created_at": to_rfc3339(rule_match.created_at),
                "job_id": rule_match.analysis_job_id,
            }
            for rule_match in rule_matches
        ],
        "rule_drafts": [
            {
                "id": draft.id,
                "rule_engine": draft.rule_engine,
                "rule_id": draft.rule_id,
                "rule_name": draft.rule_name,
                "level": draft.level,
                "validation_status": draft.validation_status,
                "finding_id": draft.finding_id,
                "job_id": draft.analysis_job_id,
                "created_at": to_rfc3339(draft.created_at),
            }
            for draft in rule_drafts
        ],
    }
