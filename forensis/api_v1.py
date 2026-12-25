"""REST API v1 blueprint for Forensis SPA frontend."""

import hmac
import json
import os
import re
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, make_response, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import case, func, or_

from forensis import login_throttle
from forensis.analyzers.correlation_engine import correlate_recent_analyses
from forensis.audit import audit_log
from forensis.models import AnalysisHistory, AnalysisJob, Case, Finding, RuleDraft, User, db
from forensis.services.analytics_service import clickhouse_overview, history_overview_fallback
from forensis.services.case_investigation_service import (
    build_case_detail,
    build_case_timeline,
    build_evidence_manifest,
    build_security_findings_bundle,
    case_counts,
    case_summary,
)
from forensis.services.finding_triage_service import (
    TriageValidationError,
    apply_finding_bulk_triage,
    apply_finding_filters,
    apply_finding_triage,
    finding_history,
    finding_summary,
    normalize_finding_status,
    parse_bulk_triage_payload,
    record_triage_audit,
    sla_summary,
)
from forensis.services.malware_package_ingest import (
    MAX_PACKAGE_BYTES,
    PackageIngestError,
    build_case_report_markdown,
    ingest_malware_package,
    rule_drafts_for_case,
)
from forensis.services.threatdock_handoff import (
    HandoffConflictError,
    HandoffValidationError,
    MAX_HANDOFF_BYTES,
    import_threatdock_handoff,
)
from forensis.services.velociraptor_ingest import (
    MAX_INPUT_BYTES as VQL_MAX_INPUT_BYTES,
    VqlIngestError,
    ingest_velociraptor_results,
)
from forensis.services.velociraptor_live import (
    VqlLiveError,
    create_live_hunt,
    live_bridge_config,
    live_hunt_results_and_ingest,
    live_query_and_ingest,
    live_status,
    parse_hunt_request,
    parse_hunt_results_request,
    parse_live_query_request,
)

api = Blueprint("api_v1", __name__, url_prefix="/api/v1")


def _auth_payload(user):
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "roles": user.get_roles(),
        "tenant_id": user.tenant_id,
        "mfa_enabled": user.mfa_enabled,
    }


def _tenant_history_query():
    query = AnalysisHistory.query
    if not current_user.has_role("super_admin"):
        query = query.filter(AnalysisHistory.tenant_id == current_user.tenant_id)
    return query


def _case_list_query():
    query = Case.query
    if not current_user.has_role("super_admin"):
        query = query.filter(Case.tenant_id == current_user.tenant_id)
        if not current_user.has_role("admin"):
            query = query.filter(Case.owner_user_id == current_user.id)
    return query


def _accessible_case(case_id):
    """Return ``(case, None)`` when the current user may read the case."""
    case = db.session.get(Case, int(case_id))
    if not case:
        return None, (jsonify({"error": "not_found"}), 404)
    if current_user.has_role("super_admin"):
        return case, None
    if case.tenant_id != current_user.tenant_id:
        return None, (jsonify({"error": "forbidden"}), 403)
    if not current_user.has_role("admin") and case.owner_user_id != current_user.id:
        return None, (jsonify({"error": "forbidden"}), 403)
    return case, None


def _truthy_query_arg(value, default=True):
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    return default


def _finding_access(finding_id):
    """Return ``(finding, None)`` or ``(None, "not_found"|"forbidden")``."""
    finding = db.session.get(Finding, int(finding_id))
    if not finding:
        return None, "not_found"
    if current_user.has_role("super_admin"):
        return finding, None
    if finding.tenant_id != current_user.tenant_id:
        return None, "forbidden"
    if current_user.has_role("admin"):
        return finding, None
    if finding.case_id:
        case = db.session.get(Case, finding.case_id)
        if case and case.tenant_id == current_user.tenant_id and case.owner_user_id == current_user.id:
            return finding, None
    if finding.analysis_job_id:
        job = db.session.get(AnalysisJob, finding.analysis_job_id)
        if job and job.tenant_id == current_user.tenant_id and job.submitted_by_user_id == current_user.id:
            return finding, None
    return None, "forbidden"


def _accessible_finding(finding_id):
    """Return ``(finding, None)`` when the current user may read the finding."""
    finding, code = _finding_access(finding_id)
    if code == "not_found":
        return None, (jsonify({"error": "not_found"}), 404)
    if code == "forbidden":
        return None, (jsonify({"error": "forbidden"}), 403)
    return finding, None


def _finding_list_query():
    query = Finding.query
    if current_user.has_role("super_admin"):
        return query
    query = query.filter(Finding.tenant_id == current_user.tenant_id)
    if current_user.has_role("admin"):
        return query
    owned_case_ids = db.session.query(Case.id).filter(
        Case.tenant_id == current_user.tenant_id,
        Case.owner_user_id == current_user.id,
    )
    own_job_ids = db.session.query(AnalysisJob.id).filter(
        AnalysisJob.tenant_id == current_user.tenant_id,
        AnalysisJob.submitted_by_user_id == current_user.id,
    )
    return query.filter(
        or_(
            Finding.case_id.in_(owned_case_ids),
            Finding.analysis_job_id.in_(own_job_ids),
        )
    )


def _case_key_map(case_ids):
    ids = {int(case_id) for case_id in case_ids if case_id}
    if not ids:
        return {}
    rows = Case.query.filter(Case.id.in_(ids)).with_entities(Case.id, Case.case_key).all()
    return {row[0]: row[1] for row in rows}


def _triage_payload_from_request():
    if request.is_json:
        payload = request.get_json(silent=True)
        return payload if payload is not None else {}
    if request.form:
        payload = {}
        for key in ("status", "assignee", "remediation", "note", "triage_note"):
            if key in request.form:
                payload[key] = request.form.get(key)
        return payload
    payload = request.get_json(silent=True)
    return payload if payload is not None else {}


_VQL_ERROR_MESSAGES = {
    "empty_vql_payload": "VQL payload is empty.",
    "invalid_vql_payload": "The VQL payload is invalid.",
    "payload_too_large": "VQL payload exceeds the size limit.",
    "too_many_rows": "VQL payload contains too many rows.",
    "too_many_columns": "VQL payload contains too many columns.",
    "case_not_found": "Case not found.",
    "forbidden": "Forbidden.",
}


def _error_response(error, default_code="error"):
    code = error.code if hasattr(error, "code") else default_code
    # Fixed, code-derived text only: exception messages are never echoed to the
    # client, so parser internals cannot leak through an error response.
    return (
        jsonify(
            {
                "error": code,
                "detail": _VQL_ERROR_MESSAGES.get(code, "The VQL payload could not be ingested."),
                "details": list(getattr(error, "details", []) or []),
            }
        ),
        getattr(error, "status_code", 400),
    )


def _handoff_config():
    token = (
        current_app.config.get("FORENSIS_HANDOFF_TOKEN")
        if current_app.config.get("FORENSIS_HANDOFF_TOKEN") is not None
        else os.getenv("FORENSIS_HANDOFF_TOKEN", "")
    )
    tenant = (
        current_app.config.get("FORENSIS_HANDOFF_TENANT_ID")
        if current_app.config.get("FORENSIS_HANDOFF_TENANT_ID") is not None
        else os.getenv("FORENSIS_HANDOFF_TENANT_ID", "")
    )
    owner = (
        current_app.config.get("FORENSIS_HANDOFF_OWNER")
        if current_app.config.get("FORENSIS_HANDOFF_OWNER") is not None
        else os.getenv("FORENSIS_HANDOFF_OWNER", "")
    )
    return str(token or "").strip(), (str(tenant or "").strip() or "default"), str(owner or "").strip()


def _malware_package_config():
    """Return ``(token, tenant_id, owner_username)`` for the package receiver."""
    token = (
        current_app.config.get("FORENSIS_MALWARE_PACKAGE_TOKEN")
        if current_app.config.get("FORENSIS_MALWARE_PACKAGE_TOKEN") is not None
        else os.getenv("FORENSIS_MALWARE_PACKAGE_TOKEN", "")
    )
    tenant = (
        current_app.config.get("FORENSIS_MALWARE_PACKAGE_TENANT_ID")
        if current_app.config.get("FORENSIS_MALWARE_PACKAGE_TENANT_ID") is not None
        else os.getenv("FORENSIS_MALWARE_PACKAGE_TENANT_ID", "")
    )
    owner = (
        current_app.config.get("FORENSIS_MALWARE_PACKAGE_OWNER")
        if current_app.config.get("FORENSIS_MALWARE_PACKAGE_OWNER") is not None
        else os.getenv("FORENSIS_MALWARE_PACKAGE_OWNER", "")
    )
    return str(token or "").strip(), (str(tenant or "").strip() or "default"), str(owner or "").strip()


def _bearer_token():
    header = (request.headers.get("Authorization") or "").strip()
    parts = header.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def _extract_vql_request():
    """Return ``(raw_payload, options)`` from a JSON, form or multipart request.

    The JSON ``content`` wrapper is only recognised when every key belongs to
    the wrapper options; a VQL row/envelope that happens to contain a
    ``content`` column is still treated as raw VQL output. ``_content_type``
    in the returned options carries the MIME type of the VQL payload itself
    (the HTTP envelope content type is not useful for content wrappers).
    """
    options = {}
    option_keys = ("case_id", "format", "artifact", "artifact_name", "client", "title", "filename")
    wrapper_keys = set(option_keys) | {"content"}
    if request.is_json:
        parsed = request.get_json(silent=True)
        if isinstance(parsed, dict) and "content" in parsed and set(parsed) <= wrapper_keys:
            content = parsed.get("content")
            raw = content if isinstance(content, (str, bytes)) else json.dumps(content, ensure_ascii=False)
            for key in option_keys:
                if parsed.get(key) is not None:
                    options[key] = parsed.get(key)
            options["_content_type"] = None
        else:
            raw = request.get_data()
            if isinstance(parsed, dict):
                for key in option_keys:
                    if parsed.get(key) is not None:
                        options[key] = parsed.get(key)
            options["_content_type"] = request.content_type
        return raw, options
    for key in option_keys:
        value = request.form.get(key)
        if value not in (None, ""):
            options[key] = value
    uploaded = request.files.get("file")
    if uploaded is not None and uploaded.filename:
        raw = uploaded.read(VQL_MAX_INPUT_BYTES + 1)
        if len(raw) > VQL_MAX_INPUT_BYTES:
            raise VqlIngestError(
                f"VQL payload exceeds the {VQL_MAX_INPUT_BYTES} byte limit",
                code="payload_too_large",
                status_code=413,
            )
        options["filename"] = uploaded.filename
        options["_content_type"] = getattr(uploaded, "mimetype", None) or None
        return raw, options
    if request.form.get("content") is not None:
        options["_content_type"] = None
        return request.form.get("content"), options
    options["_content_type"] = request.content_type
    return request.get_data(), options


@api.route("/auth/me")
@login_required
def auth_me():
    return jsonify(_auth_payload(current_user))


@api.route("/auth/login", methods=["POST"])
def auth_login():
    if login_throttle.is_throttled():
        return jsonify({"error": "Too many failed login attempts"}), 429
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()
    otp = (data.get("otp") or "").strip()

    user = User.query.filter_by(username=username).first()
    from flask_bcrypt import Bcrypt

    bcrypt = Bcrypt()
    if not user or not bcrypt.check_password_hash(user.password_hash, password):
        login_throttle.record_failure()
        audit_log(
            "auth.login",
            "failed",
            actor_sub=username or "anonymous",
            tenant_id=user.tenant_id if user else None,
            metadata={"reason": "invalid_credentials"},
        )
        return jsonify({"error": "Invalid credentials"}), 401

    if user.mfa_enabled:
        import pyotp

        if not otp or not pyotp.TOTP(user.mfa_secret).verify(otp):
            if otp:
                login_throttle.record_failure()
            audit_log(
                "auth.login",
                "failed",
                actor_sub=user.username,
                actor_email=user.email,
                tenant_id=user.tenant_id,
                metadata={"reason": "mfa_required_or_invalid"},
            )
            return jsonify({"error": "MFA required", "mfa_required": True}), 403

    login_user(user)
    audit_log("auth.login", "succeeded", actor_sub=user.username, actor_email=user.email, tenant_id=user.tenant_id)
    return jsonify(_auth_payload(user))


@api.route("/auth/logout", methods=["POST"])
@login_required
def auth_logout():
    audit_log("auth.logout", "succeeded")
    logout_user()
    return jsonify({"status": "ok"})


@api.route("/cases")
@login_required
def cases():
    limit = max(1, min(request.args.get("limit", 100, type=int) or 100, 500))
    offset = max(0, request.args.get("offset", 0, type=int) or 0)
    status = (request.args.get("status") or "").strip().lower()

    query = _case_list_query()
    if status:
        query = query.filter(Case.status == status)
    total = query.count()
    rows = query.order_by(Case.updated_at.desc(), Case.id.desc()).offset(offset).limit(limit).all()

    items = []
    for case in rows:
        item = case_summary(case)
        item["counts"] = case_counts(case)
        items.append(item)
    return jsonify(
        {
            "items": items,
            "count": len(items),
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    )


@api.route("/cases/<int:case_id>")
@login_required
def case_detail(case_id):
    case, error = _accessible_case(case_id)
    if error:
        return error
    payload = build_case_detail(case)
    payload["links"] = {
        "timeline": url_for("api_v1.case_timeline", case_id=case.id),
        "evidence": url_for("api_v1.case_evidence", case_id=case.id),
        "findings": url_for("api_v1.findings", case_id=case.id),
        "rule_drafts": url_for("api_v1.case_rule_drafts", case_id=case.id),
        "report": url_for("api_v1.case_report", case_id=case.id),
        "export_security_findings": url_for(
            "api_v1.case_export_security_findings", case_id=case.id
        ),
    }
    return jsonify(payload)


@api.route("/cases/<int:case_id>/timeline")
@login_required
def case_timeline(case_id):
    case, error = _accessible_case(case_id)
    if error:
        return error
    order = (request.args.get("order") or "asc").strip().lower()
    try:
        payload = build_case_timeline(
            case,
            sources=request.args.get("source"),
            kinds=request.args.get("kind"),
            severities=request.args.get("severity"),
            query=request.args.get("q"),
            since=request.args.get("since"),
            until=request.args.get("until"),
            limit=request.args.get("limit"),
            order=order,
        )
    except ValueError:
        return jsonify(
            {
                "error": "invalid_filter",
                "detail": "Invalid timeline filter. Use RFC 3339 timestamps (since/until) and order=asc|desc.",
            }
        ), 400
    return jsonify(payload)


@api.route("/cases/<int:case_id>/evidence")
@login_required
def case_evidence(case_id):
    case, error = _accessible_case(case_id)
    if error:
        return error
    verify = _truthy_query_arg(request.args.get("verify"), default=True)
    payload = build_evidence_manifest(case, verify=verify)
    audit_log(
        "case.evidence.verify" if verify else "case.evidence.view",
        "succeeded",
        resource_type="case",
        resource_id=case.case_key,
        metadata={
            "verify": verify,
            "artifacts": payload["summary"]["artifacts"],
            "verified": payload["summary"]["verified"],
            "mismatch": payload["summary"]["mismatch"],
            "unavailable": payload["summary"]["unavailable"],
        },
    )
    return jsonify(payload)


@api.route("/cases/<int:case_id>/export/security-findings")
@login_required
def case_export_security_findings(case_id):
    case, error = _accessible_case(case_id)
    if error:
        return error
    bundle = build_security_findings_bundle(case, generated_by=current_user.username)
    audit_log(
        "case.export",
        "succeeded",
        resource_type="case",
        resource_id=case.case_key,
        metadata={
            "format": "security-findings",
            "findings": bundle["summary"]["total"],
            "evidence": len(bundle["evidence"]),
        },
    )
    safe_key = re.sub(r"[^A-Za-z0-9._-]+", "-", str(case.case_key or f"case-{case.id}")).strip("-")
    filename = f"{safe_key or f'case-{case.id}'}-security-findings.json"
    response = make_response(json.dumps(bundle, indent=2, ensure_ascii=False))
    response.headers["Content-Type"] = "application/json"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Finding triage lifecycle
# ---------------------------------------------------------------------------


@api.route("/findings")
@login_required
def findings():
    limit = max(1, min(request.args.get("limit", 100, type=int) or 100, 500))
    offset = max(0, request.args.get("offset", 0, type=int) or 0)
    sort = (request.args.get("sort") or "updated").strip().lower()
    if sort not in {"updated", "created", "due"}:
        return jsonify({"error": "invalid_filter", "details": ["sort must be one of: updated, created, due"]}), 400
    case_id = (request.args.get("case_id") or "").strip()
    if case_id:
        if not case_id.isdigit():
            return jsonify({"error": "invalid_filter", "detail": "case_id must be an integer"}), 400
        _, error = _accessible_case(case_id)
        if error:
            return error
    query = _finding_list_query()
    now = datetime.now(timezone.utc)
    try:
        query = apply_finding_filters(
            query,
            case_id=case_id or None,
            status=request.args.get("status"),
            severity=request.args.get("severity"),
            assignee=request.args.get("assignee"),
            source_type=request.args.get("source_type"),
            q=request.args.get("q"),
            unassigned=request.args.get("unassigned"),
            sla=request.args.get("sla"),
            overdue=request.args.get("overdue"),
            now=now,
        )
    except TriageValidationError as exc:
        return jsonify({"error": "invalid_filter", "details": exc.details}), 400

    total = query.count()
    by_status = {status: 0 for status in ("open", "triaged", "in_progress", "resolved", "accepted", "false_positive")}
    for status, count in (
        query.with_entities(Finding.status, func.count(Finding.id)).group_by(Finding.status).all()
    ):
        normalized = normalize_finding_status(status)
        by_status[normalized] = by_status.get(normalized, 0) + int(count)
    assigned = query.filter(Finding.assignee.isnot(None), Finding.assignee != "").count()
    sla = sla_summary(
        query.with_entities(Finding.status, Finding.due_at, Finding.assignee).all(),
        now=now,
    )

    if sort == "due":
        order_by = (
            case((Finding.due_at.is_(None), 1), else_=0),
            Finding.due_at.asc(),
            Finding.id.asc(),
        )
    elif sort == "created":
        order_by = (Finding.created_at.desc(), Finding.id.desc())
    else:
        order_by = (Finding.updated_at.desc(), Finding.created_at.desc(), Finding.id.desc())
    rows = query.order_by(*order_by).offset(offset).limit(limit).all()
    case_keys = _case_key_map(row.case_id for row in rows)
    items = []
    for row in rows:
        item = finding_summary(row)
        item["case_key"] = case_keys.get(row.case_id)
        items.append(item)
    return jsonify(
        {
            "items": items,
            "count": len(items),
            "total": total,
            "limit": limit,
            "offset": offset,
            "sort": sort,
            "triage": {
                "total": total,
                "by_status": by_status,
                "assigned": assigned,
                "unassigned": total - assigned,
                "sla": sla,
            },
        }
    )


@api.route("/findings/<int:finding_id>")
@login_required
def finding_detail(finding_id):
    finding, error = _accessible_finding(finding_id)
    if error:
        return error
    case = db.session.get(Case, finding.case_id) if finding.case_id else None
    payload = finding_summary(finding, include_raw=True)
    payload["case_key"] = case.case_key if case else None
    payload["history"] = finding_history(finding)
    payload["links"] = {
        "self": url_for("api_v1.finding_detail", finding_id=finding.id),
        "history": url_for("api_v1.finding_history_view", finding_id=finding.id),
        "case": url_for("api_v1.case_detail", case_id=finding.case_id) if finding.case_id else None,
    }
    return jsonify(payload)


@api.route("/findings/<int:finding_id>/history")
@login_required
def finding_history_view(finding_id):
    finding, error = _accessible_finding(finding_id)
    if error:
        return error
    limit = max(1, min(request.args.get("limit", 100, type=int) or 100, 500))
    items = finding_history(finding, limit=limit)
    return jsonify({"items": items, "count": len(items), "finding_id": finding.id})


@api.route("/findings/<int:finding_id>", methods=["PATCH"])
@api.route("/findings/<int:finding_id>/triage", methods=["POST"])
@login_required
def finding_triage(finding_id):
    finding, error = _accessible_finding(finding_id)
    if error:
        return error
    if not current_user.has_role("editor", "admin"):
        return jsonify({"error": "forbidden"}), 403
    payload = _triage_payload_from_request()
    try:
        result = apply_finding_triage(finding, payload, actor=current_user)
    except TriageValidationError as exc:
        return jsonify({"error": "invalid_triage", "details": exc.details}), 400
    case = db.session.get(Case, finding.case_id) if finding.case_id else None
    case_key = case.case_key if case else None
    if result["changed"]:
        record_triage_audit(finding, result, case_key=case_key, actor=current_user)
    response = finding_summary(finding, include_raw=True)
    response["case_key"] = case_key
    response["changed"] = result["changed"]
    response["updated_fields"] = result["updated_fields"]
    response["links"] = {
        "self": url_for("api_v1.finding_detail", finding_id=finding.id),
        "history": url_for("api_v1.finding_history_view", finding_id=finding.id),
        "case": url_for("api_v1.case_detail", case_id=finding.case_id) if finding.case_id else None,
    }
    return jsonify(response)


@api.route("/findings/bulk-triage", methods=["POST"])
@login_required
def finding_bulk_triage():
    """Apply one triage payload to several accessible findings atomically."""
    if not current_user.has_role("editor", "admin"):
        return jsonify({"error": "forbidden"}), 403
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    try:
        parsed = parse_bulk_triage_payload(payload)
    except TriageValidationError as exc:
        return jsonify({"error": "invalid_bulk_triage", "details": exc.details}), 400

    findings = []
    missing_ids = []
    forbidden_ids = []
    for finding_id in parsed["ids"]:
        finding, code = _finding_access(finding_id)
        if code == "not_found":
            missing_ids.append(finding_id)
        elif code == "forbidden":
            forbidden_ids.append(finding_id)
        else:
            findings.append(finding)
    if missing_ids:
        return (
            jsonify(
                {
                    "error": "not_found",
                    "detail": "One or more findings were not found; nothing was updated.",
                    "details": ["finding(s) not found: " + ", ".join(str(item) for item in missing_ids)],
                    "missing_ids": missing_ids,
                }
            ),
            404,
        )
    if forbidden_ids:
        return (
            jsonify(
                {
                    "error": "forbidden",
                    "detail": "One or more findings are not accessible; nothing was updated.",
                    "details": ["finding(s) forbidden: " + ", ".join(str(item) for item in forbidden_ids)],
                    "forbidden_ids": forbidden_ids,
                }
            ),
            403,
        )
    try:
        result = apply_finding_bulk_triage(findings, payload, actor=current_user)
    except TriageValidationError as exc:
        return jsonify({"error": "invalid_bulk_triage", "details": exc.details}), 400
    result["links"] = {
        "findings": url_for("api_v1.findings"),
    }
    return jsonify(result)


# ---------------------------------------------------------------------------
# Velociraptor VQL ingestion
# ---------------------------------------------------------------------------


@api.route("/integrations/velociraptor/ingest", methods=["POST"])
@login_required
def velociraptor_ingest():
    if not current_user.has_role("editor", "admin"):
        return jsonify({"error": "forbidden"}), 403
    if request.content_length and request.content_length > VQL_MAX_INPUT_BYTES + 1024 * 1024:
        return jsonify({"error": "payload_too_large", "details": [f"VQL payload exceeds the {VQL_MAX_INPUT_BYTES} byte limit"]}), 413
    try:
        raw, options = _extract_vql_request()
    except VqlIngestError as exc:
        return _error_response(exc)
    for key in ("case_id", "format", "artifact", "artifact_name", "client", "title", "filename"):
        if options.get(key) in (None, "") and request.args.get(key) not in (None, ""):
            options[key] = request.args.get(key)
    raw_size = len(raw) if isinstance(raw, bytes) else len(str(raw).encode("utf-8"))
    if raw_size > VQL_MAX_INPUT_BYTES:
        return (
            jsonify(
                {
                    "error": "payload_too_large",
                    "details": [f"VQL payload exceeds the {VQL_MAX_INPUT_BYTES} byte limit"],
                }
            ),
            413,
        )
    case_id = options.get("case_id")
    if case_id not in (None, ""):
        case_id_text = str(case_id).strip()
        if not case_id_text.isdigit():
            return jsonify({"error": "invalid_vql_payload", "details": ["case_id must be an integer"]}), 400
        _, error = _accessible_case(case_id_text)
        if error:
            return error
        case_id = int(case_id_text)
    else:
        case_id = None
    artifact_name = options.get("artifact") or options.get("artifact_name")
    try:
        result = ingest_velociraptor_results(
            raw,
            format=options.get("format"),
            filename=options.get("filename"),
            content_type=options.get("_content_type"),
            case_id=case_id,
            artifact_name=artifact_name,
            client=options.get("client"),
            title=options.get("title"),
            tenant_id=current_user.tenant_id,
            actor=current_user,
            upload_dir=current_app.config.get("UPLOAD_FOLDER"),
            source="api",
        )
    except VqlIngestError as exc:
        return _error_response(exc)
    case_key = result["case"]["case_key"]
    result["links"] = {
        "case": url_for("api_v1.case_detail", case_id=result["case"]["id"]),
        "timeline": url_for("api_v1.case_timeline", case_id=result["case"]["id"]),
        "evidence": url_for("api_v1.case_evidence", case_id=result["case"]["id"]),
        "export_security_findings": url_for(
            "api_v1.case_export_security_findings", case_id=result["case"]["id"]
        ),
    }
    result["case_key"] = case_key
    return jsonify(result), 201


# ---------------------------------------------------------------------------
# Velociraptor live API bridge
# ---------------------------------------------------------------------------


def _live_error_response(error):
    return (
        jsonify({"error": error.code, "detail": error.detail, "details": error.details}),
        error.status_code,
    )


def _live_payload():
    payload = request.get_json(silent=True)
    return payload if payload is not None else {}


def _live_links(case_id):
    return {
        "case": url_for("api_v1.case_detail", case_id=case_id),
        "timeline": url_for("api_v1.case_timeline", case_id=case_id),
        "evidence": url_for("api_v1.case_evidence", case_id=case_id),
        "export_security_findings": url_for(
            "api_v1.case_export_security_findings", case_id=case_id
        ),
    }


def _live_case_error(case_id):
    if case_id is None:
        return None
    _, error = _accessible_case(case_id)
    return error


@api.route("/integrations/velociraptor/live/status")
@login_required
def velociraptor_live_status():
    if not current_user.has_role("editor", "admin"):
        return jsonify({"error": "forbidden"}), 403
    return jsonify(live_status(current_app.config))


@api.route("/integrations/velociraptor/live/query", methods=["POST"])
@login_required
def velociraptor_live_query():
    if not current_user.has_role("admin"):
        return jsonify({"error": "forbidden"}), 403
    payload = _live_payload()
    try:
        parsed = parse_live_query_request(payload)
    except VqlLiveError as exc:
        return _live_error_response(exc)
    error = _live_case_error(parsed["case_id"])
    if error:
        return error
    try:
        result = live_query_and_ingest(
            parsed,
            config=live_bridge_config(current_app.config),
            actor=current_user,
            tenant_id=current_user.tenant_id,
            upload_dir=current_app.config.get("UPLOAD_FOLDER"),
            source="live_api",
        )
    except VqlLiveError as exc:
        return _live_error_response(exc)
    except VqlIngestError as exc:
        return _error_response(exc)
    case_id = result["case"]["id"]
    result["case_key"] = result["case"]["case_key"]
    result["links"] = _live_links(case_id)
    return jsonify(result), 201


@api.route("/integrations/velociraptor/live/hunts", methods=["POST"])
@login_required
def velociraptor_live_hunt():
    if not current_user.has_role("admin"):
        return jsonify({"error": "forbidden"}), 403
    payload = _live_payload()
    try:
        parsed = parse_hunt_request(payload)
    except VqlLiveError as exc:
        return _live_error_response(exc)
    error = _live_case_error(parsed["case_id"])
    if error:
        return error
    try:
        result = create_live_hunt(
            parsed,
            config=live_bridge_config(current_app.config),
            actor=current_user,
            tenant_id=current_user.tenant_id,
        )
    except VqlLiveError as exc:
        return _live_error_response(exc)
    except VqlIngestError as exc:
        return _error_response(exc)
    case = result.get("case")
    if case:
        result["case_key"] = case["case_key"]
        result["links"] = {
            "case": url_for("api_v1.case_detail", case_id=case["id"]),
            "timeline": url_for("api_v1.case_timeline", case_id=case["id"]),
        }
    else:
        result["case_key"] = None
        result["links"] = {"case": None, "timeline": None}
    return jsonify(result), 201


@api.route("/integrations/velociraptor/live/hunt-results", methods=["POST"])
@login_required
def velociraptor_live_hunt_results():
    if not current_user.has_role("admin"):
        return jsonify({"error": "forbidden"}), 403
    payload = _live_payload()
    try:
        parsed = parse_hunt_results_request(payload)
    except VqlLiveError as exc:
        return _live_error_response(exc)
    error = _live_case_error(parsed["case_id"])
    if error:
        return error
    try:
        result = live_hunt_results_and_ingest(
            parsed,
            config=live_bridge_config(current_app.config),
            actor=current_user,
            tenant_id=current_user.tenant_id,
            upload_dir=current_app.config.get("UPLOAD_FOLDER"),
            source="live_hunt",
        )
    except VqlLiveError as exc:
        return _live_error_response(exc)
    except VqlIngestError as exc:
        return _error_response(exc)
    case_id = result["case"]["id"]
    result["case_key"] = result["case"]["case_key"]
    result["links"] = _live_links(case_id)
    return jsonify(result), 201


# ---------------------------------------------------------------------------
# ThreatDock case-handoff receiver
# ---------------------------------------------------------------------------


@api.route("/integrations/threatdock/handoff", methods=["POST"])
def threatdock_handoff():
    token, tenant_id, owner_username = _handoff_config()
    if not token:
        return jsonify(
            {
                "error": "handoff_not_configured",
                "detail": "Set FORENSIS_HANDOFF_TOKEN to enable the ThreatDock case-handoff receiver.",
            }
        ), 503
    supplied = _bearer_token()
    if not supplied or not hmac.compare_digest(supplied, token):
        audit_log(
            "handoff.auth_failed",
            "failed",
            actor_sub="threatdock",
            tenant_id=tenant_id,
            resource_type="handoff",
            metadata={"reason": "missing_token" if not supplied else "invalid_token"},
        )
        return jsonify({"error": "unauthorized"}), 401

    event_header = (request.headers.get("X-ThreatDock-Event") or "").strip()
    if event_header and event_header != "case.handoff":
        return jsonify({"error": "invalid_handoff_header", "detail": "X-ThreatDock-Event must be case.handoff"}), 400
    content_length = request.content_length
    if content_length and content_length > MAX_HANDOFF_BYTES:
        return jsonify({"error": "payload_too_large", "detail": "Handoff payload exceeds the 10 MiB limit"}), 413
    raw = request.get_data(cache=False)
    if len(raw) > MAX_HANDOFF_BYTES:
        return jsonify({"error": "payload_too_large", "detail": "Handoff payload exceeds the 10 MiB limit"}), 413
    if not raw.strip():
        return jsonify({"error": "invalid_json", "detail": "Request body is empty"}), 400
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return jsonify({"error": "invalid_json", "detail": "Request body must be valid UTF-8 JSON"}), 400
    if isinstance(payload, dict):
        handoff = payload.get("handoff") if isinstance(payload.get("handoff"), dict) else {}
        case_header = (request.headers.get("X-ThreatDock-Case") or "").strip()
        if case_header and handoff.get("case_key") and case_header != handoff.get("case_key"):
            return jsonify({"error": "case_key_mismatch", "detail": "X-ThreatDock-Case does not match handoff.case_key"}), 400
    owner_user_id = None
    if owner_username:
        owner = User.query.filter_by(username=owner_username, tenant_id=tenant_id).first()
        if owner is None:
            return jsonify(
                {
                    "error": "handoff_owner_not_found",
                    "detail": "FORENSIS_HANDOFF_OWNER does not match a user in the handoff tenant.",
                }
            ), 503
        owner_user_id = owner.id
    try:
        result = import_threatdock_handoff(
            payload,
            raw_bytes=raw,
            tenant_id=tenant_id,
            upload_dir=current_app.config.get("UPLOAD_FOLDER"),
            actor_user_id=owner_user_id,
            source="api",
        )
    except HandoffValidationError as exc:
        return jsonify({"error": exc.code, "details": exc.details}), exc.status_code
    except HandoffConflictError as exc:
        return jsonify(
            {
                "error": exc.code,
                "case_key": exc.case_key,
                "case_id": exc.existing_case_id,
                "detail": "A case with this handoff case_key already exists.",
            }
        ), 409
    case_id = result["case"]["id"]
    result["links"] = {
        "case": url_for("api_v1.case_detail", case_id=case_id),
        "timeline": url_for("api_v1.case_timeline", case_id=case_id),
        "evidence": url_for("api_v1.case_evidence", case_id=case_id),
        "export_security_findings": url_for(
            "api_v1.case_export_security_findings", case_id=case_id
        ),
    }
    return jsonify(result), 201


# ---------------------------------------------------------------------------
# Malware analysis package receiver (flare-vm-mcp -> Forensis)
# ---------------------------------------------------------------------------


@api.route("/integrations/malware-package/ingest", methods=["POST"])
def malware_package_ingest():
    """Receive a ``malware.analysis.package`` v1.0 from the FLARE VM pipeline.

    Authentication is either a shared bearer token (``FORENSIS_MALWARE_PACKAGE_TOKEN``,
    for the automated pipeline) or an authenticated editor/admin session (for a
    manual upload through the UI/API). When the token is configured, bearer
    authentication is required for this route.
    """
    token, tenant_id, owner_username = _malware_package_config()
    supplied = _bearer_token()
    actor = None
    actor_user_id = None
    actor_sub = None
    actor_email = None
    owner_user_id = None
    if token:
        if not supplied or not hmac.compare_digest(supplied, token):
            audit_log(
                "malware_package.auth_failed",
                "failed",
                actor_sub="flare-vm-mcp",
                tenant_id=tenant_id,
                resource_type="malware_package",
                metadata={"reason": "missing_token" if not supplied else "invalid_token"},
            )
            return jsonify({"error": "unauthorized"}), 401
        actor_sub = "flare-vm-mcp"
        if owner_username:
            owner = User.query.filter_by(username=owner_username, tenant_id=tenant_id).first()
            if owner is None:
                return jsonify(
                    {
                        "error": "package_owner_not_found",
                        "detail": "FORENSIS_MALWARE_PACKAGE_OWNER does not match a user in the package tenant.",
                    }
                ), 503
            owner_user_id = owner.id
            actor_user_id = owner.id
            actor_email = owner.email
    else:
        if not current_user.is_authenticated:
            return jsonify({"error": "unauthorized"}), 401
        if not current_user.has_role("editor", "admin"):
            return jsonify({"error": "forbidden"}), 403
        tenant_id = current_user.tenant_id
        actor = current_user
        actor_user_id = current_user.id
        actor_sub = current_user.username
        actor_email = getattr(current_user, "email", None)

    content_length = request.content_length
    if content_length and content_length > MAX_PACKAGE_BYTES:
        return jsonify(
            {
                "error": "payload_too_large",
                "detail": "Malware package payload exceeds the 2 MiB limit",
            }
        ), 413
    raw = request.get_data(cache=False)
    if len(raw) > MAX_PACKAGE_BYTES:
        return jsonify(
            {
                "error": "payload_too_large",
                "detail": "Malware package payload exceeds the 2 MiB limit",
            }
        ), 413
    if not raw.strip():
        return jsonify({"error": "invalid_json", "detail": "Request body is empty"}), 400

    case_id = (request.args.get("case_id") or "").strip() or None
    target_case_key = (request.args.get("case_key") or "").strip() or None
    if case_id and target_case_key:
        return jsonify({"error": "invalid_target", "detail": "Use either case_id or case_key, not both"}), 400
    if case_id and not case_id.isdigit():
        return jsonify({"error": "invalid_target", "detail": "case_id must be an integer"}), 400
    if target_case_key and len(target_case_key) > 64:
        return jsonify({"error": "invalid_target", "detail": "case_key must be at most 64 characters"}), 400

    try:
        result = ingest_malware_package(
            raw,
            tenant_id=tenant_id,
            actor=actor,
            actor_user_id=actor_user_id or owner_user_id,
            actor_sub=actor_sub,
            actor_email=actor_email,
            case_id=int(case_id) if case_id else None,
            target_case_key=target_case_key,
            upload_dir=current_app.config.get("UPLOAD_FOLDER"),
            source="api",
        )
    except PackageIngestError as exc:
        return jsonify({"error": exc.code, "details": exc.details}), exc.status_code

    target_id = result["case"]["id"]
    result["case_key"] = result["case"]["case_key"]
    result["links"] = {
        "case": url_for("api_v1.case_detail", case_id=target_id),
        "timeline": url_for("api_v1.case_timeline", case_id=target_id),
        "evidence": url_for("api_v1.case_evidence", case_id=target_id),
        "rule_drafts": url_for("api_v1.case_rule_drafts", case_id=target_id),
        "report": url_for("api_v1.case_report", case_id=target_id),
        "export_security_findings": url_for(
            "api_v1.case_export_security_findings", case_id=target_id
        ),
    }
    return jsonify(result), (200 if result.get("idempotent") else 201)


@api.route("/cases/<int:case_id>/rule-drafts")
@login_required
def case_rule_drafts(case_id):
    """List YARA/Sigma rule drafts stored for a case (content included)."""
    case, error = _accessible_case(case_id)
    if error:
        return error
    drafts = rule_drafts_for_case(case.id)
    audit_log(
        "case.rule_drafts.view",
        "succeeded",
        resource_type="case",
        resource_id=case.case_key,
        metadata={"rule_drafts": len(drafts)},
    )
    return jsonify(
        {
            "case": case_summary(case),
            "count": len(drafts),
            "rule_drafts": drafts,
            "links": {
                "case": url_for("api_v1.case_detail", case_id=case.id),
                "report": url_for("api_v1.case_report", case_id=case.id),
            },
        }
    )


@api.route("/cases/<int:case_id>/report")
@login_required
def case_report(case_id):
    """Render the DFIR case report as Markdown (JSON payload or .md download)."""
    case, error = _accessible_case(case_id)
    if error:
        return error
    markdown = build_case_report_markdown(case)
    wants_markdown = (request.args.get("format") or "").strip().lower() in ("md", "markdown") or (
        "text/markdown" in (request.headers.get("Accept") or "")
    )
    audit_log(
        "case.report.view",
        "succeeded",
        resource_type="case",
        resource_id=case.case_key,
        metadata={"format": "markdown" if wants_markdown else "json"},
    )
    if wants_markdown:
        safe_key = re.sub(r"[^A-Za-z0-9._-]+", "-", str(case.case_key or f"case-{case.id}")).strip("-")
        response = make_response(markdown)
        response.headers["Content-Type"] = "text/markdown; charset=utf-8"
        response.headers["Content-Disposition"] = f'attachment; filename="{safe_key or f"case-{case.id}"}-report.md"'
        response.headers["Cache-Control"] = "no-store"
        return response
    return jsonify(
        {
            "case": case_summary(case),
            "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "format": "markdown",
            "markdown": markdown,
            "links": {
                "case": url_for("api_v1.case_detail", case_id=case.id),
                "timeline": url_for("api_v1.case_timeline", case_id=case.id),
                "evidence": url_for("api_v1.case_evidence", case_id=case.id),
                "rule_drafts": url_for("api_v1.case_rule_drafts", case_id=case.id),
                "report_markdown": url_for("api_v1.case_report", case_id=case.id, format="markdown"),
                "export_security_findings": url_for(
                    "api_v1.case_export_security_findings", case_id=case.id
                ),
            },
        }
    )


@api.route("/dashboard")
@login_required
def dashboard():
    query = _tenant_history_query()
    logs_count = query.filter(AnalysisHistory.type == "logs").count()
    network_count = query.filter(AnalysisHistory.type == "network").count()
    memory_count = query.filter(AnalysisHistory.type.like("memory%")).count()

    recent_analyses = query.order_by(AnalysisHistory.timestamp.desc()).limit(40).all()
    alerts = []
    for analysis in recent_analyses:
        results = analysis.get_results()
        for anomaly in (results.get("anomalies") or [])[:3] if isinstance(results, dict) else []:
            alerts.append(
                {
                    "timestamp": analysis.timestamp.isoformat() if analysis.timestamp else None,
                    "type": analysis.type,
                    "message": anomaly.get("reason", "Unknown"),
                }
            )

    latest_log = query.filter(AnalysisHistory.type == "logs").order_by(AnalysisHistory.timestamp.desc()).first()
    correlation = correlate_recent_analyses(recent_analyses)
    return jsonify(
        {
            "counts": {"logs": logs_count, "network": network_count, "memory": memory_count},
            "recent_alerts": alerts[:20],
            "correlation": {
                "findings": len(correlation.get("findings", [])),
                "severity_counts": correlation.get("severity_counts", {}),
            },
            "latest_log": {
                "id": latest_log.id,
                "filename": latest_log.filename,
                "timestamp": latest_log.timestamp.isoformat() if latest_log.timestamp else None,
            } if latest_log else None,
        }
    )


@api.route("/history")
@login_required
def history():
    limit = max(1, min(request.args.get("limit", 50, type=int) or 50, 200))
    query = _tenant_history_query().order_by(AnalysisHistory.timestamp.desc())
    if not current_user.has_role("admin", "super_admin"):
        query = query.filter(AnalysisHistory.user_id == current_user.id)

    items = [
        {
            "id": analysis.id,
            "type": analysis.type,
            "filename": analysis.filename,
            "timestamp": analysis.timestamp.isoformat() if analysis.timestamp else None,
            "user_id": analysis.user_id,
            "tenant_id": analysis.tenant_id,
        }
        for analysis in query.limit(limit).all()
    ]
    return jsonify({"items": items, "count": len(items)})


@api.route("/analytics/overview")
@login_required
def analytics_overview():
    since_minutes = max(5, min(request.args.get("since_minutes", 1440, type=int) or 1440, 43200))
    tenant_id = None if current_user.has_role("super_admin") else current_user.tenant_id
    data = clickhouse_overview(since_minutes=since_minutes, tenant_id=tenant_id)
    if not data.get("enabled") or data.get("errors"):
        data = history_overview_fallback(current_user=current_user, since_minutes=since_minutes)
    data["since_minutes"] = since_minutes
    return jsonify(data)


@api.route("/health")
def health():
    from forensis.analyzers.sigma_engine import SigmaEngine

    return jsonify(
        {
            "status": "ok",
            "db": "connected",
            "rules": len(SigmaEngine._rules_cache) if hasattr(SigmaEngine, "_rules_cache") else "?",
            "version": "2.0.0",
        }
    )
