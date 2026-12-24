"""REST API v1 blueprint for Forensis SPA frontend."""

import json
import re

from flask import Blueprint, jsonify, make_response, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from forensis import login_throttle
from forensis.analyzers.correlation_engine import correlate_recent_analyses
from forensis.audit import audit_log
from forensis.models import AnalysisHistory, Case, User, db
from forensis.services.analytics_service import clickhouse_overview, history_overview_fallback
from forensis.services.case_investigation_service import (
    build_case_detail,
    build_case_timeline,
    build_evidence_manifest,
    build_security_findings_bundle,
    case_counts,
    case_summary,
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
