#!/usr/bin/env python3
"""Export a Forensis case offline: unified timeline, evidence chain or findings bundle.

Examples:
    python scripts/export_case.py --list
    python scripts/export_case.py --case-key CASE-20261224-A1B2C3 \
        --format security-findings --output bundle.json
    python scripts/export_case.py --case-id 7 --format timeline --source logs
    python scripts/export_case.py --case-id 7 --format evidence --no-verify

The CLI talks directly to the Forensis database configured through --db-uri or
FORENSIS_DB_URI, so it works without a running web server or Celery worker.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from flask import Flask

from forensis.models import Case, db
from forensis.services.case_investigation_service import (
    build_case_timeline,
    build_evidence_manifest,
    build_security_findings_bundle,
    case_counts,
    case_summary,
)


def _default_db_uri() -> str:
    configured = (os.getenv("FORENSIS_DB_URI", "") or "").strip()
    if configured:
        return configured
    return "sqlite:///" + os.path.join(REPO_ROOT, "instance", "forensis.db")


def _sqlite_path(db_uri: str) -> str:
    if db_uri.startswith("sqlite:////"):
        return "/" + db_uri.replace("sqlite:////", "", 1)
    if db_uri.startswith("sqlite:///"):
        return db_uri.replace("sqlite:///", "", 1)
    return ""


def _build_app(db_uri: str) -> Flask:
    app = Flask("forensis_case_export")
    app.config["SQLALCHEMY_DATABASE_URI"] = db_uri
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    db.init_app(app)
    return app


def _write_output(payload, output: str) -> None:
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if not output or output == "-":
        sys.stdout.write(text)
        return
    target = os.path.abspath(output)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(text)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export a Forensis case as a security-findings bundle, unified timeline or evidence manifest."
    )
    parser.add_argument("--db-uri", default=None, help="SQLAlchemy database URI (default: FORENSIS_DB_URI or instance/forensis.db)")
    parser.add_argument("--case-id", type=int, help="Case primary key")
    parser.add_argument("--case-key", help="Case key, for example CASE-20261224-A1B2C3")
    parser.add_argument("--tenant", help="Refuse to export when the case belongs to another tenant")
    parser.add_argument("--list", action="store_true", help="List cases instead of exporting one")
    parser.add_argument(
        "--format",
        choices=("security-findings", "timeline", "evidence"),
        default="security-findings",
        help="Export format (default: security-findings)",
    )
    parser.add_argument("--output", default="-", help="Output file, or - for stdout")
    parser.add_argument("--generated-by", default="", help="Value recorded in bundle attributes.generated_by")
    # Timeline filters.
    parser.add_argument("--source", help="Comma-separated timeline sources (logs, network, memory, sigma, artifact, case)")
    parser.add_argument("--kind", help="Comma-separated timeline kinds (artifact, job, finding, rule_match, analysis)")
    parser.add_argument("--severity", help="Comma-separated severities")
    parser.add_argument("--q", help="Case-insensitive text filter for timeline events")
    parser.add_argument("--since", help="Include timeline events at or after this RFC 3339 timestamp")
    parser.add_argument("--until", help="Include timeline events at or before this RFC 3339 timestamp")
    parser.add_argument("--limit", type=int, help="Timeline event limit (1-1000)")
    parser.add_argument("--order", choices=("asc", "desc"), default="asc", help="Timeline ordering (default: asc)")
    parser.add_argument("--no-verify", action="store_true", help="Skip live SHA-256 verification for the evidence manifest")
    return parser


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    db_uri = args.db_uri or _default_db_uri()
    sqlite_path = _sqlite_path(db_uri)
    if sqlite_path and sqlite_path != ":memory:" and not os.path.isfile(sqlite_path):
        print(f"[export] database not found: {sqlite_path}", file=sys.stderr)
        return 3

    app = _build_app(db_uri)
    with app.app_context():
        if args.list:
            query = Case.query
            if args.tenant:
                query = query.filter(Case.tenant_id == args.tenant)
            rows = query.order_by(Case.updated_at.desc(), Case.id.desc()).all()
            items = []
            for case in rows:
                item = case_summary(case)
                item["counts"] = case_counts(case)
                items.append(item)
            _write_output({"items": items, "count": len(items)}, args.output)
            return 0

        case = None
        if args.case_id is not None:
            case = db.session.get(Case, int(args.case_id))
        elif args.case_key:
            case = Case.query.filter_by(case_key=args.case_key).first()
        else:
            print("[export] specify --case-id, --case-key, or --list", file=sys.stderr)
            return 2

        if case is None:
            print("[export] case not found", file=sys.stderr)
            return 3
        if args.tenant and case.tenant_id != args.tenant:
            print("[export] case belongs to a different tenant", file=sys.stderr)
            return 4

        try:
            if args.format == "security-findings":
                payload = build_security_findings_bundle(case, generated_by=args.generated_by or None)
            elif args.format == "timeline":
                payload = build_case_timeline(
                    case,
                    sources=args.source,
                    kinds=args.kind,
                    severities=args.severity,
                    query=args.q,
                    since=args.since,
                    until=args.until,
                    limit=args.limit,
                    order=args.order,
                )
            else:
                payload = build_evidence_manifest(case, verify=not args.no_verify)
        except ValueError as exc:
            print(f"[export] invalid filter: {exc}", file=sys.stderr)
            return 2

        _write_output(payload, args.output)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
