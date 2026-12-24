#!/usr/bin/env python3
"""Ingest Velociraptor VQL results into Forensis from the command line.

Examples:
    python scripts/ingest_velociraptor.py --file processes.json \
        --artifact Windows.System.Processes --client WS-042 --owner analyst
    python scripts/ingest_velociraptor.py --file results.jsonl --format jsonl \
        --case-key CASE-20261224-A1B2C3
    cat processes.csv | python scripts/ingest_velociraptor.py --format csv \
        --artifact Windows.System.Processes
    python scripts/ingest_velociraptor.py --file processes.json --dry-run

The CLI talks directly to the database from --db-uri / FORENSIS_DB_URI, so it
works without a running web server or Celery worker. Payload validation, row
caps and detection heuristics are shared with the HTTP endpoint.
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

from forensis.models import Case, User, db
from forensis.services.velociraptor_ingest import (
    MAX_INPUT_BYTES,
    VqlIngestError,
    detect_row,
    ingest_velociraptor_results,
    parse_velociraptor_results,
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
    app = Flask("forensis_velociraptor_ingest")
    app.config["SQLALCHEMY_DATABASE_URI"] = db_uri
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    db.init_app(app)
    return app


def _read_input(path: str) -> bytes:
    if path in ("", "-"):
        return sys.stdin.buffer.read()
    with open(path, "rb") as handle:
        return handle.read()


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
        description="Ingest Velociraptor VQL results (JSON, JSONL or CSV) as a Forensis artifact/case."
    )
    parser.add_argument("--db-uri", default=None, help="SQLAlchemy database URI (default: FORENSIS_DB_URI or instance/forensis.db)")
    parser.add_argument("--file", "-f", default="-", help="VQL result file, or - for stdin")
    parser.add_argument("--format", choices=("json", "jsonl", "csv"), help="Input format (auto-detected from filename/content when omitted)")
    parser.add_argument("--case-id", type=int, help="Attach to this existing case")
    parser.add_argument("--case-key", help="Attach to an existing case by key")
    parser.add_argument("--artifact", help="Velociraptor artifact name, e.g. Windows.System.Processes")
    parser.add_argument("--client", help="Client hostname or id the results came from")
    parser.add_argument("--title", help="Title for an auto-created case")
    parser.add_argument("--tenant", default=None, help="Tenant id (default: the case tenant, or 'default')")
    parser.add_argument("--owner", help="Username that owns an auto-created case and is recorded as the actor")
    parser.add_argument("--actor", default=None, help="Audit actor name (default: --owner or 'cli')")
    parser.add_argument("--upload-dir", default=None, help="Directory for stored payloads (default: FORENSIS_UPLOAD_DIR or uploads/)")
    parser.add_argument("--output", default="-", help="Write the JSON summary to this file, or - for stdout")
    parser.add_argument("--dry-run", action="store_true", help="Parse and detect without writing anything to the database")
    return parser


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    if args.case_id is not None and args.case_key:
        print("[ingest] use either --case-id or --case-key, not both", file=sys.stderr)
        return 2
    try:
        raw = _read_input(args.file)
    except OSError as exc:
        print(f"[ingest] cannot read input: {exc.strerror or 'read error'}", file=sys.stderr)
        return 3
    if len(raw) > MAX_INPUT_BYTES:
        print(f"[ingest] payload exceeds the {MAX_INPUT_BYTES} byte limit", file=sys.stderr)
        return 2
    filename = None if args.file in ("", "-") else os.path.basename(args.file)

    if args.dry_run:
        try:
            parsed = parse_velociraptor_results(
                raw,
                format=args.format,
                filename=filename,
                artifact=args.artifact,
                client=args.client,
            )
        except VqlIngestError as exc:
            print(f"[ingest] {exc.code}: {exc}", file=sys.stderr)
            for detail in exc.details:
                print(f"[ingest]   - {detail}", file=sys.stderr)
            return 2
        rows = parsed["rows"]
        meta = parsed["metadata"]
        by_severity = {severity: 0 for severity in ("info", "low", "medium", "high", "critical")}
        findings = 0
        truncated = False
        for index, row in enumerate(rows, start=1):
            candidate = detect_row(row, artifact_name=meta["artifact"], row_index=index)
            if candidate is None:
                continue
            if findings >= 500:
                truncated = True
                break
            findings += 1
            by_severity[candidate["severity"]] += 1
        _write_output(
            {
                "dry_run": True,
                "format": meta["format"],
                "artifact": meta["artifact"],
                "client": meta.get("client"),
                "rows": len(rows),
                "findings": findings,
                "by_severity": by_severity,
                "detections_truncated": truncated,
                "skipped_rows": meta["skipped_rows"],
                "truncated_fields": meta["truncated_fields"],
                "input_sha256": meta["sha256"],
            },
            args.output,
        )
        return 0

    db_uri = args.db_uri or _default_db_uri()
    sqlite_path = _sqlite_path(db_uri)
    if sqlite_path and sqlite_path != ":memory:" and not os.path.isfile(sqlite_path):
        print(f"[ingest] database not found: {sqlite_path}", file=sys.stderr)
        return 3

    app = _build_app(db_uri)
    with app.app_context():
        case_id = args.case_id
        if args.case_key:
            case = Case.query.filter_by(case_key=args.case_key).first()
            if case is None:
                print("[ingest] case not found", file=sys.stderr)
                return 3
            case_id = case.id
        if case_id is not None:
            case = db.session.get(Case, int(case_id))
            if case is None:
                print("[ingest] case not found", file=sys.stderr)
                return 3
            tenant = args.tenant or case.tenant_id
            if case.tenant_id != tenant:
                print("[ingest] case belongs to a different tenant", file=sys.stderr)
                return 4
        else:
            tenant = args.tenant or "default"

        owner = None
        if args.owner:
            owner = User.query.filter_by(username=args.owner).first()
            if owner is None:
                print(f"[ingest] owner not found: {args.owner}", file=sys.stderr)
                return 3
            if case_id is None and args.tenant is None:
                tenant = owner.tenant_id
            elif owner.tenant_id != tenant:
                print("[ingest] owner belongs to a different tenant", file=sys.stderr)
                return 4
        actor_sub = args.actor or (owner.username if owner else "cli")
        try:
            result = ingest_velociraptor_results(
                raw,
                format=args.format,
                filename=filename,
                case_id=case_id,
                artifact_name=args.artifact,
                client=args.client,
                title=args.title,
                tenant_id=tenant,
                actor_user_id=owner.id if owner else None,
                actor_sub=actor_sub,
                actor_email=getattr(owner, "email", None) if owner else None,
                upload_dir=args.upload_dir,
                source="cli",
            )
        except VqlIngestError as exc:
            print(f"[ingest] {exc.code}: {exc}", file=sys.stderr)
            for detail in exc.details:
                print(f"[ingest]   - {detail}", file=sys.stderr)
            return 3 if exc.status_code == 404 else (4 if exc.status_code == 403 else 2)
        _write_output(result, args.output)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
