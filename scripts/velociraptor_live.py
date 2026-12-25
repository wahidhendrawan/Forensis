#!/usr/bin/env python3
"""Run Velociraptor live API operations against a Forensis database headlessly.

The script drives the same live bridge as the HTTP endpoints: it calls the
official Velociraptor CLI API client (gRPC + mTLS, configured by
``--api-config`` / FORENSIS_VELOCIRAPTOR_API_CONFIG) and ingests the returned
rows through the shared VQL ingestion pipeline.

Examples:
    python scripts/velociraptor_live.py status
    python scripts/velociraptor_live.py query \\
        --vql "SELECT * FROM info()" --artifact Windows.System.Processes \\
        --owner analyst
    python scripts/velociraptor_live.py hunt \\
        --artifact Windows.System.Pslist --description "Triage WS-042" \\
        --case-key CASE-20261224-A1B2C3
    python scripts/velociraptor_live.py hunt-results --hunt-id H.ABC123DEF \\
        --artifact Windows.System.Pslist --case-key CASE-20261224-A1B2C3

Hunts are created paused unless ``--no-pause`` is passed. The Velociraptor
binary and API configuration come from flags or the
``FORENSIS_VELOCIRAPTOR_BIN`` / ``FORENSIS_VELOCIRAPTOR_API_CONFIG``
environment variables. Results are written as JSON to stdout or ``--output``.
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
from forensis.services.velociraptor_ingest import VqlIngestError
from forensis.services.velociraptor_live import (
    ENV_API_CONFIG,
    ENV_BINARY,
    ENV_TIMEOUT,
    VqlLiveError,
    create_live_hunt,
    live_bridge_config,
    live_hunt_results_and_ingest,
    live_query_and_ingest,
    live_status,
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
    app = Flask("forensis_velociraptor_live")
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


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db-uri", default=None, help="SQLAlchemy database URI (default: FORENSIS_DB_URI or instance/forensis.db)")
    common.add_argument("--tenant", default=None, help="Tenant id (default: the case tenant, owner tenant, or 'default')")
    common.add_argument("--owner", help="Username that owns auto-created cases and is recorded as the actor")
    common.add_argument("--actor", default=None, help="Audit actor name (default: --owner or 'cli')")
    common.add_argument("--upload-dir", default=None, help="Directory for stored payloads (default: FORENSIS_UPLOAD_DIR or uploads/)")
    common.add_argument("--output", default="-", help="Write the JSON result to this file, or - for stdout")
    common.add_argument("--velociraptor-bin", default=None, help=f"Velociraptor binary (default: {ENV_BINARY} or 'velociraptor')")
    common.add_argument("--api-config", default=None, help=f"Velociraptor API client config (default: {ENV_API_CONFIG})")
    common.add_argument("--timeout", type=int, default=None, help="Query timeout in seconds (default: env or 60, max 300)")
    common.add_argument("--verbose", action="store_true", help="Print Velociraptor stderr excerpts to stderr on failure")
    return common


def _build_parser() -> argparse.ArgumentParser:
    common = _common_parser()
    parser = argparse.ArgumentParser(
        description="Velociraptor live API bridge (query, hunt, hunt-results) for Forensis."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("status", parents=[common], help="Show live bridge readiness (no database needed)")

    query = subparsers.add_parser("query", parents=[common], help="Run a VQL query and ingest its rows")
    query.add_argument("--vql", help="VQL query text")
    query.add_argument("--vql-file", help="Read the VQL query from a file")
    query.add_argument("--env", action="append", default=[], metavar="KEY=VALUE", help="VQL environment variable (repeatable)")
    query.add_argument("--case-id", type=int, help="Attach to this existing case")
    query.add_argument("--case-key", help="Attach to an existing case by key")
    query.add_argument("--artifact", help="Artifact/label for the ingested result")
    query.add_argument("--client", help="Client hostname or id the result belongs to")
    query.add_argument("--title", help="Title for an auto-created case")

    hunt = subparsers.add_parser("hunt", parents=[common], help="Create a Velociraptor hunt")
    hunt.add_argument("--artifact", action="append", required=True, metavar="NAME", help="Artifact to collect (repeatable)")
    hunt.add_argument("--spec", help="Artifact parameters as a JSON object keyed by artifact name")
    hunt.add_argument("--description", default="", help="Hunt description")
    hunt.add_argument("--tag", action="append", default=[], help="Hunt tag (repeatable)")
    hunt.add_argument("--include-label", action="append", default=[], help="Only target clients with this label (repeatable)")
    hunt.add_argument("--exclude-label", action="append", default=[], help="Exclude clients with this label (repeatable)")
    hunt.add_argument("--expires-hours", type=int, default=24, help="Hunt expiry in hours (1-720, default 24)")
    hunt.add_argument("--pause", dest="pause", action="store_true", default=True, help="Create the hunt paused (default)")
    hunt.add_argument("--no-pause", dest="pause", action="store_false", help="Start the hunt immediately")
    hunt.add_argument("--case-id", type=int, help="Record the hunt on this existing case")
    hunt.add_argument("--case-key", help="Record the hunt on an existing case by key")

    results = subparsers.add_parser("hunt-results", parents=[common], help="Ingest the results of a hunt")
    results.add_argument("--hunt-id", required=True, help="Hunt id, e.g. H.ABC123DEF")
    results.add_argument("--artifact", help="Artifact to read (default: Velociraptor's first hunt artifact)")
    results.add_argument("--source", help="Artifact source to read (requires --artifact)")
    results.add_argument("--case-id", type=int, help="Attach to this existing case")
    results.add_argument("--case-key", help="Attach to an existing case by key")
    results.add_argument("--title", help="Title for an auto-created case")
    return parser


def _bridge_settings(args) -> dict:
    settings: dict = {}
    if args.velociraptor_bin is not None:
        settings[ENV_BINARY] = args.velociraptor_bin
    if args.api_config is not None:
        settings[ENV_API_CONFIG] = args.api_config
    if args.timeout is not None:
        settings[ENV_TIMEOUT] = str(args.timeout)
    return settings


def _parse_env_flags(values) -> dict:
    env = {}
    for item in values or []:
        if "=" not in item:
            raise ValueError("--env values must be KEY=VALUE")
        key, _, value = item.partition("=")
        key = key.strip()
        if not key:
            raise ValueError("--env values must be KEY=VALUE")
        env[key] = value
    return env


def _read_vql(args) -> str:
    if args.vql is not None and args.vql_file:
        raise ValueError("use either --vql or --vql-file, not both")
    if args.vql is not None:
        return args.vql
    if not args.vql_file:
        raise ValueError("--vql or --vql-file is required")
    try:
        with open(args.vql_file, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise ValueError(f"cannot read --vql-file: {exc.strerror or 'read error'}")


def _failure_code(exc) -> int:
    status = getattr(exc, "status_code", 0)
    if status == 403:
        return 4
    if status in {404, 503}:
        return 3
    if status in {502, 504}:
        return 5
    return 2


def _print_error(exc, verbose: bool) -> None:
    code = getattr(exc, "code", "error")
    print(f"[live] {code}: {exc}", file=sys.stderr)
    for detail in getattr(exc, "details", []) or []:
        print(f"[live]   - {detail}", file=sys.stderr)
    public_detail = getattr(exc, "detail", None)
    if public_detail:
        print(f"[live]   {public_detail}", file=sys.stderr)
    excerpt = getattr(exc, "stderr_excerpt", "")
    if verbose and excerpt:
        print("[live] velociraptor stderr:", file=sys.stderr)
        for line in excerpt.splitlines()[-20:]:
            print(f"[live]   {line}", file=sys.stderr)


def _resolve_command_context(args):
    """Resolve the case, tenant and actor for a database command (app context active)."""
    if args.case_id is not None and args.case_key:
        print("[live] use either --case-id or --case-key, not both", file=sys.stderr)
        return None
    case = None
    if args.case_key:
        case = Case.query.filter_by(case_key=args.case_key).first()
        if case is None:
            print("[live] case not found", file=sys.stderr)
            return None
    elif args.case_id is not None:
        case = db.session.get(Case, int(args.case_id))
        if case is None:
            print("[live] case not found", file=sys.stderr)
            return None

    if case is not None:
        tenant = args.tenant or case.tenant_id
        if case.tenant_id != tenant:
            print("[live] case belongs to a different tenant", file=sys.stderr)
            return None
    else:
        tenant = args.tenant or "default"

    owner = None
    if args.owner:
        owner = User.query.filter_by(username=args.owner).first()
        if owner is None:
            print(f"[live] owner not found: {args.owner}", file=sys.stderr)
            return None
        if case is None and args.tenant is None:
            tenant = owner.tenant_id
        elif owner.tenant_id != tenant:
            print("[live] owner belongs to a different tenant", file=sys.stderr)
            return None

    actor_sub = args.actor or (owner.username if owner else "cli")
    return {
        "case": case,
        "case_id": case.id if case else None,
        "tenant": tenant,
        "owner": owner,
        "actor_sub": actor_sub,
    }


def _run_status(args) -> int:
    settings = _bridge_settings(args)
    _write_output(live_status(settings), args.output)
    return 0


def _run_db_command(args, context) -> int:
    settings = _bridge_settings(args)
    config = live_bridge_config(settings)
    actor = context["owner"]
    common = {
        "config": config,
        "actor": actor,
        "actor_sub": context["actor_sub"],
        "tenant_id": context["tenant"],
    }
    live_common = {**common, "upload_dir": args.upload_dir, "source": "live_cli"}
    try:
        if args.command == "query":
            payload = {
                "vql": _read_vql(args),
                "env": _parse_env_flags(args.env),
                "case_id": context["case_id"],
            }
            for key in ("artifact", "client", "title"):
                value = getattr(args, key)
                if value is not None:
                    payload[key] = value
            if args.timeout is not None:
                payload["timeout_seconds"] = args.timeout
            result = live_query_and_ingest(payload, **live_common)
            _write_output(result, args.output)
            return 0
        if args.command == "hunt":
            spec = {}
            if args.spec:
                try:
                    spec = json.loads(args.spec)
                except ValueError:
                    print("[live] --spec must be valid JSON", file=sys.stderr)
                    return 2
            payload = {
                "artifacts": args.artifact,
                "spec": spec,
                "description": args.description,
                "tags": args.tag,
                "include_labels": args.include_label,
                "exclude_labels": args.exclude_label,
                "expires_hours": args.expires_hours,
                "pause": args.pause,
                "case_id": context["case_id"],
            }
            if args.timeout is not None:
                payload["timeout_seconds"] = args.timeout
            result = create_live_hunt(payload, **common)
            _write_output(result, args.output)
            return 0
        if args.command == "hunt-results":
            payload = {"hunt_id": args.hunt_id, "case_id": context["case_id"]}
            for key in ("artifact", "source", "title"):
                value = getattr(args, key)
                if value is not None:
                    payload[key] = value
            if args.timeout is not None:
                payload["timeout_seconds"] = args.timeout
            result = live_hunt_results_and_ingest(payload, **live_common)
            _write_output(result, args.output)
            return 0
    except (VqlLiveError, VqlIngestError) as exc:
        _print_error(exc, args.verbose)
        return _failure_code(exc)
    except ValueError as exc:
        print(f"[live] {exc}", file=sys.stderr)
        return 2
    print(f"[live] unknown command: {args.command}", file=sys.stderr)
    return 2


def main(argv=None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "status":
        return _run_status(args)
    db_uri = args.db_uri or _default_db_uri()
    sqlite_path = _sqlite_path(db_uri)
    if sqlite_path and sqlite_path != ":memory:" and not os.path.isfile(sqlite_path):
        print(f"[live] database not found: {sqlite_path}", file=sys.stderr)
        return 3
    app = _build_app(db_uri)
    with app.app_context():
        context = _resolve_command_context(args)
        if context is None:
            return 3
        return _run_db_command(args, context)


if __name__ == "__main__":
    raise SystemExit(main())
