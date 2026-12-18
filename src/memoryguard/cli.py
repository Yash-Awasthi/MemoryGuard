"""Command line entry point for local operation."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__
from .config import Settings
from .db import Database, ensure_clean_path, restore_database
from .logging_setup import configure_logging
from .services.seed import seed_demo
from .services.tenancy import bootstrap_admin


def _load_settings() -> Settings:
    settings = Settings.from_env()
    settings.require_valid_secret()
    configure_logging(settings.log_level)
    return settings


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .main import create_app

    app = create_app()
    uvicorn.run(app, host=args.host, port=args.port, log_config=None, access_log=False)
    return 0


def cmd_init(_: argparse.Namespace) -> int:
    from .embeddings import FastEmbedder
    from .screening.engine import ScreeningEngine

    settings = _load_settings()
    db = Database(settings.database_path)
    db.initialize()
    with db.session() as conn:
        created = bootstrap_admin(conn, settings)
        if settings.seed_demo:
            engine = ScreeningEngine(
                FastEmbedder(settings.embedding_model, settings.embedding_cache_dir)
            )
            result = seed_demo(conn, engine=engine, settings=settings)
            if result["generated_keys"]:
                key_path = Path(settings.database_path).with_name("demo-api-keys.json")
                key_path.parent.mkdir(parents=True, exist_ok=True)
                key_path.write_text(
                    json.dumps(result["generated_keys"], indent=2), encoding="utf-8"
                )
                print(f"Demo API keys written to {key_path}")
    print(f"Database ready at {settings.database_path}")
    if created:
        print(f"Created administrator {settings.admin_email}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    settings = _load_settings()
    restore_database(args.source, settings.database_path)
    if args.delete_source:
        for suffix in ("", "-wal", "-shm"):
            Path(args.source + suffix).unlink(missing_ok=True)
    print(f"Restored {settings.database_path} from {args.source}")
    print(
        "Start the server with 'memoryguard serve' or 'docker compose start memoryguard'."
    )
    return 0


def cmd_reset(args: argparse.Namespace) -> int:
    settings = _load_settings()
    if not args.yes:
        print(
            "Refusing to erase data without --yes. This deletes every memory, tenant and audit event."
        )
        return 2
    ensure_clean_path(settings.database_path)
    Path(settings.database_path).with_name("demo-api-keys.json").unlink(missing_ok=True)
    db = Database(settings.database_path)
    db.initialize()
    with db.session() as conn:
        bootstrap_admin(conn, settings)
    print(f"Reset complete. Administrator: {settings.admin_email}")
    return 0


def cmd_version(_: argparse.Namespace) -> int:
    print(f"MemoryGuard {__version__}")
    return 0


def _export_rows(conn, tenant_id: str):
    return conn.execute(
        """
        SELECT m.id, m.status, mv.version, mv.content, mv.source_type, mv.source_id,
               mv.session_id, mv.trust_level, mv.risk_score, mv.verdict, mv.created_at
        FROM memories m
        JOIN memory_versions mv ON mv.memory_id = m.id AND mv.version = m.active_version
        WHERE m.tenant_id = ? AND m.status = 'active'
        ORDER BY m.id, mv.version
        """,
        (tenant_id,),
    ).fetchall()


def cmd_export(args: argparse.Namespace) -> int:
    from .services.tenancy import get_tenant_by_slug

    settings = _load_settings()
    db = Database(settings.database_path)
    payload: dict[str, Any]
    if not args.tenant and not args.all_tenants:
        raise ValueError("Pass --tenant SLUG or --all-tenants.")
    with db.session() as conn:
        if args.all_tenants:
            tenants = [
                dict(row)
                for row in conn.execute(
                    "SELECT id, slug, name FROM tenants ORDER BY name"
                ).fetchall()
            ]
            payload = {
                "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "tenants": [
                    {
                        "tenant": {
                            "id": tenant["id"],
                            "slug": tenant["slug"],
                            "name": tenant["name"],
                        },
                        "memories": [
                            dict(row) for row in _export_rows(conn, tenant["id"])
                        ],
                    }
                    for tenant in tenants
                ],
            }
            count = sum(len(item["memories"]) for item in payload["tenants"])
        else:
            tenant = get_tenant_by_slug(conn, args.tenant)
            if not tenant:
                raise ValueError(f"Tenant '{args.tenant}' was not found.")
            rows = _export_rows(conn, tenant["id"])
            payload = {
                "tenant": {
                    "id": tenant["id"],
                    "slug": tenant["slug"],
                    "name": tenant["name"],
                },
                "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
                "memories": [dict(row) for row in rows],
            }
            count = len(rows)
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        out_path = Path(args.out)
        out_path.write_text(text + "\n", encoding="utf-8")
        try:
            out_path.chmod(0o600)
        except OSError:
            pass
        print(f"Exported {count} memories to {args.out}")
    else:
        print(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memoryguard", description="Self-hosted memory firewall for AI agents."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="Run the API and console")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.set_defaults(func=cmd_serve)

    init = sub.add_parser("init", help="Create the database and first administrator")
    init.set_defaults(func=cmd_init)

    reset = sub.add_parser(
        "reset", help="Erase all data and recreate an empty database"
    )
    reset.add_argument("--yes", action="store_true")
    reset.set_defaults(func=cmd_reset)

    restore = sub.add_parser(
        "restore", help="Replace the database with a backup; stop the server first"
    )
    restore.add_argument("--from", dest="source", required=True, metavar="PATH")
    restore.add_argument(
        "--delete-source",
        action="store_true",
        help="Remove the backup copy after a successful restore",
    )
    restore.set_defaults(func=cmd_restore)

    version = sub.add_parser("version", help="Print the version")
    version.set_defaults(func=cmd_version)

    export = sub.add_parser(
        "export", help="Write a tenant's active memories with provenance as JSON"
    )
    export.add_argument("--tenant", metavar="SLUG")
    export.add_argument(
        "--all-tenants",
        action="store_true",
        help="Export every tenant in one JSON document",
    )
    export.add_argument("--out", metavar="PATH", help="Write to PATH instead of stdout")
    export.set_defaults(func=cmd_export)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
