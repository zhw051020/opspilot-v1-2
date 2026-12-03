from __future__ import annotations

import argparse
import json
import os
import sys

import app.main as main
from app.db import connect as database_connect, database_identity


def _require_production() -> None:
    if os.getenv("OPSPILOT_ENV") != "production":
        raise SystemExit("This tool must run with OPSPILOT_ENV=production")
    if not main.AUDIT_ANCHOR_DATABASE_URL:
        raise SystemExit("AUDIT_ANCHOR_DATABASE_URL is not configured")


def command_init(args: argparse.Namespace) -> None:
    _require_production()
    main.init_db()
    c = database_connect(str(main.DB_PATH))
    try:
        anchor = main.initialize_audit_anchor_database(c, args.confirm)
    finally:
        c.close()

    print(
        json.dumps(
            {
                "ok": True,
                "action": "init-anchor",
                "anchor_id": anchor["anchor_id"],
                "chain_index": anchor["chain_index"],
                "event_hash_prefix": anchor["event_hash"][:12],
                "main_database_identity_prefix": anchor["main_database_identity"][:12],
                "anchored_at": anchor["anchored_at"],
            },
            ensure_ascii=False,
        )
    )


def command_verify(_: argparse.Namespace) -> None:
    _require_production()
    main.init_db()
    c = database_connect(str(main.DB_PATH))
    try:
        result = main.verify_audit_anchor(c)
    finally:
        c.close()

    print(json.dumps(result, ensure_ascii=False))
    if not result["valid"]:
        raise SystemExit(2)


def command_status(_: argparse.Namespace) -> None:
    _require_production()
    main_url = os.getenv("DATABASE_URL") or os.getenv("OPSPILOT_DATABASE_URL") or ""
    payload = {
        "environment": main.APP_ENV,
        "anchor_id": main.AUDIT_ANCHOR_ID,
        "anchor_database_configured": bool(main.AUDIT_ANCHOR_DATABASE_URL),
        "business_database_configured": bool(main_url),
        "separate_from_business_database": bool(main_url)
        and database_identity(main_url)
        != database_identity(main.AUDIT_ANCHOR_DATABASE_URL),
    }
    print(json.dumps(payload, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="One-time independent audit anchor administration"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    init_parser = sub.add_parser("init", help="create the immutable anchor")
    init_parser.add_argument(
        "--confirm",
        required=True,
        help="must be INITIALIZE-AUDIT-ANCHOR",
    )
    init_parser.set_defaults(func=command_init)

    verify_parser = sub.add_parser("verify", help="verify chain and anchor")
    verify_parser.set_defaults(func=command_verify)

    status_parser = sub.add_parser("status", help="print non-secret anchor status")
    status_parser.set_defaults(func=command_status)
    return parser


def main_entry() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main_entry()
