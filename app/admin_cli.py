from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import app.main as main
from app.db import connect as database_connect


DEMO_PASSWORDS = {"demo123", "password", "admin", "123456", "opspilot"}


def _read_password(password_file: str | None) -> str:
    if password_file:
        path = Path(password_file)
        if not path.is_file():
            raise SystemExit(f"Password file not found: {path}")
        password = path.read_text(encoding="utf-8").strip()
    elif os.getenv("OPSPILOT_ADMIN_PASSWORD_FILE"):
        path = Path(os.environ["OPSPILOT_ADMIN_PASSWORD_FILE"])
        if not path.is_file():
            raise SystemExit(f"Password file not found: {path}")
        password = path.read_text(encoding="utf-8").strip()
    elif sys.stdin.isatty():
        password = getpass.getpass("New admin password: ")
        confirm = getpass.getpass("Confirm admin password: ")
        if password != confirm:
            raise SystemExit("Passwords do not match")
    else:
        raise SystemExit(
            "Provide --password-file (or OPSPILOT_ADMIN_PASSWORD_FILE); "
            "refusing to create an account with a default password"
        )

    if len(password) < 12:
        raise SystemExit("Admin password must be at least 12 characters")
    if password.lower() in DEMO_PASSWORDS:
        raise SystemExit("Refusing a well-known/demo password")
    return password


def command_init_db(_: argparse.Namespace) -> None:
    main.init_db()
    print(json.dumps({"ok": True, "action": "init-db"}, ensure_ascii=False))


def command_create_admin(args: argparse.Namespace) -> None:
    password = _read_password(args.password_file)
    username = args.username.strip()
    if not username or len(username) < 3 or len(username) > 64:
        raise SystemExit("username must be 3-64 characters")

    main.init_db()
    with main.db_session() as c:
        existing = c.execute(
            "SELECT id, username FROM users WHERE username=?", (username,)
        ).fetchone()
        if existing:
            raise SystemExit(f"User already exists: {username}")

        user_id = str(uuid.uuid4())
        c.execute(
            """
            INSERT INTO users(id, username, display_name, role, password_hash, enabled)
            VALUES(?,?,?,?,?,1)
            """,
            (
                user_id,
                username,
                args.display_name or "系统管理员",
                "ADMIN",
                main.password_hash(password),
            ),
        )
        main.audit(
            c,
            {"username": "SYSTEM", "role": "SYSTEM"},
            "ADMIN_BOOTSTRAP",
            f"创建生产管理员账号 {username}",
            "SUCCESS",
        )

    print(
        json.dumps(
            {"ok": True, "action": "create-admin", "username": username, "role": "ADMIN"},
            ensure_ascii=False,
        )
    )


def command_enable_commands(_: argparse.Namespace) -> None:
    main.init_db()
    with main.db_session() as c:
        c.execute("UPDATE command_state SET enabled=1")
        count = c.execute(
            "SELECT COUNT(*) AS count FROM command_state WHERE enabled=1"
        ).fetchone()["count"]
        main.audit(
            c,
            {"username": "SYSTEM", "role": "SYSTEM"},
            "COMMAND_STATE_BOOTSTRAP",
            f"启用固定白名单指令 {count} 条",
            "SUCCESS",
        )
    print(json.dumps({"ok": True, "enabled_commands": count}, ensure_ascii=False))


def command_add_server(args: argparse.Namespace) -> None:
    try:
        ipaddress.ip_address(args.ip)
    except ValueError as exc:
        raise SystemExit("Invalid IP address") from exc

    main.init_db()
    with main.db_session() as c:
        existing = c.execute("SELECT id FROM servers WHERE ip=?", (args.ip,)).fetchone()
        if existing:
            raise SystemExit(f"Server already exists: {args.ip}")
        server_id = str(uuid.uuid4())
        c.execute(
            """
            INSERT INTO servers(id, name, ip, enabled, environment)
            VALUES(?,?,?,?,?)
            """,
            (server_id, args.name, args.ip, 1 if args.enabled else 0, args.environment),
        )
        main.audit(
            c,
            {"username": "SYSTEM", "role": "SYSTEM"},
            "SERVER_REGISTERED",
            f"登记服务器 {args.name} · {args.ip} · {args.environment}",
            "SUCCESS",
        )
    print(
        json.dumps(
            {"ok": True, "server_id": server_id, "name": args.name, "ip": args.ip},
            ensure_ascii=False,
        )
    )


def command_status(_: argparse.Namespace) -> None:
    with main.db_session() as c:
        users = c.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        admins = c.execute(
            "SELECT COUNT(*) AS count FROM users WHERE role='ADMIN' AND enabled=1"
        ).fetchone()["count"]
        servers = c.execute("SELECT COUNT(*) AS count FROM servers").fetchone()["count"]
        audits = c.execute(
            "SELECT COUNT(*) AS count FROM audit_events"
        ).fetchone()["count"]
        commands = c.execute(
            "SELECT COUNT(*) AS count FROM command_state WHERE enabled=1"
        ).fetchone()["count"]
        chain = main.verify_audit_chain(c)

    print(
        json.dumps(
            {
                "environment": main.APP_ENV,
                "users": users,
                "enabled_admins": admins,
                "servers": servers,
                "enabled_commands": commands,
                "audit_events": audits,
                "audit_chain_valid": chain["valid"],
                "audit_checked": chain["checked"],
            },
            ensure_ascii=False,
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OpsPilot controlled admin bootstrap")
    sub = parser.add_subparsers(dest="command", required=True)

    init_parser = sub.add_parser("init-db", help="create/verify the schema")
    init_parser.set_defaults(func=command_init_db)

    admin_parser = sub.add_parser("create-admin", help="create the first production admin")
    admin_parser.add_argument("--username", default="admin")
    admin_parser.add_argument("--display-name", default="系统管理员")
    admin_parser.add_argument("--password-file")
    admin_parser.set_defaults(func=command_create_admin)

    enable_parser = sub.add_parser(
        "enable-commands", help="enable the fixed command allowlist"
    )
    enable_parser.set_defaults(func=command_enable_commands)

    server_parser = sub.add_parser("add-server", help="register a production asset")
    server_parser.add_argument("--name", required=True)
    server_parser.add_argument("--ip", required=True)
    server_parser.add_argument("--environment", default="生产环境")
    server_parser.add_argument("--enabled", action="store_true")
    server_parser.set_defaults(func=command_add_server)

    status_parser = sub.add_parser("status", help="print non-secret database status")
    status_parser.set_defaults(func=command_status)
    return parser


def main_entry() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main_entry()
