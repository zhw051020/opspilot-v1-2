from __future__ import annotations

import hashlib
from contextlib import contextmanager
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from app.llm import classify_request, LLMError
from app.db import (
    connect as database_connect,
    database_identity,
    hybrid_dict_row,
)

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("OPSPILOT_DB", str(APP_DIR.parent / "opspilot.db")))
# External audit anchor: stored outside the project and database directory.
AUDIT_ANCHOR_DIR = Path(
    os.getenv(
        "OPSPILOT_AUDIT_ANCHOR_DIR",
        str(Path.home() / "opspilot_audit_anchor")
    )
)
AUDIT_ANCHOR_PATH = AUDIT_ANCHOR_DIR / "audit_anchor.json"
AUDIT_ANCHOR_DATABASE_URL = os.getenv("AUDIT_ANCHOR_DATABASE_URL", "")
AUDIT_ANCHOR_ID = os.getenv("OPSPILOT_AUDIT_ANCHOR_ID", "opspilot-main-v1")
AUDIT_ANCHOR_VERSION = 1
AUDIT_ANCHOR_ALGORITHM = "sha256"
JWT_SECRET = os.getenv("OPSPILOT_JWT_SECRET", "")
TOKEN_TTL_RAW = os.getenv("OPSPILOT_TOKEN_TTL", "3600")

try:
    TOKEN_TTL = int(TOKEN_TTL_RAW)
except ValueError as exc:
    raise RuntimeError("OPSPILOT_TOKEN_TTL must be an integer") from exc

if not 60 <= TOKEN_TTL <= 86400:
    raise RuntimeError("OPSPILOT_TOKEN_TTL must be between 60 and 86400 seconds")
APP_ENV = os.getenv("OPSPILOT_ENV", "development")

ROLES = {"ADMIN", "ENGINEER", "USER", "LEADER"}
READ_ROLES = ["ADMIN", "ENGINEER", "USER", "LEADER"]
WRITE_ROLES = ["ADMIN", "ENGINEER"]

# This registry is the only execution surface. There is intentionally no shell runner,
# subprocess, SSH client, eval, or command-string interpolation in this service.
COMMANDS: dict[str, dict[str, Any]] = {
    "CMD_HEALTH_001": {"name": "综合健康检查", "risk": "LOW", "roles": READ_ROLES, "params": ["server_ip"]},
    "CMD_CPU_001": {"name": "查询 CPU", "risk": "LOW", "roles": READ_ROLES, "params": ["server_ip"]},
    "CMD_MEM_001": {"name": "查询内存", "risk": "LOW", "roles": READ_ROLES, "params": ["server_ip"]},
    "CMD_DISK_001": {"name": "查询磁盘", "risk": "LOW", "roles": READ_ROLES, "params": ["server_ip"]},
    "CMD_SVC_001": {"name": "查询服务状态", "risk": "LOW", "roles": READ_ROLES, "params": ["server_ip", "service_name"]},
    "CMD_HOST_REBOOT_001": {"name": "重启服务器", "risk": "HIGH", "roles": WRITE_ROLES, "params": ["server_ip"], "requires_confirmation": True},
}

app = FastAPI(title="OpsPilot Secure Execution Engine", version="1.2.0", description="Allowlisted, role-checked, audited simulation execution API")
origins = [x.strip() for x in os.getenv("OPSPILOT_CORS_ORIGINS", "http://127.0.0.1:5500,http://localhost:5500").split(",") if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False, allow_methods=["GET", "POST"], allow_headers=["Authorization", "Content-Type"])

def _initialize_file_audit_anchor(c: Any) -> dict[str, Any]:
    """Create the initial local-file anchor only when explicitly absent."""
    if AUDIT_ANCHOR_PATH.exists():
        raise RuntimeError(
            "Audit anchor already exists; refusing to overwrite it"
        )

    AUDIT_ANCHOR_DIR.mkdir(parents=True, exist_ok=True)

    result = verify_audit_chain(c)

    if not result["valid"]:
        raise RuntimeError(
            f"Cannot initialize anchor: audit chain invalid: {result['error']}"
        )

    last = c.execute(
        """
        SELECT chain_index, event_hash
        FROM audit_events
        ORDER BY chain_index DESC
        LIMIT 1
        """
    ).fetchone()

    if last is None:
        chain_index = 0
        event_hash = "0" * 64
    else:
        chain_index = last["chain_index"]
        event_hash = last["event_hash"]

    anchor = {
        "version": AUDIT_ANCHOR_VERSION,
        "algorithm": AUDIT_ANCHOR_ALGORITHM,
        "chain_index": chain_index,
        "event_hash": event_hash,
        "anchored_at": utcnow(),
    }

    temp_path = AUDIT_ANCHOR_PATH.with_suffix(".tmp")

    try:
        with temp_path.open("x", encoding="utf-8") as f:
            json.dump(
                anchor,
                f,
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            f.flush()
            os.fsync(f.fileno())

        os.link(temp_path, AUDIT_ANCHOR_PATH)
        temp_path.unlink()
    except Exception:
        if temp_path.exists():
            temp_path.unlink()
        raise

    return anchor
def _verify_file_audit_anchor(c: Any) -> dict[str, Any]:
    """Verify the database audit chain against the local-file anchor."""
    def failed(message: str, checked: int = 0) -> dict[str, Any]:
        return {
            "valid": False,
            "checked": checked,
            "anchor_chain_index": None,
            "error": message,
        }

    # 1. Verify the database's own hash chain first.
    chain_result = verify_audit_chain(c)

    if not chain_result["valid"]:
        return failed(
            f"Database audit chain invalid: {chain_result['error']}",
            chain_result["checked"],
        )

    # 2. The external anchor must exist.
    try:
        with AUDIT_ANCHOR_PATH.open("r", encoding="utf-8") as f:
            anchor = json.load(f)
    except FileNotFoundError:
        return failed("External audit anchor is missing", chain_result["checked"])
    except (OSError, UnicodeError, json.JSONDecodeError):
        return failed("External audit anchor cannot be read", chain_result["checked"])

    # 3. Strictly validate the anchor structure.
    required_fields = {
        "version",
        "algorithm",
        "chain_index",
        "event_hash",
        "anchored_at",
    }

    if not isinstance(anchor, dict) or set(anchor.keys()) != required_fields:
        return failed("External audit anchor has an invalid structure", chain_result["checked"])

    if type(anchor["version"]) is not int or anchor["version"] != AUDIT_ANCHOR_VERSION:
        return failed("Unsupported audit anchor version", chain_result["checked"])

    if anchor["algorithm"] != AUDIT_ANCHOR_ALGORITHM:
        return failed("Unsupported audit anchor algorithm", chain_result["checked"])

    if type(anchor["chain_index"]) is not int or anchor["chain_index"] < 0:
        return failed("Invalid anchor chain_index", chain_result["checked"])

    event_hash = anchor["event_hash"]

    if not isinstance(event_hash, str) or re.fullmatch(r"[0-9a-f]{64}", event_hash) is None:
        return failed("Invalid anchor event_hash", chain_result["checked"])

    anchored_at = anchor["anchored_at"]

    if not isinstance(anchored_at, str):
        return failed("Invalid anchor timestamp", chain_result["checked"])

    try:
        parsed_time = datetime.fromisoformat(anchored_at)
        if parsed_time.tzinfo is None:
            raise ValueError("Timezone information is required")
    except ValueError:
        return failed("Invalid anchor timestamp", chain_result["checked"])

    # 4. Check the anchor against the database.
    anchor_index = anchor["chain_index"]

    if anchor_index == 0:
        if not hmac.compare_digest(event_hash, "0" * 64):
            return failed("Empty-chain anchor hash mismatch", chain_result["checked"])
    else:
        row = c.execute(
            """
            SELECT event_hash
            FROM audit_events
            WHERE chain_index = ?
            """,
            (anchor_index,),
        ).fetchone()

        if row is None:
            return failed("Database audit chain is behind the external anchor", chain_result["checked"])

        if not isinstance(row["event_hash"], str) or not hmac.compare_digest(
            row["event_hash"], event_hash
        ):
            return failed("External audit anchor hash mismatch", chain_result["checked"])

    return {
        "valid": True,
        "checked": chain_result["checked"],
        "anchor_chain_index": anchor_index,
        "error": None,
    }


def _anchor_failure(message: str, checked: int = 0) -> dict[str, Any]:
    return {
        "valid": False,
        "checked": checked,
        "anchor_chain_index": None,
        "error": message,
    }


def _anchor_connect(readonly: bool = True):
    """Open the independent anchor database.

    Normal startup only ever receives a read-only connection.  The one-time
    initializer explicitly asks for a writable connection.
    """

    import psycopg

    if not AUDIT_ANCHOR_DATABASE_URL:
        raise RuntimeError("AUDIT_ANCHOR_DATABASE_URL is not configured")

    options = "-c default_transaction_read_only=on" if readonly else ""
    kwargs: dict[str, Any] = {
        "autocommit": True,
        "row_factory": hybrid_dict_row,
        "connect_timeout": 10,
        "application_name": "opspilot-audit-anchor-v1.2",
    }
    if options:
        kwargs["options"] = options
    return psycopg.connect(AUDIT_ANCHOR_DATABASE_URL, **kwargs)


def _main_database_url(c: Any) -> str:
    return str(getattr(c, "_url", "") or os.getenv("DATABASE_URL") or "")


def _validate_anchor_fields(anchor: Any) -> str | None:
    required_fields = {
        "anchor_id",
        "version",
        "algorithm",
        "chain_index",
        "event_hash",
        "anchored_at",
        "main_database_identity",
    }

    if not isinstance(anchor, dict) or set(anchor.keys()) != required_fields:
        return "Audit anchor has an invalid structure"

    if type(anchor["version"]) is not int or anchor["version"] != AUDIT_ANCHOR_VERSION:
        return "Unsupported audit anchor version"

    if anchor["algorithm"] != AUDIT_ANCHOR_ALGORITHM:
        return "Unsupported audit anchor algorithm"

    if type(anchor["chain_index"]) is not int or anchor["chain_index"] < 0:
        return "Invalid anchor chain_index"

    event_hash = anchor["event_hash"]
    if not isinstance(event_hash, str) or re.fullmatch(r"[0-9a-f]{64}", event_hash) is None:
        return "Invalid anchor event_hash"

    identity = anchor["main_database_identity"]
    if not isinstance(identity, str) or re.fullmatch(r"[0-9a-f]{64}", identity) is None:
        return "Invalid anchor database identity"

    anchored_at = anchor["anchored_at"]
    if not isinstance(anchored_at, str):
        return "Invalid anchor timestamp"

    try:
        parsed_time = datetime.fromisoformat(anchored_at)
        if parsed_time.tzinfo is None:
            return "Invalid anchor timestamp"
    except ValueError:
        return "Invalid anchor timestamp"

    return None


def verify_audit_anchor_database(c: Any) -> dict[str, Any]:
    """Verify the business audit chain against a separate anchor database."""

    if not AUDIT_ANCHOR_DATABASE_URL:
        return _anchor_failure("AUDIT_ANCHOR_DATABASE_URL is not configured")

    main_url = _main_database_url(c)
    if not main_url:
        return _anchor_failure("Business database URL is not configured")

    # The anchor must not be the business database wearing a second URL.
    if database_identity(main_url) == database_identity(AUDIT_ANCHOR_DATABASE_URL):
        return _anchor_failure(
            "AUDIT_ANCHOR_DATABASE_URL must point to a different database"
        )

    try:
        chain_result = verify_audit_chain(c)
    except Exception as exc:
        return _anchor_failure(
            f"Business audit chain unavailable: {type(exc).__name__}"
        )

    if not chain_result["valid"]:
        return _anchor_failure(
            f"Database audit chain invalid: {chain_result['error']}",
            chain_result["checked"],
        )

    anchor = None
    try:
        with _anchor_connect(readonly=True) as anchor_conn:
            with anchor_conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT anchor_id, version, algorithm, chain_index,
                           event_hash, anchored_at, main_database_identity
                    FROM audit_anchors
                    WHERE anchor_id = %s
                    """,
                    (AUDIT_ANCHOR_ID,),
                )
                anchor = cur.fetchone()
    except Exception as exc:
        return _anchor_failure(
            f"Audit anchor database unavailable: {type(exc).__name__}",
            chain_result["checked"],
        )

    if anchor is None:
        return _anchor_failure(
            "Independent audit anchor is missing",
            chain_result["checked"],
        )

    structure_error = _validate_anchor_fields(anchor)
    if structure_error:
        return _anchor_failure(structure_error, chain_result["checked"])

    if anchor["main_database_identity"] != database_identity(main_url):
        return _anchor_failure(
            "Audit anchor belongs to a different business database",
            chain_result["checked"],
        )

    anchor_index = anchor["chain_index"]

    if anchor_index == 0:
        if not hmac.compare_digest(anchor["event_hash"], "0" * 64):
            return _anchor_failure(
                "Empty-chain anchor hash mismatch",
                chain_result["checked"],
            )
    else:
        row = c.execute(
            "SELECT event_hash FROM audit_events WHERE chain_index = ?",
            (anchor_index,),
        ).fetchone()
        if row is None:
            return _anchor_failure(
                "Database audit chain is behind the independent anchor",
                chain_result["checked"],
            )
        if not isinstance(row["event_hash"], str) or not hmac.compare_digest(
            row["event_hash"], anchor["event_hash"]
        ):
            return _anchor_failure(
                "Independent audit anchor hash mismatch",
                chain_result["checked"],
            )

    return {
        "valid": True,
        "checked": chain_result["checked"],
        "anchor_chain_index": anchor_index,
        "error": None,
    }


def initialize_audit_anchor_database(
    c: Any,
    confirm: str,
) -> dict[str, Any]:
    """Controlled one-time creation of the independent audit anchor."""

    if confirm != "INITIALIZE-AUDIT-ANCHOR":
        raise RuntimeError(
            "Refusing to initialize anchor without the explicit confirmation token"
        )

    if not AUDIT_ANCHOR_DATABASE_URL:
        raise RuntimeError("AUDIT_ANCHOR_DATABASE_URL is not configured")

    main_url = _main_database_url(c)
    if not main_url:
        raise RuntimeError("Business database URL is not configured")

    if database_identity(main_url) == database_identity(AUDIT_ANCHOR_DATABASE_URL):
        raise RuntimeError(
            "Audit anchor database must be a different database from the business database"
        )

    chain_result = verify_audit_chain(c)
    if not chain_result["valid"]:
        raise RuntimeError(
            f"Cannot initialize anchor: audit chain invalid: {chain_result['error']}"
        )

    last = c.execute(
        """
        SELECT chain_index, event_hash
        FROM audit_events
        ORDER BY chain_index DESC
        LIMIT 1
        """
    ).fetchone()

    if last is None:
        chain_index = 0
        event_hash = "0" * 64
    else:
        chain_index = int(last["chain_index"])
        event_hash = str(last["event_hash"])

    anchor = {
        "anchor_id": AUDIT_ANCHOR_ID,
        "version": AUDIT_ANCHOR_VERSION,
        "algorithm": AUDIT_ANCHOR_ALGORITHM,
        "chain_index": chain_index,
        "event_hash": event_hash,
        "anchored_at": utcnow(),
        "main_database_identity": database_identity(main_url),
    }

    anchor_conn = None
    try:
        anchor_conn = _anchor_connect(readonly=False)
        with anchor_conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_anchors(
                    anchor_id TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    algorithm TEXT NOT NULL,
                    chain_index BIGINT NOT NULL,
                    event_hash TEXT NOT NULL,
                    anchored_at TEXT NOT NULL,
                    main_database_identity TEXT NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE OR REPLACE FUNCTION opspilot_audit_anchor_immutable()
                RETURNS trigger
                LANGUAGE plpgsql
                AS $$
                BEGIN
                    RAISE EXCEPTION 'Audit anchors are immutable';
                END;
                $$
                """
            )
            cur.execute("DROP TRIGGER IF EXISTS audit_anchors_no_mutation ON audit_anchors")
            cur.execute(
                """
                CREATE TRIGGER audit_anchors_no_mutation
                BEFORE UPDATE OR DELETE ON audit_anchors
                FOR EACH ROW EXECUTE FUNCTION opspilot_audit_anchor_immutable()
                """
            )

        with anchor_conn.transaction():
            with anchor_conn.cursor() as cur:
                cur.execute("LOCK TABLE audit_anchors IN EXCLUSIVE MODE")
                cur.execute("SELECT anchor_id FROM audit_anchors ORDER BY anchor_id")
                existing = cur.fetchall()
                if existing:
                    raise RuntimeError(
                        "Audit anchor database already contains an anchor; refusing to overwrite it"
                    )
                cur.execute(
                    """
                    INSERT INTO audit_anchors(
                        anchor_id, version, algorithm, chain_index,
                        event_hash, anchored_at, main_database_identity
                    )
                    VALUES(%s,%s,%s,%s,%s,%s,%s)
                    """,
                    (
                        anchor["anchor_id"],
                        anchor["version"],
                        anchor["algorithm"],
                        anchor["chain_index"],
                        anchor["event_hash"],
                        anchor["anchored_at"],
                        anchor["main_database_identity"],
                    ),
                )
    finally:
        if anchor_conn is not None:
            anchor_conn.close()

    return anchor


def initialize_audit_anchor(c: Any) -> dict[str, Any]:
    """Development wrapper. Production must use app.anchor_cli init."""

    if AUDIT_ANCHOR_DATABASE_URL:
        raise RuntimeError(
            "AUDIT_ANCHOR_DATABASE_URL is configured; use "
            "'python -m app.anchor_cli init --confirm INITIALIZE-AUDIT-ANCHOR'"
        )
    return _initialize_file_audit_anchor(c)


def verify_audit_anchor(c: Any) -> dict[str, Any]:
    """Select the independent database anchor in production or when configured."""

    if AUDIT_ANCHOR_DATABASE_URL or APP_ENV == "production":
        return verify_audit_anchor_database(c)
    return _verify_file_audit_anchor(c)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect():
    return database_connect(str(DB_PATH))


@contextmanager
def db_session():
    c = connect()
    try:
        yield c
        if c.in_transaction:
            c.commit()
    except Exception:
        if c.in_transaction:
            c.rollback()
        raise
    finally:
        c.close()


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ":" + digest.hex()


def password_ok(password: str, encoded: str) -> bool:
    try:
        salt_hex, digest_hex = encoded.split(":", 1)
        candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1).hex()
        return hmac.compare_digest(candidate, digest_hex)
    except Exception:
        return False

DUMMY_PASSWORD_HASH = password_hash("OpsPilot-Invalid-Account-Dummy-Password")

def b64(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def issue_token(user: sqlite3.Row) -> str:
    if not JWT_SECRET:
        raise RuntimeError("OPSPILOT_JWT_SECRET must be set before starting the API")
    header = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64(json.dumps({"sub": user["id"], "username": user["username"], "role": user["role"], "exp": int(time.time()) + TOKEN_TTL}, separators=(",", ":")).encode())
    signing = f"{header}.{payload}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing, hashlib.sha256).digest()
    return f"{header}.{payload}.{b64(sig)}"


def decode_token(token: str) -> dict[str, Any]:
    import base64

    try:
        if not JWT_SECRET or not isinstance(token, str) or len(token) > 8192:
            raise ValueError("invalid token")

        head, body, signature = token.split(".")

        def decode_segment(segment: str) -> bytes:
            if not segment:
                raise ValueError("empty segment")

            if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in segment):
                raise ValueError("invalid base64url")

            raw = base64.b64decode(
                segment + "=" * (-len(segment) % 4),
                altchars=b"-_",
                validate=True
            )

            if b64(raw) != segment:
                raise ValueError("non-canonical base64url")

            return raw

        # 验证 JWT Header
        header = json.loads(decode_segment(head).decode("utf-8"))

        if not isinstance(header, dict):
            raise ValueError("invalid header")

        if header.get("alg") != "HS256":
            raise ValueError("unsupported algorithm")

        if header.get("typ") != "JWT":
            raise ValueError("invalid token type")

        if set(header.keys()) != {"alg", "typ"}:
            raise ValueError("unsupported header fields")

        # 验证 HMAC-SHA256 签名
        signing = f"{head}.{body}".encode("ascii")

        expected = hmac.new(
            JWT_SECRET.encode(),
            signing,
            hashlib.sha256
        ).digest()

        actual = decode_segment(signature)

        if not hmac.compare_digest(expected, actual):
            raise ValueError("invalid signature")

        # 验证 Payload
        payload = json.loads(decode_segment(body).decode("utf-8"))

        if not isinstance(payload, dict):
            raise ValueError("invalid payload")

        required = ("sub", "username", "role", "exp")

        if any(key not in payload for key in required):
            raise ValueError("missing claims")

        if not all(
            isinstance(payload[key], str) and payload[key]
            for key in ("sub", "username", "role")
        ):
            raise ValueError("invalid claims")

        if payload["role"] not in {"ADMIN", "ENGINEER", "USER", "LEADER"}:
            raise ValueError("invalid role")

        if type(payload["exp"]) is not int:
            raise ValueError("invalid expiration")

        if payload["exp"] <= int(time.time()):
            raise ValueError("expired")

        return payload

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="登录状态无效或已过期"
        )

def sanitize_audit_detail(detail: str) -> str:
    """Remove common credential patterns before writing audit records."""
    if not isinstance(detail, str):
        raise TypeError("Audit detail must be a string")

    value = detail

    # Bearer credentials
    value = re.sub(
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+",
        "Bearer [REDACTED]",
        value
    )

    # JWT tokens
    value = re.sub(
        r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b",
        "[REDACTED_JWT]",
        value
    )

    # Common secret fields
    value = re.sub(
        r"""(?i)\b(password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|authorization)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^,\s;]+)""",
        r"\1\2[REDACTED]",
        value
    )

    return value[:1000]
def audit(
    c: sqlite3.Connection,
    user: dict[str, Any] | None,
    action: str,
    detail: str,
    status: str,
    request_id: str | None = None,
) -> None:
    started_transaction = False

    try:
        if not c.in_transaction:
            c.execute("BEGIN IMMEDIATE")
            started_transaction = True

        last = c.execute(
            """
            SELECT chain_index, event_hash
            FROM audit_events
            ORDER BY chain_index DESC
            LIMIT 1
            """
        ).fetchone()

        if last is None:
            chain_index = 1
            previous_hash = "0" * 64
        else:
            if (
                last["chain_index"] is None
                or not isinstance(last["event_hash"], str)
                or len(last["event_hash"]) != 64
            ):
                raise RuntimeError("审计哈希链状态无效，拒绝追加记录")

            chain_index = last["chain_index"] + 1
            previous_hash = last["event_hash"]

        event = {
            "chain_index": chain_index,
            "id": str(uuid.uuid4()),
            "at": utcnow(),
            "username": (user or {}).get("username", "SYSTEM"),
            "role": (user or {}).get("role", "SYSTEM"),
            "action": action,
            "detail": sanitize_audit_detail(detail),
            "status": status,
            "request_id": request_id,
            "prev_hash": previous_hash,
        }

        canonical = json.dumps(
            event,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        event_hash = hashlib.sha256(canonical).hexdigest()

        c.execute(
            """
            INSERT INTO audit_events(
                id, at, username, role, action, detail,
                status, request_id, chain_index, prev_hash, event_hash
            )
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                event["id"],
                event["at"],
                event["username"],
                event["role"],
                event["action"],
                event["detail"],
                event["status"],
                event["request_id"],
                chain_index,
                previous_hash,
                event_hash,
            ),
        )

        if started_transaction:
            c.commit()

    except Exception:
        if started_transaction and c.in_transaction:
            c.rollback()
        raise
def verify_audit_chain(c: sqlite3.Connection) -> dict[str, Any]:
    rows = c.execute(
        """
        SELECT chain_index, id, at, username, role,
               action, detail, status, request_id,
               prev_hash, event_hash
        FROM audit_events
        ORDER BY chain_index ASC
        """
    ).fetchall()

    previous_hash = "0" * 64

    for expected_index, row in enumerate(rows, start=1):
        if row["chain_index"] != expected_index:
            return {
                "valid": False,
                "checked": expected_index - 1,
                "error": "审计链编号不连续",
            }

        if row["prev_hash"] != previous_hash:
            return {
                "valid": False,
                "checked": expected_index - 1,
                "error": "审计链前置哈希不匹配",
            }

        event = {
            "chain_index": expected_index,
            "id": row["id"],
            "at": row["at"],
            "username": row["username"],
            "role": row["role"],
            "action": row["action"],
            "detail": row["detail"],
            "status": row["status"],
            "request_id": row["request_id"],
            "prev_hash": previous_hash,
        }

        canonical = json.dumps(
            event,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        expected_hash = hashlib.sha256(canonical).hexdigest()

        if not hmac.compare_digest(
            expected_hash,
            row["event_hash"] or "",
        ):
            return {
                "valid": False,
                "checked": expected_index - 1,
                "error": "审计事件哈希不匹配",
            }

        previous_hash = expected_hash

    return {
        "valid": True,
        "checked": len(rows),
        "error": None,
    }

def _table_columns(c: Any, table: str) -> set[str]:
    if getattr(c, "dialect", "sqlite") == "postgres":
        rows = c.execute(
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = ?
            """,
            (table,),
        ).fetchall()
        return {row["column_name"] for row in rows}
    return {row["name"] for row in c.execute(f"PRAGMA table_info({table})").fetchall()}


def _create_audit_immutability(c: Any) -> None:
    if getattr(c, "dialect", "sqlite") == "postgres":
        c.execute(
            """
            CREATE OR REPLACE FUNCTION opspilot_audit_immutable()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RAISE EXCEPTION 'Audit records are immutable';
            END;
            $$
            """
        )
        c.execute("DROP TRIGGER IF EXISTS audit_events_no_update ON audit_events")
        c.execute("DROP TRIGGER IF EXISTS audit_events_no_delete ON audit_events")
        c.execute("DROP TRIGGER IF EXISTS audit_events_no_mutation ON audit_events")
        c.execute(
            """
            CREATE TRIGGER audit_events_no_mutation
            BEFORE UPDATE OR DELETE ON audit_events
            FOR EACH ROW EXECUTE FUNCTION opspilot_audit_immutable()
            """
        )
        return

    c.executescript(
        """
        CREATE TRIGGER IF NOT EXISTS audit_events_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Audit records are immutable');
        END;

        CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Audit records are immutable');
        END;
        """
    )


def init_db() -> None:
    database_url = os.getenv("DATABASE_URL") or os.getenv("OPSPILOT_DATABASE_URL")
    if not database_url:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with db_session() as c:
        # Types are portable across SQLite and PostgreSQL.  The PostgreSQL
        # branch only differs where SQLite has no equivalent (triggers).
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS users(
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS servers(
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                ip TEXT UNIQUE NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                environment TEXT NOT NULL DEFAULT '未标注环境'
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS command_state(
                code TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 1
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS executions(
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                command_code TEXT NOT NULL,
                server_id TEXT NOT NULL,
                params_json TEXT NOT NULL,
                state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at INTEGER,
                confirmed_at TEXT,
                result_json TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(server_id) REFERENCES servers(id)
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events(
                id TEXT PRIMARY KEY,
                at TEXT NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT NOT NULL,
                status TEXT NOT NULL,
                request_id TEXT,
                chain_index BIGINT UNIQUE,
                prev_hash TEXT,
                event_hash TEXT
            )
            """
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS login_attempts(
                ip TEXT PRIMARY KEY,
                window_start INTEGER NOT NULL,
                failures INTEGER NOT NULL DEFAULT 0,
                blocked_until INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_events(at DESC)")
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_exec_user ON executions(user_id, created_at DESC)"
        )
        c.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_chain ON audit_events(chain_index)"
        )

        audit_columns = _table_columns(c, "audit_events")
        new_columns = {
            "chain_index": "BIGINT",
            "prev_hash": "TEXT",
            "event_hash": "TEXT",
        }

        for column, column_type in new_columns.items():
            if column not in audit_columns:
                c.execute(
                    f"ALTER TABLE audit_events ADD COLUMN {column} {column_type}"
                )

        incomplete = c.execute(
            """
            SELECT COUNT(*) AS count
            FROM audit_events
            WHERE chain_index IS NULL OR prev_hash IS NULL OR event_hash IS NULL
            """
        ).fetchone()["count"]

        if int(incomplete) > 0:
            # Never silently rewrite historical audit rows.  A legacy database
            # must be migrated by an explicit, reviewed tool instead.
            raise RuntimeError(
                "审计哈希链存在未完成记录，拒绝在启动过程中自动重写历史审计数据"
            )

        _create_audit_immutability(c)

        if APP_ENV == "development":
            if c.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"] == 0:
                for username, role, name in [
                    ("admin", "ADMIN", "系统管理员"),
                    ("engineer", "ENGINEER", "运维工程师"),
                    ("user", "USER", "普通用户"),
                    ("leader", "LEADER", "领导用户"),
                ]:
                    c.execute(
                        """
                        INSERT INTO users(id, username, display_name, role, password_hash, enabled)
                        VALUES(?,?,?,?,?,1)
                        """,
                        (str(uuid.uuid4()), username, name, role, password_hash("demo123")),
                    )

            if c.execute("SELECT COUNT(*) AS count FROM servers").fetchone()["count"] == 0:
                for name, ip, env in [
                    ("生产应用节点01", "192.168.1.10", "生产环境"),
                    ("生产数据库节点01", "192.168.1.20", "生产环境"),
                    ("测试服务节点01", "10.0.2.15", "测试环境"),
                ]:
                    c.execute(
                        """
                        INSERT INTO servers(id, name, ip, enabled, environment)
                        VALUES(?,?,?,1,?)
                        """,
                        (str(uuid.uuid4()), name, ip, env),
                    )

        default_enabled = 1 if APP_ENV == "development" else 0
        for code in COMMANDS:
            c.execute(
                """
                INSERT INTO command_state(code, enabled) VALUES(?,?)
                ON CONFLICT(code) DO NOTHING
                """,
                (code, default_enabled),
            )

def validate_production_database() -> None:
    demo_servers = {
        ("生产应用节点01", "192.168.1.10"),
        ("生产数据库节点01", "192.168.1.20"),
        ("测试服务节点01", "10.0.2.15"),
    }

    with db_session() as c:
        users = c.execute(
            "SELECT username, role, password_hash, enabled FROM users"
        ).fetchall()

        if not any(
            row["role"] == "ADMIN" and row["enabled"] == 1
            for row in users
        ):
            raise RuntimeError(
                "Production database must contain an enabled ADMIN account"
            )

        for row in users:
            if row["enabled"] == 1 and password_ok(
                "demo123", row["password_hash"]
            ):
                raise RuntimeError(
                    "Production database contains an enabled demo-password account"
                )

        servers = c.execute(
            "SELECT name, ip FROM servers WHERE enabled=1"
        ).fetchall()

        for row in servers:
            if (row["name"], row["ip"]) in demo_servers:
                raise RuntimeError(
                    "Production database contains an enabled demo server"
                )
@app.on_event("startup")
def startup() -> None:
    if APP_ENV not in {"development", "production"}:
        raise RuntimeError("OPSPILOT_ENV must be development or production")

    if not JWT_SECRET or len(JWT_SECRET.encode()) < 32:
        raise RuntimeError(
            "OPSPILOT_JWT_SECRET must be configured with at least 32 bytes"
        )

    if APP_ENV == "production":
        if (
            len(JWT_SECRET) != 64
            or any(ch not in "0123456789abcdefABCDEF" for ch in JWT_SECRET)
            or len(set(JWT_SECRET.lower())) < 8
        ):
            raise RuntimeError(
                "Production JWT secret must be a strong 64-character hexadecimal value"
            )

    init_db()

    if APP_ENV == "production":
        validate_production_database()

        with db_session() as c:
            anchor_result = verify_audit_anchor(c)

        if not anchor_result["valid"]:
            raise RuntimeError(
                f"Production audit anchor validation failed: "
                f"{anchor_result['error']}"
            )
class LoginBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)

class AssistantChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=2000)

class PrepareBody(BaseModel):
    command_code: str = Field(min_length=1, max_length=64)
    server_ip: str = Field(min_length=7, max_length=45)
    parameters: dict[str, str] = Field(default_factory=dict)


class ConfirmBody(BaseModel):
    confirm: bool


def current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "需要登录")
    claims = decode_token(authorization[7:])
    with db_session() as c:
        row = c.execute("SELECT id,username,display_name,role,enabled FROM users WHERE id=?", (claims["sub"],)).fetchone()
    if (
    not row
    or not row["enabled"]
    or row["role"] != claims["role"]
    or row["username"] != claims["username"]
):
        raise HTTPException(401, "账号已禁用或权限已变更，请重新登录")
    return dict(row)


def get_server(c: sqlite3.Connection, ip: str) -> sqlite3.Row:
    row = c.execute("SELECT * FROM servers WHERE ip=? AND enabled=1", (ip,)).fetchone()
    if not row:
        raise HTTPException(404, "目标服务器不存在或未启用")
    return row


def validate_params(command: dict[str, Any], body: PrepareBody) -> dict[str, str]:
    allowed = set(command["params"])
    if set(body.parameters) - allowed:
        raise HTTPException(400, "请求包含指令未定义的参数")
    params = dict(body.parameters)
    params["server_ip"] = body.server_ip
    if "service_name" in command["params"]:
        svc = params.get("service_name", "")
        if not svc or not __import__("re").fullmatch(r"[A-Za-z0-9_.@-]{1,64}", svc):
            raise HTTPException(422, "服务名称缺失或格式不合法")
    return params


def run_fixed_handler(code: str, server: sqlite3.Row, params: dict[str, str]) -> dict[str, Any]:
    # Deterministic demo handlers only. This is deliberately not an OS command executor.
    outputs = {
        "CMD_HEALTH_001": {"online": True, "cpu_percent": 15.6, "memory_percent": 61.9, "root_disk_percent": 78, "data_disk_percent": 59},
        "CMD_CPU_001": {"cpu_percent": 15.6, "load_average": "0.42, 0.38, 0.31"},
        "CMD_MEM_001": {"memory_percent": 61.9, "memory_total_gb": 16, "memory_used_gb": 9.9},
        "CMD_DISK_001": {"root_disk_percent": 78, "data_disk_percent": 59},
        "CMD_SVC_001": {"service_name": params.get("service_name"), "active": True, "status": "active (simulated)"},
        "CMD_HOST_REBOOT_001": {"accepted": True, "simulation": True, "message": "重启请求已模拟完成；未连接主机，未执行系统命令"},
    }

    if code not in COMMANDS or code not in outputs:
        raise HTTPException(404, "指令不在固定处理器白名单中")

    return {
        "server": {"name": server["name"], "ip": server["ip"]},
        "command_code": code,
        "simulation": True,
        "data": outputs[code],
        "executed_at": utcnow()
    }


@app.get("/healthz", tags=["System"])
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "opspilot-secure-engine", "version": "1.2.0"}


@app.get("/api/runtime-config", tags=["System"])
def runtime_config() -> dict[str, Any]:
    """Non-secret runtime flags consumed by the static frontend."""

    return {
        "service": "opspilot-secure-engine",
        "version": "1.2.0",
        "environment": APP_ENV,
        "demo_mode": APP_ENV == "development",
    }


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    index_path = APP_DIR / "static" / "index.html"
    if not index_path.is_file():
        raise HTTPException(503, "前端页面未安装")
    return FileResponse(
        index_path,
        media_type="text/html; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )



@app.post("/api/auth/login", tags=["Authentication"])
def login(body: LoginBody, request: Request) -> dict[str, Any]:
    client_ip = request.client.host if request.client else "unknown"
    now = int(time.time())

    with db_session() as c:
        c.execute("BEGIN IMMEDIATE")

        # 清理超过一天且已经解除封锁的旧记录
        c.execute(
            "DELETE FROM login_attempts WHERE window_start < ? AND blocked_until <= ?",
            (now - 86400, now)
        )

        # 检查 IP 是否仍在封锁期
        attempt = c.execute(
            "SELECT window_start, failures, blocked_until FROM login_attempts WHERE ip=?",
            (client_ip,)
        ).fetchone()

        if attempt and int(attempt["blocked_until"]) > now:
            audit(c, None, "LOGIN_RATE_LIMITED",
                  f"来源 IP {client_ip} 登录被限流", "DENIED")
            c.commit()
            raise HTTPException(429, "登录尝试过于频繁，请 5 分钟后再试")

        row = c.execute(
            "SELECT * FROM users WHERE username=?",
            (body.username,)
        ).fetchone()

        # 无论用户名是否存在，都执行一次 scrypt 校验
        stored_hash = row["password_hash"] if row else DUMMY_PASSWORD_HASH
        valid_password = password_ok(body.password, stored_hash)

        if not row or not row["enabled"] or not valid_password:
            if attempt and now - int(attempt["window_start"]) < 300:
                failures = int(attempt["failures"]) + 1
                window_start = int(attempt["window_start"])
            else:
                failures = 1
                window_start = now

            blocked_until = now + 300 if failures >= 10 else 0

            c.execute(
                """
                INSERT INTO login_attempts(ip, window_start, failures, blocked_until)
                VALUES(?,?,?,?)
                ON CONFLICT(ip) DO UPDATE SET
                    window_start=excluded.window_start,
                    failures=excluded.failures,
                    blocked_until=excluded.blocked_until
                """,
                (client_ip, window_start, failures, blocked_until)
            )

            audit(c, None, "LOGIN_FAILED",
                  f"账号 {body.username} 登录失败，来源 IP {client_ip}",
                  "DENIED")

            if blocked_until:
                audit(c, None, "LOGIN_RATE_LIMITED",
                      f"来源 IP {client_ip} 达到登录失败次数上限",
                      "DENIED")
                c.commit()
                raise HTTPException(429, "登录失败次数过多，请 5 分钟后再试")

            c.commit()
            raise HTTPException(401, "账号或密码错误，或账号已禁用")

        # 登录成功，清除该 IP 的失败记录
        c.execute("DELETE FROM login_attempts WHERE ip=?", (client_ip,))

        user = {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "display_name": row["display_name"]
        }

        audit(c, user, "LOGIN",
              f"登录成功，来源 {client_ip}", "SUCCESS")

        return {
            "access_token": issue_token(row),
            "token_type": "bearer",
            "expires_in": TOKEN_TTL,
            "user": user
        }


@app.get("/api/me", tags=["Users"])
def me(user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    return {k: user[k] for k in ("id", "username", "display_name", "role")}


@app.get("/api/servers", tags=["Servers"])
def servers(user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    with db_session() as c:
        return [dict(x) for x in c.execute("SELECT id,name,ip,environment,enabled FROM servers WHERE enabled=1 ORDER BY name")]


@app.get("/api/commands", tags=["Commands"])
def commands(user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    with db_session() as c:
        states = {x["code"]: x["enabled"] for x in c.execute("SELECT code,enabled FROM command_state")}
    return [{"code": code, "name": item["name"], "risk": item["risk"], "roles": item["roles"], "enabled": bool(states.get(code, 0)), "requires_confirmation": bool(item.get("requires_confirmation")), "parameters": item["params"]} for code, item in COMMANDS.items()]

@app.post("/api/assistant/chat", tags=["Assistant"])
def assistant_chat(
    body: AssistantChatBody,
    user: dict[str, Any] = Depends(current_user)
) -> dict[str, Any]:

    # 只向模型提供数据库中启用的服务器
    # 和当前启用的白名单指令
    with db_session() as c:
        server_rows = c.execute(
            """
            SELECT name, ip, environment
            FROM servers
            WHERE enabled=1
            ORDER BY name
            """
        ).fetchall()

        state_rows = c.execute(
            "SELECT code, enabled FROM command_state"
        ).fetchall()

    available_servers = [
        dict(row) for row in server_rows
    ]

    command_states = {
        row["code"]: bool(row["enabled"])
        for row in state_rows
    }

    available_commands = [
        {
            "code": code,
            "name": item["name"],
            "parameters": item["params"],
            "roles": item["roles"],
        }
        for code, item in COMMANDS.items()
        if command_states.get(code, False)
    ]

    # 调用 DeepSeek 进行意图识别
    try:
        intent = classify_request(
            body.message,
            available_servers,
            available_commands
        )
    except LLMError:
        raise HTTPException(
            status_code=503,
            detail="AI 意图识别暂不可用，请稍后重试"
        )

    # 普通对话或需要补充信息
    if intent["intent"] in {"chat", "clarify"}:
        return {
            "type": intent["intent"],
            "message": intent["message"]
        }

    # 以下全部属于执行请求，必须再次由后端验证
    command_code = intent["command_code"]
    server_ip = intent["server_ip"]
    parameters = intent["parameters"]

    # 指令必须属于当前启用的白名单
    command = next(
        (
            item for item in available_commands
            if item["code"] == command_code
        ),
        None
    )

    if command is None:
        raise HTTPException(
            status_code=422,
            detail="模型返回的指令不在当前启用的白名单中"
        )

    # 服务器必须属于当前启用资产
    server = next(
        (
            item for item in available_servers
            if item["ip"] == server_ip
        ),
        None
    )

    if server is None:
        raise HTTPException(
            status_code=422,
            detail="模型返回的服务器不在启用资产列表中"
        )

    # 归一化模型重复返回的服务器IP
    if "server_ip" in parameters:
        if parameters["server_ip"] != server_ip:
            raise HTTPException(status_code=422, detail="模型返回的参数服务器与目标服务器不一致")
        parameters = {k: v for k, v in parameters.items() if k != "server_ip"}

    # 参数名称必须与白名单指令要求完全一致
    required_parameters = (
        set(command["parameters"]) - {"server_ip"}
    )

    if set(parameters.keys()) != required_parameters:
        raise HTTPException(
            status_code=422,
            detail="模型返回的参数与白名单要求不一致"
        )

    # 交给原有安全执行引擎
    # 不允许模型直接执行任何服务器操作
    execution_result = prepare(
        PrepareBody(
            command_code=command_code,
            server_ip=server_ip,
            parameters=parameters
        ),
        user
    )

    if execution_result["state"] == "WAITING_CONFIRM":
        response_type = "confirmation_required"
    else:
        response_type = "execution_result"

    return {
        "type": response_type,
        "message": intent["message"],
        "execution": execution_result
    }
@app.post("/api/executions/prepare", tags=["Executions"])
def prepare(body: PrepareBody, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    command = COMMANDS.get(body.command_code)
    with db_session() as c:
        request_id = str(uuid.uuid4())
        if not command:
            audit(c, user, "EXECUTION_REJECTED", f"未知指令 {body.command_code}", "DENIED", request_id)
            c.commit()
            raise HTTPException(404, "指令不在服务端白名单中")
        enabled = c.execute("SELECT enabled FROM command_state WHERE code=?", (body.command_code,)).fetchone()
        if not enabled or not enabled["enabled"]:
            audit(c, user, "EXECUTION_REJECTED", f"指令已禁用 {body.command_code}", "DENIED", request_id)
            c.commit()
            raise HTTPException(403, "该指令当前未启用")
        if user["role"] not in command["roles"]:
            audit(c, user, "EXECUTION_DENIED", f"{body.command_code} · 角色 {user['role']}", "DENIED", request_id)
            c.commit()
            raise HTTPException(403, "权限不足：当前角色不允许执行此操作")
        try:
            server = get_server(c, body.server_ip)
            params = validate_params(command, body)
        except HTTPException as exc:
            audit(
                c,
                user,
                "EXECUTION_REJECTED",
                f"请求校验失败：{exc.detail}",
                "DENIED",
                request_id
            )
            c.commit()
            raise
        if command.get("requires_confirmation"):
            execution_id = str(uuid.uuid4())
            expires = int(time.time()) + 180
            c.execute("INSERT INTO executions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (execution_id, user["id"], user["username"], user["role"], body.command_code, server["id"], json.dumps(params), "WAITING_CONFIRM", utcnow(), expires, None, None))
            audit(c, user, "EXECUTION_AWAITING_CONFIRMATION", f"{command['name']} · {server['ip']}", "WAITING_CONFIRM", execution_id)
            return {"execution_id": execution_id, "state": "WAITING_CONFIRM", "requires_confirmation": True, "expires_in": 180, "operation": command["name"], "server": {"name": server["name"], "ip": server["ip"]}, "warning": "高危操作，请核对目标服务器。当前执行器仅模拟，不会连接 SSH 或执行系统命令。"}
        try:
            result = run_fixed_handler(
                body.command_code,
                server,
                params
            )
        except Exception:
            c.execute(
                "INSERT INTO executions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    request_id,
                    user["id"],
                    user["username"],
                    user["role"],
                    body.command_code,
                    server["id"],
                    json.dumps(params),
                    "FAILED",
                    utcnow(),
                    None,
                    None,
                    None
                )
            )

            audit(
                c,
                user,
                "EXECUTION_FAILED",
                "普通指令固定处理器执行异常",
                "FAILED",
                request_id
            )

            c.commit()

            raise HTTPException(
                500,
                "执行处理失败，已记录审计日志"
            )
        c.execute("INSERT INTO executions VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (request_id, user["id"], user["username"], user["role"], body.command_code, server["id"], json.dumps(params), "COMPLETED", utcnow(), None, None, json.dumps(result)))
        audit(c, user, "EXECUTION_SIMULATED", f"{command['name']} · {server['ip']}", "SUCCESS", request_id)
        return {"execution_id": request_id, "state": "COMPLETED", "requires_confirmation": False, "result": result}


@app.post("/api/executions/{execution_id}/confirm", tags=["Executions"])
def confirm(execution_id: str, body: ConfirmBody, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    with db_session() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM executions WHERE id=?", (execution_id,)).fetchone()
        if not row or row["user_id"] != user["id"]:
            raise HTTPException(404, "待确认请求不存在")
        if row["state"] != "WAITING_CONFIRM":
            raise HTTPException(409, "该请求已处理，不能重复确认")
        if not body.confirm:
            c.execute("UPDATE executions SET state='CANCELLED' WHERE id=? AND state='WAITING_CONFIRM'", (execution_id,))
            audit(c, user, "EXECUTION_CANCELLED", execution_id, "CANCELLED", execution_id)
            return {"execution_id": execution_id, "state": "CANCELLED", "message": "已取消，未执行操作"}
        if int(row["expires_at"] or 0) <= int(time.time()):
            c.execute("UPDATE executions SET state='EXPIRED' WHERE id=?", (execution_id,))
            audit(c, user, "EXECUTION_EXPIRED", execution_id, "DENIED", execution_id)
            c.commit()
            raise HTTPException(410, "确认已超时，请重新发起请求")
        command = COMMANDS.get(row["command_code"])
        enabled = c.execute("SELECT enabled FROM command_state WHERE code=?", (row["command_code"],)).fetchone()
        server = c.execute("SELECT * FROM servers WHERE id=? AND enabled=1", (row["server_id"],)).fetchone()
        if not command or not enabled or not enabled["enabled"] or user["role"] not in command["roles"] or not server or row["role"] != user["role"]:
            c.execute("UPDATE executions SET state='REJECTED' WHERE id=?", (execution_id,))
            audit(c, user, "EXECUTION_CONFIRM_REJECTED", "确认阶段复核失败", "DENIED", execution_id)
            c.commit()
            raise HTTPException(403, "二次确认复核失败，操作已拦截")
        try:
            stored_params = json.loads(row["params_json"])

            if not isinstance(stored_params, dict):
                raise ValueError("参数必须是 JSON 对象")

            if stored_params.get("server_ip") != server["ip"]:
                raise ValueError("服务器 IP 与执行记录不一致")

            client_params = {
                key: value
                for key, value in stored_params.items()
                if key != "server_ip"
            }

            confirm_body = PrepareBody(
                command_code=row["command_code"],
                server_ip=server["ip"],
                parameters=client_params
            )

            params = validate_params(command, confirm_body)

        except (ValueError, TypeError, HTTPException):
            c.execute(
                "UPDATE executions SET state='REJECTED' WHERE id=? AND state='WAITING_CONFIRM'",
                (execution_id,)
            )
            audit(
                c,
                user,
                "EXECUTION_CONFIRM_REJECTED",
                "确认阶段参数复核失败",
                "DENIED",
                execution_id
            )
            c.commit()
            raise HTTPException(403, "执行参数复核失败，操作已拦截")

        try:
            result = run_fixed_handler(
                row["command_code"],
                server,
                params
            )
        except Exception:
            c.execute(
                "UPDATE executions SET state='FAILED' "
                "WHERE id=? AND state='WAITING_CONFIRM'",
                (execution_id,)
            )
            audit(
                c,
                user,
                "EXECUTION_FAILED",
                "固定处理器执行异常",
                "FAILED",
                execution_id
            )
            c.commit()
            raise HTTPException(
                500,
                "执行处理失败，已记录审计日志"
            )

        c.execute(
            "UPDATE executions SET state='COMPLETED', confirmed_at=?, result_json=? "
            "WHERE id=? AND state='WAITING_CONFIRM'",
            (utcnow(), json.dumps(result), execution_id)
        )
        audit(
            c,
            user,
            "EXECUTION_CONFIRMED_SIMULATED",
            f"{command['name']} · {server['ip']}",
            "SUCCESS",
            execution_id
        )
        return {
            "execution_id": execution_id,
            "state": "COMPLETED",
            "result": result,
            "message": "二次确认通过；模拟执行完成，未连接真实主机"
        }

@app.get("/api/audit", tags=["Audit"])
def get_audit(limit: int = 100, user: dict[str, Any] = Depends(current_user)) -> list[dict[str, Any]]:
    if user["role"] != "ADMIN":
        raise HTTPException(403, "仅管理员可查看全局审计日志")

    if limit < 1 or limit > 500:
        raise HTTPException(422, "limit 必须在 1 到 500 之间")

    with db_session() as c:
        return [
            dict(x)
            for x in c.execute(
                """
                SELECT at, username, role, action, detail, status, request_id
                FROM audit_events
                ORDER BY chain_index DESC
                LIMIT ?
                """,
                (limit,)
            )
        ]

@app.get("/api/audit/verify", tags=["Audit"])
def audit_chain_status(
    user: dict[str, Any] = Depends(current_user)
) -> dict[str, Any]:
    if user["role"] != "ADMIN":
        raise HTTPException(403, "仅管理员可验证全局审计链")

    with db_session() as c:
        return verify_audit_anchor(c)


@app.get("/api/executions/{execution_id}", tags=["Executions"])
def execution_status(execution_id: str, user: dict[str, Any] = Depends(current_user)) -> dict[str, Any]:
    with db_session() as c:
        row = c.execute("SELECT id,user_id,username,role,command_code,state,created_at,confirmed_at,result_json FROM executions WHERE id=?", (execution_id,)).fetchone()
    if not row or (user["role"] != "ADMIN" and row["user_id"] != user["id"]):
        raise HTTPException(404, "执行记录不存在")
    out = dict(row)
    out.pop("user_id", None)
    out["result"] = json.loads(out.pop("result_json")) if out.get("result_json") else None
    return out
