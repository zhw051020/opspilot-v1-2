
import sqlite3
import json
import hashlib
import hmac

from app.main import verify_audit_chain

DB_PATH = "opspilot.db"

c = sqlite3.connect(DB_PATH)
c.row_factory = sqlite3.Row

try:
    c.execute("BEGIN IMMEDIATE")

    rows = c.execute(
        """
        SELECT rowid, *
        FROM audit_events
        WHERE chain_index IS NULL
           OR prev_hash IS NULL
           OR event_hash IS NULL
        """
    ).fetchall()

    last = c.execute(
        """
        SELECT chain_index, event_hash
        FROM audit_events
        ORDER BY chain_index DESC
        LIMIT 1
        """
    ).fetchone()

    assert len(rows) == 1, "未迁移记录数量异常"
    assert rows[0]["rowid"] == 42, "未迁移记录位置异常"
    assert last["chain_index"] == 41, "前置编号异常"
    assert len(last["event_hash"]) == 64, "前置哈希异常"

    r = rows[0]

    event = {
        "chain_index": 42,
        "id": r["id"],
        "at": r["at"],
        "username": r["username"],
        "role": r["role"],
        "action": r["action"],
        "detail": r["detail"],
        "status": r["status"],
        "request_id": r["request_id"],
        "prev_hash": last["event_hash"],
    }

    canonical = json.dumps(
        event,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    event_hash = hashlib.sha256(canonical).hexdigest()

    c.execute("DROP TRIGGER audit_events_no_update")
    c.execute("DROP TRIGGER audit_events_no_delete")

    c.execute(
        """
        UPDATE audit_events
        SET chain_index = ?,
            prev_hash = ?,
            event_hash = ?
        WHERE id = ?
        """,
        (42, last["event_hash"], event_hash, r["id"]),
    )

    c.execute(
        """
        CREATE TRIGGER audit_events_no_update
        BEFORE UPDATE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Audit records are immutable');
        END
        """
    )

    c.execute(
        """
        CREATE TRIGGER audit_events_no_delete
        BEFORE DELETE ON audit_events
        BEGIN
            SELECT RAISE(ABORT, 'Audit records are immutable');
        END
        """
    )

    result = verify_audit_chain(c)

    assert result["valid"], result
    assert result["checked"] == 42, result

    c.commit()

    print("修复成功")
    print("哈希链验证:", result)

    trigger_count = c.execute(
        """
        SELECT COUNT(*)
        FROM sqlite_master
        WHERE type = 'trigger'
          AND tbl_name = 'audit_events'
        """
    ).fetchone()[0]

    print("保护触发器数量:", trigger_count)

    assert trigger_count == 2

except Exception:
    if c.in_transaction:
        c.rollback()
    raise

finally:
    c.close()
