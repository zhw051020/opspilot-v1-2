import os
import sqlite3
import tempfile
import unittest
import time
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch


TMP = tempfile.TemporaryDirectory()
os.environ['OPSPILOT_DB'] = str(Path(TMP.name) / 'test.db')
os.environ['OPSPILOT_JWT_SECRET'] = 'test-secret-that-is-long-enough-for-unit-tests-123456'
from fastapi.testclient import TestClient
from app.main import app, DB_PATH
import app.main as main_module

class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def login(self, username):
        r = self.client.post('/api/auth/login', json={'username': username, 'password': 'demo123'})
        self.assertEqual(r.status_code, 200, r.text)
        return {'Authorization': 'Bearer ' + r.json()['access_token']}
    def test_production_startup_accepts_valid_audit_anchor(self):
        valid_secret = "0123456789abcdef" * 4

        with patch.object(main_module, "APP_ENV", "production"):
            with patch.object(main_module, "JWT_SECRET", valid_secret):
                with patch.object(main_module, "init_db"):
                    with patch.object(main_module, "validate_production_database"):
                        with patch.object(
                            main_module,
                            "verify_audit_anchor",
                            return_value={
                                "valid": True,
                                "checked": 44,
                                "anchor_chain_index": 44,
                                "error": None,
                            },
                        ) as verify:
                            main_module.startup()

        verify.assert_called_once()

    def test_production_startup_rejects_invalid_audit_anchor(self):
        valid_secret = "0123456789abcdef" * 4

        failure_cases = (
            "External audit anchor is missing",
            "External audit anchor hash mismatch",
        )

        for error_message in failure_cases:
            with self.subTest(error=error_message):
                with patch.object(main_module, "APP_ENV", "production"):
                    with patch.object(main_module, "JWT_SECRET", valid_secret):
                        with patch.object(main_module, "init_db"):
                            with patch.object(main_module, "validate_production_database"):
                                with patch.object(
                                    main_module,
                                    "verify_audit_anchor",
                                    return_value={
                                        "valid": False,
                                        "checked": 44,
                                        "anchor_chain_index": None,
                                        "error": error_message,
                                    },
                                ):
                                    with self.assertRaisesRegex(
                                        RuntimeError,
                                        "Production audit anchor validation failed",
                                    ):
                                        main_module.startup()

    def test_development_startup_does_not_require_audit_anchor(self):
        with patch.object(main_module, "APP_ENV", "development"):
            with patch.object(main_module, "JWT_SECRET", "development-test-secret-123456789"):
                with patch.object(main_module, "init_db"):
                    with patch.object(
                        main_module,
                        "validate_production_database",
                    ) as validate:
                        with patch.object(
                            main_module,
                            "verify_audit_anchor",
                        ) as verify:
                            main_module.startup()

        validate.assert_not_called()
        verify.assert_not_called()
    def test_user_can_read_but_cannot_reboot(self):
        h = self.login('user')
        r = self.client.post('/api/executions/prepare', headers=h, json={'command_code':'CMD_HEALTH_001','server_ip':'192.168.1.10','parameters':{}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()['state'], 'COMPLETED')
        denied = self.client.post('/api/executions/prepare', headers=h, json={'command_code':'CMD_HOST_REBOOT_001','server_ip':'192.168.1.10','parameters':{}})
        self.assertEqual(denied.status_code, 403)
        admin_h = self.login('admin')
        audit = self.client.get('/api/audit', headers=admin_h)
        self.assertEqual(audit.status_code, 200)
        self.assertTrue(any(x['action'] == 'EXECUTION_DENIED' for x in audit.json()))

    def test_engineer_reboot_requires_one_time_confirmation(self):
        h = self.login('engineer')
        r = self.client.post('/api/executions/prepare', headers=h, json={'command_code':'CMD_HOST_REBOOT_001','server_ip':'192.168.1.10','parameters':{}})
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data['state'], 'WAITING_CONFIRM')
        done = self.client.post(f"/api/executions/{data['execution_id']}/confirm", headers=h, json={'confirm':True})
        self.assertEqual(done.status_code, 200, done.text)
        self.assertEqual(done.json()['state'], 'COMPLETED')
        replay = self.client.post(f"/api/executions/{data['execution_id']}/confirm", headers=h, json={'confirm':True})
        self.assertEqual(replay.status_code, 409)

    def test_confirmation_is_bound_to_requesting_user(self):
        h1 = self.login('engineer')
        h2 = self.login('admin')
        r = self.client.post('/api/executions/prepare', headers=h1, json={'command_code':'CMD_HOST_REBOOT_001','server_ip':'192.168.1.10','parameters':{}})
        eid = r.json()['execution_id']
        other = self.client.post(f'/api/executions/{eid}/confirm', headers=h2, json={'confirm':True})
        self.assertEqual(other.status_code, 404)

    def test_unknown_command_rejected(self):
        h = self.login('admin')
        r = self.client.post('/api/executions/prepare', headers=h, json={'command_code':'SHELL_ANYTHING','server_ip':'192.168.1.10','parameters':{}})
        self.assertEqual(r.status_code, 404)


    def test_unknown_server_rejected(self):
        h = self.login('admin')
        r = self.client.post('/api/executions/prepare', headers=h, json={
            'command_code': 'CMD_HEALTH_001',
            'server_ip': '203.0.113.99',
            'parameters': {}
        })
        self.assertEqual(r.status_code, 404)
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT action, status FROM audit_events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            self.assertEqual(row, ("EXECUTION_REJECTED", "DENIED"))
        finally:
            conn.close()

    def test_undefined_parameter_rejected(self):
        h = self.login('admin')
        r = self.client.post('/api/executions/prepare', headers=h, json={
            'command_code': 'CMD_HEALTH_001',
            'server_ip': '192.168.1.10',
            'parameters': {'shell_command': 'whoami'}
        })
        self.assertEqual(r.status_code, 400)
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT action, status FROM audit_events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            self.assertEqual(row, ("EXECUTION_REJECTED", "DENIED"))
        finally:
            conn.close()

    def test_invalid_service_name_rejected(self):
        h = self.login('admin')
        r = self.client.post('/api/executions/prepare', headers=h, json={
            'command_code': 'CMD_SVC_001',
            'server_ip': '192.168.1.10',
            'parameters': {'service_name': 'bad service name!'}
        })
        self.assertEqual(r.status_code, 422)
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT action, status FROM audit_events ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            self.assertEqual(row, ("EXECUTION_REJECTED", "DENIED"))
        finally:
            conn.close()

    def test_disabled_command_rejected_at_confirmation(self):
        h = self.login('engineer')

        # 第一步：工程师申请重启，生成待确认任务
        r = self.client.post(
            '/api/executions/prepare',
            headers=h,
            json={
                'command_code': 'CMD_HOST_REBOOT_001',
                'server_ip': '192.168.1.10',
                'parameters': {}
            }
        )
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()['state'], 'WAITING_CONFIRM')
        eid = r.json()['execution_id']

        # 第二步：模拟管理员禁用重启白名单
        conn = sqlite3.connect(DB_PATH)
        try:
            cur = conn.execute(
                "UPDATE command_state SET enabled=0 WHERE code=?",
                ('CMD_HOST_REBOOT_001',)
            )
            conn.commit()
            self.assertEqual(cur.rowcount, 1)
        finally:
            conn.close()

        # 第三步：工程师尝试确认，必须被拦截
        try:
            confirm = self.client.post(
                f'/api/executions/{eid}/confirm',
                headers=h,
                json={'confirm': True}
            )
            self.assertEqual(confirm.status_code, 403, confirm.text)
            self.assertIn('二次确认复核失败', confirm.text)

            # 第四步：检查任务状态必须为 REJECTED
            conn = sqlite3.connect(DB_PATH)
            try:
                row = conn.execute(
                    "SELECT state FROM executions WHERE id=?",
                    (eid,)
                ).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row[0], 'REJECTED')
            finally:
                conn.close()
        finally:
            # 恢复白名单，避免影响其他测试
            conn = sqlite3.connect(DB_PATH)
            try:
                conn.execute(
                    "UPDATE command_state SET enabled=1 WHERE code=?",
                    ('CMD_HOST_REBOOT_001',)
                )
                conn.commit()
            finally:
                conn.close()
    def test_tampered_confirmation_parameters_rejected(self):
    
        from unittest.mock import patch

        h = self.login('engineer')

        # 创建待确认的重启申请
        r = self.client.post(
            '/api/executions/prepare',
            headers=h,
            json={
                'command_code': 'CMD_HOST_REBOOT_001',
                'server_ip': '192.168.1.10',
                'parameters': {}
            }
        )
        self.assertEqual(r.status_code, 200, r.text)
        eid = r.json()['execution_id']

        # 模拟数据库中的执行参数被篡改
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute(
                "UPDATE executions SET params_json=? WHERE id=?",
                (
                    '{"server_ip":"192.168.1.10","shell_command":"shutdown -h now"}',
                    eid
                )
            )
            conn.commit()
        finally:
            conn.close()
    

        # 确认时必须拦截，不能调用固定处理器
        with patch('app.main.run_fixed_handler') as handler:
            confirm = self.client.post(
                f'/api/executions/{eid}/confirm',
                headers=h,
                json={'confirm': True}
            )

            self.assertEqual(confirm.status_code, 403, confirm.text)
            self.assertIn('参数复核失败', confirm.text)
            handler.assert_not_called()

        # 检查执行状态必须为 REJECTED
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT state FROM executions WHERE id=?",
                (eid,)
            ).fetchone()

            self.assertIsNotNone(row)
            self.assertEqual(row[0], 'REJECTED')
        finally:
            conn.close()
    def test_fixed_handler_rejects_unknown_command(self):
        import app.main as main

        with self.assertRaises(main.HTTPException) as ctx:
            main.run_fixed_handler(
                "UNKNOWN_COMMAND",
                None,
                {}
            )

        self.assertEqual(ctx.exception.status_code, 404)

    def test_concurrent_confirmation_only_executes_once(self):
        h = self.login('engineer')

        # 创建一条待确认重启申请
        r = self.client.post(
            '/api/executions/prepare',
            headers=h,
            json={
                'command_code': 'CMD_HOST_REBOOT_001',
                'server_ip': '192.168.1.10',
                'parameters': {}
            }
        )
        self.assertEqual(r.status_code, 200, r.text)
        eid = r.json()['execution_id']
        self.assertEqual(r.json()['state'], 'WAITING_CONFIRM')

        # 两个线程同时确认同一条申请
        def send_confirm():
            return self.client.post(
                f'/api/executions/{eid}/confirm',
                headers=h,
                json={'confirm': True}
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(send_confirm) for _ in range(2)]
            results = [f.result() for f in futures]

        statuses = sorted(r.status_code for r in results)
        self.assertEqual(statuses, [200, 409], [r.text for r in results])

        # 检查数据库最终状态
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT state FROM executions WHERE id=?",
                (eid,)
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], 'COMPLETED')
        finally:
            conn.close()

        # 检查成功执行审计只有一条
        admin_h = self.login('admin')
        audit = self.client.get('/api/audit?limit=500', headers=admin_h)
        self.assertEqual(audit.status_code, 200, audit.text)

        confirmed = [
            x for x in audit.json()
            if x.get('action') == 'EXECUTION_CONFIRMED_SIMULATED'
            and x.get('request_id') == eid
        ]
        self.assertEqual(len(confirmed), 1)

    def test_login_rate_limit_blocks_after_ten_failures(self):
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute("DELETE FROM login_attempts WHERE ip=?", ("testclient",))
            conn.commit()
        finally:
            conn.close()

        # 记录测试开始前的审计链编号
        audit_conn = sqlite3.connect(DB_PATH)
        try:
            before_chain = audit_conn.execute(
                "SELECT COALESCE(MAX(chain_index), 0) FROM audit_events"
            ).fetchone()[0]
        finally:
            audit_conn.close()

        try:
            statuses = []

            for _ in range(10):
                r = self.client.post(
                    "/api/auth/login",
                    json={
                        "username": "admin",
                        "password": "wrong-password"
                    }
                )
                statuses.append(r.status_code)

            self.assertEqual(statuses[:9], [401] * 9)
            self.assertEqual(statuses[9], 429)

            # 检查 SQLite 中的封锁记录
            conn = sqlite3.connect(DB_PATH)
            try:
                row = conn.execute(
                    "SELECT failures, blocked_until FROM login_attempts WHERE ip=?",
                    ("testclient",)
                ).fetchone()

                self.assertIsNotNone(row)
                self.assertEqual(row[0], 10)
                self.assertGreater(row[1], int(time.time()))
            finally:
                conn.close()

            # 封锁期间，即使输入正确密码也不能登录
            blocked = self.client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "demo123"}
            )
            self.assertEqual(blocked.status_code, 429)
            # 验证登录审计事件
            audit_conn = sqlite3.connect(DB_PATH)
            try:
                events = audit_conn.execute(
                    """
                    SELECT action, status, detail
                    FROM audit_events
                    WHERE chain_index > ?
                    ORDER BY chain_index
                    """,
                    (before_chain,)
                ).fetchall()

                actions = [row[0] for row in events]

                self.assertEqual(actions.count("LOGIN_FAILED"), 10)
                self.assertEqual(actions.count("LOGIN_RATE_LIMITED"), 2)

                self.assertTrue(
                    all(row[1] == "DENIED" for row in events)
                )

                # 审计详情不能泄露密码
                for row in events:
                    self.assertNotIn("wrong-password", row[2])
                    self.assertNotIn("demo123", row[2])

            finally:
                audit_conn.close()

        finally:
            # 清理测试 IP，避免影响其他测试
            conn = sqlite3.connect(DB_PATH)
            try:
                conn.execute(
                    "DELETE FROM login_attempts WHERE ip=?",
                    ("testclient",)
                )
                conn.commit()
            finally:
                conn.close()
    def test_successful_login_is_audited(self):
        # 获取登录前的审计链编号
        conn = sqlite3.connect(DB_PATH)
        try:
            before_chain = conn.execute(
                "SELECT COALESCE(MAX(chain_index), 0) FROM audit_events"
            ).fetchone()[0]
        finally:
            conn.close()

        # 执行一次成功登录
        response = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "demo123"}
        )

        self.assertEqual(response.status_code, 200, response.text)
        token = response.json()["access_token"]

        # 检查新增的登录审计事件
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT username, role, action, detail, status
                FROM audit_events
                WHERE chain_index > ? AND action = 'LOGIN'
                ORDER BY chain_index
                """,
                (before_chain,)
            ).fetchall()

            self.assertEqual(len(rows), 1)

            event = rows[0]
            self.assertEqual(event["username"], "admin")
            self.assertEqual(event["role"], "ADMIN")
            self.assertEqual(event["action"], "LOGIN")
            self.assertEqual(event["status"], "SUCCESS")
            self.assertIn("testclient", event["detail"])

            # 不允许在审计详情中泄露密码或 Token
            self.assertNotIn("demo123", event["detail"])
            self.assertNotIn(token, event["detail"])

            # 验证新增事件后的完整哈希链
            result = main_module.verify_audit_chain(conn)
            self.assertTrue(result["valid"], result)
            self.assertIsNone(result["error"])

        finally:
            conn.close()
    def test_jwt_security_validation(self):
        import app.main as main

        # 1. 正常 Token 必须能够解码
        auth = self.login("admin")
        token = auth["Authorization"][7:]
        claims = main.decode_token(token)

        self.assertEqual(claims["username"], "admin")
        self.assertEqual(claims["role"], "ADMIN")

        # 构造测试用签名 Token
        def make_token(header=None, payload=None, bad_signature=False):
            header = header or {"alg": "HS256", "typ": "JWT"}
            payload = payload or {
                "sub": "test-user",
                "username": "tester",
                "role": "ADMIN",
                "exp": int(time.time()) + 60
            }

            head = main.b64(
                main.json.dumps(header, separators=(",", ":")).encode()
            )
            body = main.b64(
                main.json.dumps(payload, separators=(",", ":")).encode()
            )

            signing = f"{head}.{body}".encode("ascii")

            signature = main.b64(
                main.hmac.new(
                    main.JWT_SECRET.encode(),
                    signing,
                    main.hashlib.sha256
                ).digest()
            )

            if bad_signature:
                signature = "A" * 43

            return f"{head}.{body}.{signature}"

        # 2. 错误算法
        invalid_tokens = [
            make_token(header={"alg": "none", "typ": "JWT"}),

            # 3. 错误 Token 类型
            make_token(header={"alg": "HS256", "typ": "OTHER"}),

            # 4. 错误签名
            make_token(bad_signature=True),

            # 5. 缺失 username
            make_token(payload={
                "sub": "test-user",
                "role": "ADMIN",
                "exp": int(time.time()) + 60
            }),

            # 6. 已经过期
            make_token(payload={
                "sub": "test-user",
                "username": "tester",
                "role": "ADMIN",
                "exp": int(time.time()) - 1
            })
        ]

        for invalid_token in invalid_tokens:
            with self.subTest(token=invalid_token[:20]):
                with self.assertRaises(main.HTTPException) as ctx:
                    main.decode_token(invalid_token)

                self.assertEqual(ctx.exception.status_code, 401)
    def test_token_username_mismatch_rejected(self):
        import app.main as main

        auth = self.login("admin")
        token = auth["Authorization"][7:]

        claims = main.decode_token(token)
        claims["username"] = "different-user"

        header = main.b64(
            main.json.dumps(
                {"alg": "HS256", "typ": "JWT"},
                separators=(",", ":")
            ).encode()
        )
        body = main.b64(
            main.json.dumps(claims, separators=(",", ":")).encode()
        )

        signing = f"{header}.{body}".encode("ascii")
        signature = main.b64(
            main.hmac.new(
                main.JWT_SECRET.encode(),
                signing,
                main.hashlib.sha256
            ).digest()
        )

        forged_token = f"{header}.{body}.{signature}"

        response = self.client.get(
            "/api/me",
            headers={"Authorization": "Bearer " + forged_token}
        )

        self.assertEqual(response.status_code, 401)
    def test_execution_record_visibility_is_role_scoped(self):
        admin_headers = self.login("admin")
        engineer_headers = self.login("engineer")

        # 管理员创建一条待确认执行记录
        response = self.client.post(
            "/api/executions/prepare",
            headers=admin_headers,
            json={
                "command_code": "CMD_HOST_REBOOT_001",
                "server_ip": "192.168.1.10",
                "parameters": {}
            }
        )
        self.assertEqual(response.status_code, 200, response.text)
        execution_id = response.json()["execution_id"]

        # 工程师不能读取管理员的执行记录
        response = self.client.get(
            f"/api/executions/{execution_id}",
            headers=engineer_headers
        )
        self.assertEqual(response.status_code, 404, response.text)

        # 管理员可以读取该执行记录
        response = self.client.get(
            f"/api/executions/{execution_id}",
            headers=admin_headers
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn("user_id", response.json())
    def test_audit_anchor_api_is_admin_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    # 初始化独立测试锚点
                    with main_module.db_session() as c:
                        main_module.initialize_audit_anchor(c)

                    # 管理员可以验证外部锚点
                    admin_headers = self.login("admin")
                    response = self.client.get(
                        "/api/audit/verify",
                        headers=admin_headers,
                    )

                    self.assertEqual(response.status_code, 200, response.text)

                    data = response.json()
                    self.assertTrue(data["valid"], data)
                    self.assertIn("checked", data)
                    self.assertIn("anchor_chain_index", data)
                    self.assertIsNone(data["error"])

                    # 非管理员不能验证全局审计链
                    for username in ("engineer", "user", "leader"):
                        headers = self.login(username)
                        response = self.client.get(
                            "/api/audit/verify",
                            headers=headers,
                        )
                        self.assertEqual(
                            response.status_code,
                            403,
                            f"{username}: {response.text}",
                        )
    def test_global_audit_is_admin_only(self):
        admin_headers = self.login("admin")

        # 非管理员不能查看全局审计日志
        for username in ("engineer", "user", "leader"):
            headers = self.login(username)
            response = self.client.get(
                "/api/audit?limit=10",
                headers=headers
            )
            self.assertEqual(
                response.status_code,
                403,
                f"{username}: {response.text}"
            )

        # 管理员可以查看全局审计日志
        response = self.client.get(
            "/api/audit?limit=10",
            headers=admin_headers
        )
        self.assertEqual(response.status_code, 200, response.text)

        # 分页边界
        for limit in (1, 500):
            response = self.client.get(
                f"/api/audit?limit={limit}",
                headers=admin_headers
            )
            self.assertEqual(
                response.status_code,
                200,
                f"limit={limit}: {response.text}"
            )

        for limit in (0, 501):
            response = self.client.get(
                f"/api/audit?limit={limit}",
                headers=admin_headers
            )
            self.assertEqual(
                response.status_code,
                422,
                f"limit={limit}: {response.text}"
            )

        # 不向 API 响应暴露内部哈希链字段
        if response.status_code == 422:
            response = self.client.get(
                "/api/audit?limit=10",
                headers=admin_headers
            )

        self.assertEqual(response.status_code, 200, response.text)

        for item in response.json():
            for field in ("user_id", "chain_index", "prev_hash", "event_hash"):
                self.assertNotIn(field, item)
    def test_execution_failure_is_audited(self):
        headers = self.login("engineer")

        # 创建待确认任务
        response = self.client.post(
            "/api/executions/prepare",
            headers=headers,
            json={
                "command_code": "CMD_HOST_REBOOT_001",
                "server_ip": "192.168.1.10",
                "parameters": {}
            }
        )

        self.assertEqual(response.status_code, 200, response.text)
        execution_id = response.json()["execution_id"]

        # 模拟固定处理器发生异常
        with patch.object(
            main_module,
            "run_fixed_handler",
            side_effect=RuntimeError("simulated handler failure")
        ):
            response = self.client.post(
                f"/api/executions/{execution_id}/confirm",
                headers=headers,
                json={"confirm": True}
            )

        # API 应返回 HTTP 500
        self.assertEqual(response.status_code, 500, response.text)

        # 数据库执行状态应为 FAILED
        conn = sqlite3.connect(DB_PATH)
        try:
            execution = conn.execute(
                "SELECT state FROM executions WHERE id=?",
                (execution_id,)
            ).fetchone()

            self.assertIsNotNone(execution)
            self.assertEqual(execution[0], "FAILED")

            # 审计日志应存在 EXECUTION_FAILED
            audit_row = conn.execute(
                "SELECT action, status FROM audit_events "
                "WHERE request_id=? AND action='EXECUTION_FAILED' "
                "ORDER BY rowid DESC LIMIT 1",
                (execution_id,)
            ).fetchone()
            self.assertIsNotNone(audit_row)
            self.assertEqual(audit_row[0], "EXECUTION_FAILED")
            self.assertEqual(audit_row[1], "FAILED")
        finally:
            conn.close()

        # 失败任务不能再次确认
        replay = self.client.post(
            f"/api/executions/{execution_id}/confirm",
            headers=headers,
            json={"confirm": True}
        )

        self.assertEqual(replay.status_code, 409)
    def test_normal_command_failure_is_audited(self):
        headers = self.login("engineer")

        # 模拟普通指令处理器异常
        with patch.object(
            main_module,
            "run_fixed_handler",
            side_effect=RuntimeError("simulated normal command failure")
        ):
            response = self.client.post(
                "/api/executions/prepare",
                headers=headers,
                json={
                    "command_code": "CMD_CPU_001",
                    "server_ip": "192.168.1.10",
                    "parameters": {}
                }
            )

        # 应返回 HTTP 500
        self.assertEqual(response.status_code, 500, response.text)

        # 获取失败审计记录对应的 request_id
        conn = sqlite3.connect(DB_PATH)
        try:
            audit_row = conn.execute(
                "SELECT request_id, action, status FROM audit_events "
                "WHERE action='EXECUTION_FAILED' "
                "ORDER BY rowid DESC LIMIT 1"
            ).fetchone()

            self.assertIsNotNone(audit_row)

            request_id = audit_row[0]
            self.assertEqual(audit_row[1], "EXECUTION_FAILED")
            self.assertEqual(audit_row[2], "FAILED")

            # 检查执行记录
            execution = conn.execute(
                "SELECT state FROM executions WHERE id=?",
                (request_id,)
            ).fetchone()

            self.assertIsNotNone(execution)
            self.assertEqual(execution[0], "FAILED")
        finally:
            conn.close()
    def test_audit_anchor_allows_new_events_after_anchor(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        anchor = main_module.initialize_audit_anchor(c)

                    conn = main_module.connect()
                    try:
                        main_module.audit(
                            conn,
                            {"username": "engineer", "role": "ENGINEER"},
                            "ANCHOR_APPEND_TEST",
                            "new event after anchor",
                            "SUCCESS",
                        )

                        result = main_module.verify_audit_anchor(conn)

                        self.assertTrue(result["valid"], result)
                        self.assertEqual(
                            result["anchor_chain_index"],
                            anchor["chain_index"],
                        )
                        self.assertGreater(
                            result["checked"],
                            anchor["chain_index"],
                        )
                    finally:
                        conn.close()
    def test_audit_anchor_detects_database_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        # 先写入事件，再创建锚点，确保锚点序号大于 0。
                        main_module.audit(
                            c,
                            {"username": "engineer", "role": "ENGINEER"},
                            "ANCHOR_ROLLBACK_TEST",
                            "event before rollback",
                            "SUCCESS",
                        )

                        anchor = main_module.initialize_audit_anchor(c)

                        self.assertGreater(anchor["chain_index"], 0)

                        result = main_module.verify_audit_anchor(c)
                        self.assertTrue(result["valid"], result)

                    # 模拟数据库回退：删除锚点对应的最后一条记录。
                    conn = main_module.connect()
                    try:
                        conn.execute(
                            "DROP TRIGGER IF EXISTS audit_events_no_delete"
                        )
                        conn.execute(
                            "DELETE FROM audit_events WHERE chain_index = ?",
                            (anchor["chain_index"],),
                        )
                    finally:
                        conn.execute(
                            """
                            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                            BEFORE DELETE ON audit_events
                            BEGIN
                                SELECT RAISE(ABORT, 'Audit records are immutable');
                            END;
                            """
                        )
                        conn.close()
                    with main_module.db_session() as c:
                        result = main_module.verify_audit_anchor(c)

                    self.assertFalse(result["valid"])
                    self.assertIn("behind", result["error"])
    def test_audit_anchor_detects_hash_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        main_module.audit(
                            c,
                            {"username": "engineer", "role": "ENGINEER"},
                            "ANCHOR_HASH_TEST",
                            "anchor hash test",
                            "SUCCESS",
                        )
                        main_module.initialize_audit_anchor(c)

                    # 篡改外部锚点中的哈希值。
                    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
                    anchor["event_hash"] = "f" * 64
                    anchor_path.write_text(
                        json.dumps(anchor, ensure_ascii=False),
                        encoding="utf-8",
                    )

                    with main_module.db_session() as c:
                        result = main_module.verify_audit_anchor(c)

                    self.assertFalse(result["valid"])
                    self.assertIn("mismatch", result["error"])
    def test_audit_anchor_verification_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        created = main_module.initialize_audit_anchor(c)
                        result = main_module.verify_audit_anchor(c)

                    self.assertTrue(result["valid"], result)
                    self.assertEqual(
                        result["anchor_chain_index"],
                        created["chain_index"],
                    )
                    self.assertIsNone(result["error"])
    def test_audit_anchor_initialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        anchor = main_module.initialize_audit_anchor(c)

                    self.assertTrue(anchor_path.exists())

                    saved = __import__("json").loads(
                        anchor_path.read_text(encoding="utf-8")
                    )

                    self.assertEqual(saved, anchor)
                    self.assertEqual(anchor["version"], 1)
                    self.assertEqual(anchor["algorithm"], "sha256")
                    self.assertGreaterEqual(anchor["chain_index"], 0)
                    self.assertEqual(len(anchor["event_hash"]), 64)

    def test_audit_anchor_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with main_module.db_session() as c:
                        main_module.initialize_audit_anchor(c)

                    original = anchor_path.read_bytes()

                    with main_module.db_session() as c:
                        with self.assertRaises(RuntimeError):
                            main_module.initialize_audit_anchor(c)

                    self.assertEqual(anchor_path.read_bytes(), original)

    def test_audit_anchor_rejects_invalid_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            anchor_dir = Path(tmp)
            anchor_path = anchor_dir / "audit_anchor.json"

            with patch.object(main_module, "AUDIT_ANCHOR_DIR", anchor_dir):
                with patch.object(main_module, "AUDIT_ANCHOR_PATH", anchor_path):
                    with patch.object(
                        main_module,
                        "verify_audit_chain",
                        return_value={
                            "valid": False,
                            "checked": 3,
                            "error": "test tampering",
                        },
                    ):
                        with main_module.db_session() as c:
                            with self.assertRaises(RuntimeError):
                                main_module.initialize_audit_anchor(c)

                    self.assertFalse(anchor_path.exists())
    def test_audit_detail_redaction(self):
        from app.main import sanitize_audit_detail

        raw = (
            "Bearer abc.def.ghi "
            "password=demo123 "
            "api_key:secret123 "
            "正常业务审计信息"
        )

        result = sanitize_audit_detail(raw)

        self.assertNotIn("abc.def.ghi", result)
        self.assertNotIn("demo123", result)
        self.assertNotIn("secret123", result)
        self.assertIn("Bearer [REDACTED]", result)
        self.assertIn("正常业务审计信息", result)
        self.assertEqual(sanitize_audit_detail("A" * 1200), "A" * 1000)

        with self.assertRaises(TypeError):
            sanitize_audit_detail(None)
    def test_audit_hash_chain_valid(self):
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            main_module.audit(
                conn,
                {"username": "test_admin", "role": "ADMIN"},
                "TEST_AUDIT",
                "正常哈希链测试",
                "SUCCESS",
            )

            result = main_module.verify_audit_chain(conn)

            self.assertTrue(result["valid"], result)
            self.assertGreaterEqual(result["checked"], 1)
            self.assertIsNone(result["error"])
        finally:
            conn.close()


    def test_concurrent_audit_writes_keep_chain_valid(self):
        with main_module.db_session() as c:
            before = c.execute(
                "SELECT COALESCE(MAX(chain_index), 0) FROM audit_events"
            ).fetchone()[0]

        def write_one(index):
            conn = main_module.connect()
            try:
                main_module.audit(
                    conn,
                    {"username": f"worker-{index}", "role": "ENGINEER"},
                    "CONCURRENT_TEST",
                    f"concurrent-event-{index}",
                    "SUCCESS",
                )
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(write_one, range(32)))

        with main_module.db_session() as c:
            rows = c.execute(
                """
                SELECT chain_index, prev_hash, event_hash
                FROM audit_events
                WHERE chain_index > ?
                ORDER BY chain_index
                """,
                (before,),
            ).fetchall()

            self.assertEqual(len(rows), 32)
            self.assertEqual(
                [row["chain_index"] for row in rows],
                list(range(before + 1, before + 33)),
            )

            result = main_module.verify_audit_chain(c)
            self.assertTrue(result["valid"], result)

    def test_audit_rolls_back_with_business_transaction(self):
        marker = f"rollback-probe-{time.time_ns()}"

        with self.assertRaises(RuntimeError):
            with main_module.db_session() as c:
                c.execute("BEGIN IMMEDIATE")

                main_module.audit(
                    c,
                    {"username": "engineer", "role": "ENGINEER"},
                    "ROLLBACK_TEST",
                    marker,
                    "SUCCESS",
                )

                raise RuntimeError("force rollback")

        with main_module.db_session() as c:
            row = c.execute(
                "SELECT COUNT(*) FROM audit_events WHERE detail = ?",
                (marker,),
            ).fetchone()

            self.assertEqual(row[0], 0)

            result = main_module.verify_audit_chain(c)
            self.assertTrue(result["valid"], result)
    def test_audit_hash_chain_detects_tampering(self):
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            main_module.audit(
                conn,
                {"username": "test_admin", "role": "ADMIN"},
                "TEST_TAMPER",
                "篡改检测测试",
                "SUCCESS",
            )

            row = conn.execute(
                "SELECT id FROM audit_events ORDER BY chain_index DESC LIMIT 1"
            ).fetchone()

            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DROP TRIGGER audit_events_no_update")
            conn.execute(
                "UPDATE audit_events SET detail=? WHERE id=?",
                ("内容已被篡改", row["id"]),
            )

            result = main_module.verify_audit_chain(conn)

            self.assertFalse(result["valid"], result)
            self.assertEqual(result["error"], "审计事件哈希不匹配")
        finally:
            if conn.in_transaction:
                conn.rollback()
            conn.close()

    def test_audit_hash_chain_detects_sequence_gap(self):
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            main_module.audit(
                conn,
                {"username": "test_admin", "role": "ADMIN"},
                "TEST_GAP",
                "编号连续性测试",
                "SUCCESS",
            )

            row = conn.execute(
                "SELECT chain_index FROM audit_events ORDER BY chain_index LIMIT 1"
            ).fetchone()

            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DROP TRIGGER audit_events_no_update")
            conn.execute(
                "UPDATE audit_events SET chain_index=? WHERE chain_index=?",
                (row["chain_index"] + 1000, row["chain_index"]),
            )

            result = main_module.verify_audit_chain(conn)

            self.assertFalse(result["valid"], result)
            self.assertEqual(result["error"], "审计链编号不连续")
        finally:
            if conn.in_transaction:
                conn.rollback()
            conn.close()

    def test_audit_records_are_immutable(self):
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            main_module.audit(
                conn,
                {"username": "test_admin", "role": "ADMIN"},
                "TEST_IMMUTABLE",
                "不可修改测试",
                "SUCCESS",
            )

            row = conn.execute(
                "SELECT id FROM audit_events ORDER BY chain_index DESC LIMIT 1"
            ).fetchone()

            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE audit_events SET detail=? WHERE id=?",
                    ("不允许修改", row[0]),
                )

            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "DELETE FROM audit_events WHERE id=?",
                    (row[0],),
                )
        finally:
            conn.close()
