from pathlib import Path

p = Path("app/main.py")
s = p.read_text(encoding="utf-8")

routes = {
    '@app.get("/healthz")': '@app.get("/healthz", tags=["System"])',
    '@app.post("/api/auth/login")': '@app.post("/api/auth/login", tags=["Authentication"])',
    '@app.get("/api/me")': '@app.get("/api/me", tags=["Users"])',
    '@app.get("/api/servers")': '@app.get("/api/servers", tags=["Servers"])',
    '@app.get("/api/commands")': '@app.get("/api/commands", tags=["Commands"])',
    '@app.post("/api/assistant/chat")': '@app.post("/api/assistant/chat", tags=["Assistant"])',
    '@app.post("/api/executions/prepare")': '@app.post("/api/executions/prepare", tags=["Executions"])',
    '@app.post("/api/executions/{execution_id}/confirm")': '@app.post("/api/executions/{execution_id}/confirm", tags=["Executions"])',
    '@app.get("/api/executions/{execution_id}")': '@app.get("/api/executions/{execution_id}", tags=["Executions"])',
    '@app.get("/api/audit")': '@app.get("/api/audit", tags=["Audit"])',
    '@app.get("/api/audit/verify")': '@app.get("/api/audit/verify", tags=["Audit"])',
}

missing = [old for old in routes if s.count(old) != 1]

if missing:
    print("检查失败，未修改文件：")
    print("\n".join(missing))
else:
    updated = s
    for old, new in routes.items():
        updated = updated.replace(old, new, 1)

    compile(updated, str(p), "exec")
    p.write_text(updated, encoding="utf-8")
    print("修改成功：11 个路由已添加 API 分组")