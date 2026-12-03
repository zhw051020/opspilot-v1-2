#!/usr/bin/env python3
# OpsPilot V1.2 - safe Render preparation
# This script does NOT modify application source code or database files.
from pathlib import Path
from datetime import datetime
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parent
APP_MAIN = ROOT / "app" / "main.py"
REQ = ROOT / "requirements.txt"
FRONTEND_CANDIDATES = [
    ROOT / "OpsPilot_V1_2.html",
    Path.home() / "Downloads" / "OpsPilot_V1_2.html",
]
DB_PAT = re.compile(
    r"sqlite|sqlite3|DATABASE_URL|create_engine|\.db|\.sqlite|audit",
    re.IGNORECASE,
)
FRONT_PAT = re.compile(
    r"StaticFiles|FileResponse|HTMLResponse|OpsPilot_V1_2\.html|app\\.mount",
    re.IGNORECASE,
)

def read_text(path):
    try:
        return path.read_text(encoding="utf-8")
    except Exception as exc:
        return f"[读取失败: {exc}]"

def backup_if_exists(path, backup_dir):
    if path.exists():
        backup_dir.mkdir(parents=True, exist_ok=True)
        target = backup_dir / path.name
        shutil.copy2(path, target)
        print(f"已备份: {path.name} -> {target}")

print("=" * 68)
print("OpsPilot V1.2 - Render 免费部署安全准备")
print("项目目录:", ROOT)
print("=" * 68)

if not APP_MAIN.is_file() or not REQ.is_file():
    print("未生成部署配置：当前目录必须同时包含 app\\main.py 和 requirements.txt。")
    print("请把本脚本放在项目根目录再运行。")
    sys.exit(2)

main_text = read_text(APP_MAIN)
req_text = read_text(REQ)
db_lines = [(i, line.strip()) for i, line in enumerate(main_text.splitlines(), 1) if DB_PAT.search(line)]
frontend_lines = [(i, line.strip()) for i, line in enumerate(main_text.splitlines(), 1) if FRONT_PAT.search(line)]
frontend_found = next((p for p in FRONTEND_CANDIDATES if p.is_file()), None)

print("\n[检查结果]")
print("app/main.py: 存在")
print("requirements.txt: 存在")
print("前端 HTML:", str(frontend_found) if frontend_found else "未在项目根目录或 Downloads 中找到")
print("main.py 中前端托管线索:", "发现" if frontend_lines else "未发现")
print("main.py 中数据库线索:", "发现" if db_lines else "未发现（数据库配置可能在其他模块）")

if frontend_lines:
    print("\n前端托管相关代码（最多 12 行）:")
    for i, line in frontend_lines[:12]:
        print(f"  L{i}: {line[:220]}")

if db_lines:
    print("\n数据库相关代码（最多 18 行）:")
    for i, line in db_lines[:18]:
        print(f"  L{i}: {line[:220]}")

# Back up only files this script may change.
stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup_dir = ROOT.parent / f"{ROOT.name}_render_prep_backup_{stamp}"
render_yaml = ROOT / "render.yaml"
gitignore = ROOT / ".gitignore"
backup_if_exists(render_yaml, backup_dir)
backup_if_exists(gitignore, backup_dir)

manifest = """services:
  - type: web
    name: opspilot-v1-2
    runtime: python
    plan: free
    buildCommand: pip install -r requirements.txt
    startCommand: uvicorn app.main:app --host 0.0.0.0 --port $PORT
    healthCheckPath: /healthz
    envVars:
      - key: OPSPILOT_JWT_SECRET
        sync: false
      - key: DEEPSEEK_API_KEY
        sync: false
"""
render_yaml.write_text(manifest, encoding="utf-8")
print("\n已生成 render.yaml（只定义部署方式，不含任何密钥）。")

ignore_entries = [
    "",
    "# OpsPilot secrets and local runtime data",
    ".env",
    ".env.*",
    "!.env.example",
    "*.db",
    "*.sqlite",
    "*.sqlite3",
    "__pycache__/",
    "*.py[cod]",
    ".venv/",
    "venv/",
]
existing = read_text(gitignore) if gitignore.exists() else ""
to_add = [entry for entry in ignore_entries if entry and entry not in existing.splitlines()]
if to_add:
    with gitignore.open("a", encoding="utf-8", newline="\n") as f:
        if existing and not existing.endswith(("\n", "\r")):
            f.write("\n")
        f.write("\n".join(to_add) + "\n")
    print("已补充 .gitignore：忽略密钥文件、SQLite 本地数据库和 Python 缓存。")
else:
    print(".gitignore 已包含相关忽略规则，无需修改。")

print("\n[重要：自动部署前仍需人工确认]")
print("1. Render 免费 Web Service 的文件系统是临时的；本地 SQLite 数据会在休眠、重启或重新部署时丢失。")
print("2. Render 免费 Postgres 仅有 30 天有效期，不能作为永久免费数据库。")
print("3. 本脚本没有改动 app/main.py、数据库模块、认证/授权/审计/执行逻辑，也没有复制或上传数据库。")
print("4. 请勿把 .env、API Key、JWT 密钥、真实数据库或备份提交到公开仓库。")
print("5. Render 环境变量需要在控制台分别设置 OPSPILOT_JWT_SECRET 和 DEEPSEEK_API_KEY。")
print("6. 请先确认前端是否由 FastAPI 托管，以及前端 API 地址是否仍指向 127.0.0.1。")
print("7. 公网开放前必须更改默认管理员密码，并检查登录限流、CORS、错误信息和访问控制。")

report = ROOT / "RENDER_PREP_REPORT.txt"
report.write_text(
    "OpsPilot V1.2 Render preparation report\n"
    f"Project: {ROOT}\n"
    f"Frontend HTML found: {frontend_found or 'No'}\n"
    f"Frontend serving code detected in app/main.py: {'Yes' if frontend_lines else 'No'}\n"
    f"Database references detected in app/main.py: {'Yes' if db_lines else 'No'}\n"
    "Generated: render.yaml\n"
    "No application source code or database was modified.\n"
    "IMPORTANT: Render Free has ephemeral filesystem; SQLite persistence is not guaranteed.\n",
    encoding="utf-8",
)
print("\n已生成 RENDER_PREP_REPORT.txt")
print("安全准备完成。此时尚未连接 GitHub、未上传代码、未创建公网服务。")
print("请把本窗口全部输出发给 ChatGPT，再进行下一步。")
