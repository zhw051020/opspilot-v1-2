@echo off
cd /d %~dp0
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
python -m pip install -r requirements.txt
if not defined OPSPILOT_JWT_SECRET for /f %%i in ('python -c "import secrets; print(secrets.token_urlsafe(48))"') do set OPSPILOT_JWT_SECRET=%%i
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
