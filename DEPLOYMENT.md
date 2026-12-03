# OpsPilot V1.2 — PostgreSQL / Render deployment notes

## Runtime architecture

- FastAPI serves the single-page frontend at `/` from `app/static/index.html` and the API under `/api`.
- `DATABASE_URL` points at Neon PostgreSQL for business data.
- `AUDIT_ANCHOR_DATABASE_URL` points at a **different Neon project** for the immutable audit anchor.
- In production the process refuses to start when the anchor is missing, unreachable, belongs to
  another business database, or does not match the audit hash chain.
- SQLite remains the default for local development and the unit test suite.

## Required production environment variables

| Variable | Secret | Purpose |
| --- | --- | --- |
| `OPSPILOT_ENV` | no | Must be `production` |
| `DATABASE_URL` | yes | Neon business database |
| `AUDIT_ANCHOR_DATABASE_URL` | yes | Independent Neon anchor database |
| `OPSPILOT_AUDIT_ANCHOR_ID` | no | Anchor row identifier (default `opspilot-main-v1`) |
| `OPSPILOT_JWT_SECRET` | yes | 64 hexadecimal characters |
| `DEEPSEEK_API_KEY` | yes | DeepSeek API key |
| `DEEPSEEK_MODEL` | no | Default `deepseek-chat` |
| `OPSPILOT_CORS_ORIGINS` | no | Public Render origin |
| `OPSPILOT_TOKEN_TTL` | no | Token lifetime, 60–86400 seconds |

No secret belongs in `render.yaml`, source code, logs, or the repository.

## One-time production bootstrap

Run these only with the production environment already loaded in the shell. The first two commands
are safe to repeat; anchor initialization is deliberately one-shot.

```powershell
python -m app.admin_cli init-db
python -m app.admin_cli create-admin --username admin --password-file <protected-file>
python -m app.admin_cli enable-commands
python -m app.anchor_cli init --confirm INITIALIZE-AUDIT-ANCHOR
python -m app.anchor_cli verify
```

`create-admin` refuses short, well-known, or demo passwords. It never generates a default password.
The anchor initializer requires a confirmation token and refuses to overwrite an existing anchor.
Application startup never creates or resets the anchor.

## Production validation

```powershell
python -m app.admin_cli status
python -m app.anchor_cli verify
```

Expected anchor result:

```json
{"valid": true, "checked": 3, "anchor_chain_index": 2, "error": null}
```

The exact `checked` value grows as new audit events are appended. `anchor_chain_index` stays fixed.

## Tests

```powershell
python -m compileall -q app
python -m unittest discover -s tests -v
```

The SQLite suite covers JWT security, RBAC, login rate limiting, confirmation binding,
concurrent confirmation, audit redaction, tamper detection, immutable audit rows, and the
development-file anchor. The production deployment additionally verifies the PostgreSQL schema,
the independent anchor project, browser login, DeepSeek calls, and public Render health.
