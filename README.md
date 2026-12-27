# SHADOW

SHADOW is a defensive security assessment platform. The React frontend connects to a FastAPI backend backed by MongoDB Atlas. Guests can explore the dashboard and sample report. Sign in to review a project ZIP, save results, download reports or manage account settings. Administrators manage users through /admin. Private reports remain scoped to their owners.

## Windows setup

Use Python 3.12 or later and Node.js 22.12 or later with npm. From D:\SHADOW, run INSTALL_SHADOW.bat for a fresh installation. Keep an existing .env intact. For a new setup, use .env.example as a template and set MONGODB_URI, MONGODB_DB_NAME and a strong unique JWT_SECRET_KEY. Never commit credentials.

Run these commands in PowerShell as needed.

```powershell
.\START_SHADOW.bat
.\CHECK_SHADOW.bat
.\STOP_SHADOW.bat
```

Use the frontend URL printed by the launcher. The default API is http://127.0.0.1:8000. Check /health/database for connectivity. If startup fails, check the virtual environment, port availability, Atlas network access and DNS before changing credentials.

## Project layout

- backend/main.py starts the API. backend/app contains routes, database access and services.
- frontend/src contains the interface. Run npm.cmd ci from frontend to restore dependencies from the lockfile.
- backend/tests contains automated tests. Keep verification/project_review_final/fixtures for ZIP review tests.
- reports contains generated user output. Treat it as private data.

## Verification

From the project root, run the following in a fresh PowerShell session. Close that session before starting the normal application.

```powershell
$env:PYTHON_DOTENV_DISABLED='1'
$env:JWT_SECRET_KEY=[guid]::NewGuid().ToString()
.\.venv\Scripts\python.exe -m pytest backend/tests -q
.\.venv\Scripts\python.exe -m pytest backend/tests/integration_local.py -q
npm.cmd --prefix frontend run build
```

The separate integration suite uses .mongodb/server/mongod.exe with temporary data, a local SMTP receiver and a simulated AI provider. It checks account isolation, persistence after database restart and repeat chat requests. These tests do not establish live service availability.

## Deployment and maintenance

- Serve frontend/dist over HTTPS and configure the API origin, allowed hosts and origins for the deployment. Disable debug mode. Keep secrets on the backend.
- For AI, configure AI_PROVIDER, AI_API_URL, AI_API_KEY and AI_MODEL. Live provider tests require explicit SHADOW_RUN_LIVE_AI=1 and may incur charges.
- For email, configure SMTP_HOST, SMTP_PORT, SMTP_USE_TLS, SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM_EMAIL. Verify reset delivery and single-use links with a test mailbox.
- Preview Atlas indexes with .\.venv\Scripts\python.exe backend/scripts/migrate_indexes.py --dry-run in a configured session. Verify a backup and separate restore, review conflicts and expiry settings, and obtain approval before production changes. Never run automated workflow tests against production.
- Rotate exposed secrets at the provider, update the deployment, restart and verify access. Revoking a JWT signing key invalidates existing tokens.
- Before release, verify the deployed frontend, API, account access, report ownership and persistence in staging. Live integrations and production migration remain unverified.
