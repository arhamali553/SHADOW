# Credential Rotation Guide

Follow this checklist whenever rotating secrets or responding to a suspected credential exposure.

## 1. JWT Signing Secret (`JWT_SECRET_KEY`)
1. Generate a new 64+ character cryptographically random secret:
   `D:\SHADOW\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"`
2. Update `JWT_SECRET_KEY` in `.env` (never commit `.env`).
3. Restart SHADOW backend (`STOP_SHADOW.bat` then `START_SHADOW.bat`). All prior JWTs are immediately invalidated.

## 2. MongoDB Atlas Credentials (`MONGODB_URI`)
1. Create a new database user or rotate the password in MongoDB Atlas UI.
2. Update `MONGODB_URI` in `.env` without changing TLS verification.
3. Verify connectivity with `CHECK_SHADOW.bat`, then revoke the old Atlas credential.

## 3. SMTP Credentials (`SMTP_USERNAME`, `SMTP_PASSWORD`)
1. Generate a new app/SMTP password at your mail provider.
2. Update `.env` and restart the backend; revoke the old SMTP credential.

## 4. AI Provider Key (`AI_API_KEY`)
1. Issue a new API key from your provider dashboard.
2. Update `AI_API_KEY` in `.env`, restart the backend, and revoke the old key.
