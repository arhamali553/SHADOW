# Deployment Notes

## Runtime Requirements

- Python virtual environment: `D:\SHADOW\.venv\Scripts\python.exe`
- Frontend build tool: `npm.cmd` (Vite production build via `npm.cmd run build`)
- Database: MongoDB Atlas (configured via `.env`, left untouched by automated scripts)
- No OWASP ZAP, Java, or external scanner service is required.

## Building the Frontend

```powershell
Set-Location D:\SHADOW\frontend
npm.cmd run build
```

Verified output: `dist/` built cleanly with `vite v8.4.5`.

## Local Service Management (Windows)

- `START_SHADOW.bat`: starts backend (`127.0.0.1:8000`) and frontend (`127.0.0.1:5173`) without creating duplicate listeners.
- `CHECK_SHADOW.bat`: checks venv, backend `/health`, frontend, `/health/database`, `/native/status`, and confirms zero `/zap` routes in `/openapi.json`.
- `STOP_SHADOW.bat`: stops only SHADOW backend/frontend processes (port 8000 Python and port 5173 Vite/Node).

## Production Considerations

- Ensure `JWT_SECRET_KEY` and `MONGODB_URI` are set via secure environment variables.
- Configure HTTPS termination and narrow `CORSMiddleware` `allow_origins` and `TrustedHostMiddleware` `allowed_hosts` for non-local deployments.
- Do not claim production readiness until live end-to-end tests with MongoDB Atlas, browser console checks, and auth/RBAC integration tests are executed in the target environment.
