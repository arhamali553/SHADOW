# SHADOW Administrator Guide

## First Administrator Setup (Manual Only)

Run the local bootstrap script manually from a terminal (never runs automatically, never uses hardcoded credentials):

```powershell
D:\SHADOW\.venv\Scripts\python.exe D:\SHADOW\backend\scripts\create_admin.py
```

The script requires:
- Explicit confirmation (`CREATE_ADMIN`)
- Username (min 3 characters) and valid email
- Hidden password input (`getpass`) with confirmation
- Duplicate username/email checks and warning if an admin already exists
- Argon2 password hashing and an `admin.bootstrapped` audit log entry

## Administration API Endpoints (11 total)

All endpoints require `Authorization: Bearer <token>` with `role == "admin"`:

- `GET /admin/dashboard`
- `GET /admin/users` (supports `search`, `role`, `is_active`, `page`, `page_size`)
- `GET /admin/users/{user_id}`
- `PATCH /admin/users/{user_id}`
- `PATCH /admin/users/{user_id}/role`
- `PATCH /admin/users/{user_id}/status`
- `GET /admin/statistics`
- `GET /admin/system-health`
- `GET /admin/audit-logs`
- `GET /admin/settings`
- `PATCH /admin/settings`

## Built-In Safety Protections

- No public admin registration endpoint.
- No self-demotion or self-deactivation.
- Last active administrator cannot be demoted or deactivated.
- Password hashes (`hashed_password`), database credentials, and JWT secrets are never returned.
- All administrative mutations are written to `audit_logs`.
