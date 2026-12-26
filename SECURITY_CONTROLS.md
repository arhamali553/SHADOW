# SHADOW Security Controls Reference

- **XSS Prevention:** React default text escaping across UI components; `html.escape()` applied to report titles, finding titles, descriptions, evidence, and remediations in `backend/app/services/reporting/template_engine.py`.
- **CSV Injection Prevention:** `_safe_csv_cell()` in `backend/app/services/reporting/report_generator.py` neutralizes leading `=`, `+`, `-`, `@`, `\t`, and `\r`.
- **IDOR / BOLA Prevention:** Owner identity derived exclusively from validated JWT (`get_current_user`); owner-scoped queries enforced across assessments, vulnerabilities, targets, recon, reports, notifications, and AI conversations.
- **Admin Protection:** `require_role(["admin"])` on all 11 `/admin/*` endpoints + `/admin/notifications/announce`; self-demotion, self-deactivation, and last-active-admin lockout prevented; audit logging in `audit_logs`.
- **JWT & Session Hardening:** Explicit algorithm allowlist, `exp` claim enforcement, disabled-account rejection (`403`), and `token_version` (`tv`) validation in `get_current_user` invalidating prior JWTs after password reset.
- **Rate Limiting & Payload Bounds:** `rate_limiter` enforced on `/auth/login`, `/auth/register`, `/auth/forgot-password`, `/native/*`, `/assessments/*`, `/reports/*`, `/vulnerabilities/*`, `/recon/*`; `10 MB` request body guard on non-upload routes and `55 MB` cap on `/project-review/upload`.
- **Database Safety:** `re.escape()` applied to admin user search regex in `backend/app/crud/admin.py`; Pydantic schemas validate all inputs.
- **File Uploads:** Signature check, 50 MB ZIP / 200 MB extracted / 5,000 file limits, encrypted & nested archive rejection, path traversal prevention, and temp dir cleanup in `backend/app/services/project_review/archive.py`; 2 MB `.har`/`.json`/`.txt` validation in `NativeAnalysis.jsx`.
- **HTTP Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`, `Cache-Control: no-store`, and `Content-Security-Policy` with `frame-ancestors 'none'`.
