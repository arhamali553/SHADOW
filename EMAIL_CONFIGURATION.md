# Email & Password Recovery Configuration

SHADOW uses an optional SMTP email service (`backend/app/services/email_service.py`) for password recovery and account security notifications.

## Environment Variables (set in `.env` — never commit credentials)

```env
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USERNAME=your-smtp-username
SMTP_PASSWORD=your-smtp-password
SMTP_USE_TLS=true
SMTP_FROM_EMAIL=no-reply@example.com
SMTP_FROM_NAME=SHADOW
FRONTEND_URL=http://127.0.0.1:5173
PASSWORD_RESET_EXPIRE_MINUTES=15
```

## Security Guarantees

- Reset tokens are generated with `secrets.token_urlsafe(32)` and stored only as SHA-256 hashes.
- Tokens expire after `PASSWORD_RESET_EXPIRE_MINUTES` (default 15 minutes) and are atomically consumed on first use.
- `POST /auth/forgot-password` always returns a generic response to prevent account enumeration.
- If SMTP is unconfigured or fails, SHADOW does not fabricate delivery success; it logs only the status reason without tokens or credentials.
