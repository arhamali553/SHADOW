# Deployment Security Checklist

- [ ] `APP_ENV=production` and `SHADOW_DEBUG=false` set in `.env`.
- [ ] Strong unique `JWT_SECRET_KEY` configured (never placeholder or default).
- [ ] `ALLOWED_ORIGINS` and `ALLOWED_HOSTS` narrowed to exact production domains.
- [ ] TLS/HTTPS terminated at reverse proxy or load balancer; HSTS active.
- [ ] `.env` permissions restricted and excluded from Git and release archives.
- [ ] First admin created manually via `backend/scripts/create_admin.py` (no hardcoded admins).
- [ ] Regular backups of `shadow_db` verified in MongoDB Atlas.
- [ ] `CHECK_SHADOW.bat` confirms healthy status with zero `/zap` routes.
