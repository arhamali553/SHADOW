# SHADOW v1.1.0 Release Notes

## Session isolation update

Signing out clears private screens, cancels authenticated requests and replaces the current route with the guest dashboard. A new sign-in uses the user's own dashboard by default. The frontend keeps the current report during an authenticated reload. Administrator status does not confer access to other users' reports.

Verify the release with the adjacent SHADOW-v1.1.0.zip.sha256 file. The archive includes the production build and offline verification scripts. Keep the existing deployment configuration outside the release. No database migration runs during packaging. See ATLAS_MIGRATION_PLAN.md for the separate approval procedure.

## Key Highlights in v1.1.0

- Completed `/project-review/*` endpoints (`upload`, `list`, `get`, `delete`, `config-review`, `report`, `analytics/summary`).
- Fixed missing `import os` in `backend/app/services/project_review/dependencies.py`.
- Added dependency-free valid `%PDF-1.4` generation for project review reports alongside HTML, CSV, and JSON exports.
- Added `xhr.onabort` handling in `frontend/src/api/apiService.js` and direct Download button in `ProjectReviewUpload.jsx`.
- Verified large multipart ZIP uploads up to 50 MiB (including 43.72 MiB in real Chromium browser E2E).
