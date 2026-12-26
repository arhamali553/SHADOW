# SHADOW — Guest-First Standalone Security Assessment Platform

SHADOW is a defensive web security assessment platform with a guest-first interface and an offline native passive analysis engine. It runs without OWASP ZAP, Java, or Docker.

## Guest-First Workflow

- Visiting `/` opens the public **SHADOW Landing Page** (no forced login).
- Guests can explore `/dashboard`, `/getting-started`, `/knowledge-base`, `/documentation`, `/about`, `/help`, `/sample-report`, and the native analysis module interfaces.
- Protected actions (uploading files, submitting analysis data, saving assessments, personal reports, AI Assistant, account settings) open the **AuthModal** with a clear explanation and return the user to the selected route after sign-in.

## Roles & Isolation

- **Guest**: public pages, dashboard interface, documentation, and clearly labeled static example report.
- **User**: own private offline analyses, assessments, findings, remediation tasks, reports, and profile.
- **Analyst**: assessment and remediation workflows scoped by ownership.
- **Admin**: full platform access including `/admin`.

## Startup (Windows)

```bat
START_SHADOW.bat
CHECK_SHADOW.bat
STOP_SHADOW.bat
```

Manual commands:
- Backend: `Set-Location D:\SHADOW\backend; D:\SHADOW\.venv\Scripts\python.exe main.py`
- Frontend: `Set-Location D:\SHADOW\frontend; npm.cmd run dev`
- Frontend Build: `Set-Location D:\SHADOW\frontend; npm.cmd run build`
