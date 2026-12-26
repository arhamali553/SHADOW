# Installation Guide

## Prerequisites

- Windows 10/11 (PowerShell 5.1 compatible)
- Python 3.12+ (project virtual environment at `D:\SHADOW\.venv`)
- Node.js 18+ (`npm.cmd`)
- MongoDB Atlas connection string configured in `.env` (do not commit credentials)

OWASP ZAP, Java, and Docker are **not required**.

## Setup Steps

1. **Backend Virtual Environment**

   ```powershell
   D:\SHADOW\.venv\Scripts\python.exe -m pip install -r D:\SHADOW\backend\requirements.txt
   ```

2. **Frontend Dependencies**

   ```powershell
   Set-Location D:\SHADOW\frontend
   npm.cmd install
   ```

3. **Environment Configuration**

   Copy `.env.example` to `.env` if not already present and configure `MONGODB_URI` and `JWT_SECRET_KEY`. Do not overwrite an existing working `.env`.

4. **Start SHADOW**

   ```bat
   START_SHADOW.bat
   ```

   Or manually:
   - Backend: `D:\SHADOW\.venv\Scripts\python.exe main.py` from `D:\SHADOW\backend`
   - Frontend: `npm.cmd run dev` from `D:\SHADOW\frontend`

5. **Verify**

   ```bat
   CHECK_SHADOW.bat
   ```

## Project Review ZIP filename compatibility

Use relative paths with forward slashes. Each component may use up to 255 UTF-8 bytes and each entry path up to 3500 UTF-8 bytes including separators. Windows extraction and cleanup use extended absolute paths, so a path longer than 260 characters can work without renaming. Empty, dot, parent, Windows device names, trailing spaces or dots, ASCII controls and Windows-reserved punctuation are rejected. Use distinct names even on case-insensitive disks. Local filesystem limits and the temporary directory prefix can further restrict extraction.
