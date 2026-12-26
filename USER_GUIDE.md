# SHADOW – User Guide

**Project:** SHADOW – Security Assessment Platform  
**Location:** `D:\SHADOW`  
**Audience:** End users and security analysts

## Overview

SHADOW is a security assessment platform that provides:

- User registration and authentication (JWT-based)
- Role-based access control (admin, analyst, user)
- Target management for authorized security assessments
- Passive vulnerability assessment (no exploitation)
- Reconnaissance (DNS, SSL/TLS, HTTP headers, web technologies)
- OWASP ZAP integration
- AI-powered security assistant
- Report generation (PDF, HTML, CSV, JSON)
- Analytics and trend analysis
- Asset inventory and relationship visualization

## Getting Started

### 1. Activate the Environment

Open PowerShell:

```powershell
cd D:\SHADOW
.\.venv\Scripts\Activate.ps1
```

### 2. Start the Backend

```powershell
cd backend
python main.py
```

The API is available at `http://127.0.0.1:8000`

### 3. Start the Frontend

```powershell
cd frontend
npm run dev
```

The frontend is available at `http://127.0.0.1:5173`

### 4. Register an Account

1. Open `http://127.0.0.1:5173`
2. Click "Register"
3. Enter username, email, and password (min 8 characters)
4. Click "Create Account"
5. You are automatically logged in

### 5. Log In

1. Open `http://127.0.0.1:5173`
2. Click "Login"
3. Enter email and password
4. Click "Sign In"

## User Roles

| Role | Capabilities |
|------|-------------|
| **User** | Register targets, run assessments, view own reports, use AI assistant |
| **Analyst** | All user capabilities + view all assessments, generate reports |
| **Admin** | All analyst capabilities + manage users, view system health |

Roles are assigned during registration (default: `user`). Admin users can change roles.

## Dashboard

The dashboard shows:

- Welcome message with your username and role
- Live assessment status (total, running, completed, findings)
- Quick actions (register target, create assessment, view history)
- Recent assessments table

## Target Management

### Register a Target

1. Navigate to **Targets** in the sidebar
2. Click "Register New Target"
3. Enter:
   - Host: `127.0.0.1` or `localhost`
   - Port: `443` (default)
   - Protocol: `https` (default)
   - Description: Optional description
4. Click "Register Target"

**Important:** Only hosts in the `ASSESSMENT_ALLOWED_HOSTS` configuration are permitted. By default, this includes `127.0.0.1` and `localhost`.

### View Targets

The Targets page lists all your registered targets with:
- Host address
- Port and protocol
- Description
- Registration date
- Delete option

### Delete a Target

Click the "Delete" button next to a target. This removes the target and all associated assessments.

## Assessments

### Create an Assessment

1. Navigate to **Assessments** in the sidebar
2. Click "Create New Assessment"
3. Select a registered target
4. Click "Create Assessment"

The assessment runs in the background. You can:
- View status (pending, running, completed, failed, cancelled)
- Cancel running assessments
- View findings (vulnerabilities discovered)

### View Assessment Details

Click on an assessment to see:
- Status and progress
- Created, started, and completed timestamps
- Error messages (if failed)
- Findings count
- Link to detailed findings

## Vulnerability Management

### View Vulnerabilities

Navigate to **Vulnerabilities** to see all findings:

| Column | Description |
|--------|-------------|
| Severity | Critical, High, Medium, Low, Informational |
| Title | Vulnerability title |
| Target | Target host |
| CVSS | CVSS score (0-10) |
| Status | Open, Under Review, Confirmed, False Positive, Resolved |
| OWASP | OWASP Top 10 category |

### Update Vulnerability Status

1. Click the status dropdown for a vulnerability
2. Select new status (Open, Under Review, Confirmed, False Positive, Resolved)
3. Change is saved automatically

### View Vulnerability Details

Click "Details" to see:
- Full description
- CVSS score and vector
- OWASP category and CWE ID
- Remediation recommendation
- Evidence (redacted)
- Created and updated timestamps

## Reconnaissance

### Run a Reconnaissance Scan

1. Navigate to **Reconnaissance** in the sidebar
2. Enter a target host (e.g., `127.0.0.1`)
3. Click "Start Scan"

The scan performs:
- DNS record analysis (A, AAAA, MX, TXT, NS, CNAME)
- SSL/TLS certificate analysis
- HTTP status and header analysis
- Passive web technology detection

### View Scan Results

The scan results page shows:
- Scan summary (DNS records, SSL certificate, technologies, HTTP status, findings)
- DNS records table
- SSL/TLS certificate details (issuer, subject, expiration, validity)
- Detected web technologies
- Security headers present and missing
- Security findings

### Scan History

View all previous reconnaissance scans with:
- Target and IP address
- DNS record count
- SSL certificate status
- Technology count
- Findings count
- Scan date
- View details button

### View Scan Details

Click "View Details" to see detailed reconnaissance results including all findings.

## OWASP ZAP Integration

### Connect to ZAP

1. Install OWASP ZAP from https://www.zaproxy.org/
2. Start ZAP with API enabled
3. Configure `ZAP_API_URL` and `ZAP_API_KEY` in `.env`
4. Navigate to **OWASP ZAP** in the sidebar
5. Click "Refresh" to check connection

### Run a ZAP Scan

1. Enter target host
2. Select scan type (Passive or Spider)
3. Click "Start ZAP Scan"

**Note:** Active exploitation is disabled. Only passive and spider scans are permitted.

### View Scan Results

- Scan history with status and progress
- Alert findings with severity and confidence
- Cancel running scans

## AI Security Assistant

### Start a Conversation

1. Navigate to **AI Assistant** in the sidebar
2. Type your question in the input field
3. Click "Send"

### Example Questions

- "How do I fix a missing Content-Security-Policy header?"
- "What are the most common web application vulnerabilities?"
- "Explain CVSS scoring"
- "How do I remediate an SQL injection finding?"
- "What does CWE-89 mean?"

### Features

- Context-aware responses based on your assessment findings
- Suggested questions based on existing findings
- Conversation history
- Token usage monitoring
- Role-based access (all authenticated users can use AI assistant)

### Security

- Passwords, API keys, and tokens are redacted before sending to AI
- Assessment evidence is treated as untrusted data
- Prompt injection attempts are detected and neutralized
- Assistant is advisory-only; no autonomous actions

## Reports

### Generate a Report

1. Navigate to **Reports** in the sidebar
2. Click "Generate New Report"
3. Fill in:
   - Report title
   - Report type (Comprehensive, Vulnerability, Assessment, Executive)
   - Format (PDF, HTML, CSV, JSON)
   - Target (optional)
4. Click "Generate Report"

### View Reports

The report history shows:
- Report title
- Type and format
- Status (Pending, Generating, Completed, Failed)
- Findings count
- Creation date

### Download a Report

Click "Download" next to a completed report to download the file.

### Delete a Report

Click "Delete" next to a report to remove it.

## Analytics

### View Analytics

Navigate to **Analytics** to see:

- Vulnerability severity distribution
- Historical assessment trends
- Assessment comparison for targets
- Remediation progress

### Filter Data

Use the time range selector to filter data by:
- 7 days
- 30 days
- 90 days
- 180 days
- 365 days

## Profile

### View Profile

Navigate to **Profile** to see:
- Username
- Email
- Role
- Account status
- Member since date

### Edit Profile

Click "Edit Profile" to change:
- Username
- Email

Click "Save Changes" to apply changes.

### Logout

Click "Logout" to sign out and return to the login page.

## Settings

Navigate to **Settings** to configure:

- Theme (Dark, System)
- Language (English)
- Notifications (Enabled/Disabled)
- Account options (Change username, email, password)

## Security Notes

- Passwords are hashed with Argon2; plain-text passwords are never stored
- JWT tokens are stored in memory only (not localStorage)
- All API requests require authentication (except public endpoints)
- Assessment targets are restricted to authorized hosts
- Evidence is redacted to prevent sensitive data exposure
- AI assistant is advisory-only; no autonomous actions

## Support

For issues, check:
1. Browser console: F12 → Console tab
2. Network tab: F12 → Network tab (for API errors)
3. Backend logs: Terminal output from `python main.py`
4. Frontend logs: Terminal output from `npm run dev`
