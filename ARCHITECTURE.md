# SHADOW – Architecture Document

**Project:** SHADOW – Security Assessment Platform  
**Location:** `D:\SHADOW`  
**Version:** 1.0.0  
**Phases:** 1-11

## Overview

SHADOW is a Security Assessment Platform built with Python + FastAPI (backend) and React + Vite (frontend). The platform provides passive security assessment capabilities including user authentication, target management, vulnerability scanning, reconnaissance, AI assistance, and reporting.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         Frontend (React + Vite)                  │
│  http://127.0.0.1:5173                                           │
│  ├── Pages: Login, Register, Dashboard, Targets,                │
│  │         Assessments, Vulnerabilities, Reconnaissance,         │
│  │         ZAP, AI Assistant, Reports, Analytics,               │
│  │         Profile, Settings                                     │
│  ├── State: React Context (Auth)                                │
│  └── API Client: Centralized apiService.js                       │
└─────────────────────────────────────────────────────────────────┘
                              HTTPS/HTTP
                              Port 5173
┌─────────────────────────────────────────────────────────────────┐
│                        Backend (FastAPI)                         │
│  http://127.0.0.1:8000                                           │
│  ├── Middleware: CORS, TrustedHost, Security Headers             │
│  ├── Routes:                                                     │
│  │   ├── /auth         - Authentication (register, login, me)   │
│  │   ├── /targets      - Target management                      │
│  │   ├── /assessments  - Assessment lifecycle                   │
│  │   ├── /vulnerabilities - Vulnerability scanning & mgmt       │
│  │   ├── /recon        - Reconnaissance (DNS, SSL, tech)        │
│  │   ├── /zap          - OWASP ZAP integration                  │
│  │   ├── /ai           - AI security assistant                  │
│  │   └── /reports      - Reporting & analytics                  │
│  ├── Services:                                                   │
│  │   ├── assessment_engine.py  - Background task engine         │
│  │   ├── passive_analyzer.py   - Passive header analysis        │
│  │   ├── recon/                - Reconnaissance services        │
│  │   │   ├── dns_analyzer.py   - DNS record analysis            │
│  │   │   ├── ssl_analyzer.py   - SSL/TLS certificate analysis   │
│  │   │   ├── tech_detector.py  - Web technology detection       │
│  │   │   ├── header_analyzer.py - HTTP header analysis          │
│  │   │   └── recon_service.py  - Recon orchestration            │
│  │   ├── vulnerability/       - Vulnerability assessment        │
│  │   │   ├── cvss_scorer.py     - CVSS v3.1 scoring             │
│  │   │   ├── deduplicator.py    - Finding deduplication         │
│  │   │   ├── sqli_analyzer.py   - SQL injection risk            │
│  │   │   ├── xss_analyzer.py    - XSS risk                      │
│  │   │   ├── misconfig_analyzer.py - Misconfig detection        │
│  │   │   ├── auth_analyzer.py   - Auth & session security       │
│  │   │   ├── info_exposure_analyzer.py - Info exposure          │
│  │   │   ├── cookie_analyzer.py - Cookie security               │
│  │   │   ├── header_analyzer.py - Missing security headers      │
│  │   │   └── vuln_service.py    - Vulnerability orchestration   │
│  │   ├── zap/                    - OWASP ZAP integration        │
│  │   │   ├── zap_client.py      - ZAP API client                │
│  │   │   ├── alert_normalizer.py - ZAP alert normalization      │
│  │   │   └── zap_service.py     - ZAP orchestration             │
│  │   ├── ai/                     - AI security assistant        │
│  │   │   ├── provider.py        - Provider-independent AI client│
│  │   │   ├── redactor.py        - Sensitive data redaction      │
│  │   │   ├── prompt_guard.py    - Prompt injection safeguards   │
│  │   │   └── ai_service.py      - AI orchestration              │
│  │   └── reporting/             - Reporting & analytics         │
│  │       ├── template_engine.py - HTML report templates         │
│  │       ├── report_generator.py - Report generation engine     │
│  │       └── analytics_engine.py - Analytics engine             │
│  └── CRUD Layer:                                                 │
│       ├── user.py         - User CRUD                          │
│       ├── assessment.py   - Assessment CRUD                    │
│       ├── vulnerability.py - Vulnerability CRUD                │
│       ├── reconnaissance.py - Recon CRUD                       │
│       ├── zap.py          - ZAP CRUD                           │
│       ├── ai.py           - AI conversation CRUD               │
│       └── reporting.py   - Report CRUD                         │
└─────────────────────────────────────────────────────────────────┘
                              TCP/SSL
                              MongoDB Atlas
┌─────────────────────────────────────────────────────────────────┐
│                      MongoDB Atlas                               │
│  Collections:                                                    │
│  ├── users                                                       │
│  ├── targets                                                     │
│  ├── assessments                                                 │
│  ├── vulnerabilities                                             │
│  ├── vuln_evidence                                               │
│  ├── recon_results                                               │
│  ├── assets                                                      │
│  ├── asset_relationships                                         │
│  ├── dns_records                                                 │
│  ├── ssl_certificates                                            │
│  ├── web_technologies                                            │
│  ├── zap_scans                                                   │
│  ├── zap_alerts                                                  │
│  ├── ai_conversations                                            │
│  └── ai_messages                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Data Flow

### User Registration Flow

1. User submits registration form (username, email, password)
2. Frontend sends POST to `/auth/register`
3. Backend validates input via Pydantic model
4. Backend checks for duplicate email/username
5. Password is hashed with Argon2
6. User document is stored in MongoDB `users` collection
7. JWT token is returned to client
8. Client stores token in memory (not localStorage)

### Authentication Flow

1. User submits login credentials
2. Frontend sends POST to `/auth/login`
3. Backend verifies email exists and password matches (Argon2)
4. JWT access token is generated with `sub` (email) and `user_id`
5. Token is returned to client
6. Client includes token in `Authorization: Bearer <token>` header for subsequent requests
7. `get_current_user` dependency validates token on each request

### Assessment Flow

1. User registers a target (host, port, protocol)
2. Backend verifies target is in `ASSESSMENT_ALLOWED_HOSTS`
3. Target is stored in MongoDB `targets` collection
4. User creates an assessment for the target
5. Assessment record is created with status `pending`
6. Background task starts assessment execution
7. Assessment engine fetches HTTP response from target
8. Passive analysis modules run (SQLi, XSS, misconfig, auth, info_exposure, cookies, headers)
9. Findings are deduplicated and scored with CVSS
10. Findings are stored in `vulnerabilities` collection
11. Assessment status is updated to `completed`

### Report Generation Flow

1. User submits report generation request
2. Backend creates report record with status `pending`
3. Background task starts report generation
4. Vulnerability data is gathered from MongoDB
5. Report is generated in requested format (PDF, HTML, CSV, JSON)
6. Report file is saved to `./reports/` directory
7. Report record is updated with status `completed`, file path, and file size
8. User can download the report file

## Security Architecture

### Authentication
- JWT access tokens with configurable expiration
- Argon2 password hashing
- Passwords are never stored in plaintext
- Tokens are stored in memory only (not localStorage)
- Token expiration is configurable (default 30 minutes)

### Authorization
- Role-based access control (admin, analyst, user)
- Resource ownership enforcement on all data endpoints
- Rate limiting per user (60 requests/minute by default)

### Input Validation
- Pydantic models for all request/response bodies
- Field constraints (min/max length, patterns, ranges)
- SQL injection prevention (MongoDB uses BSON, not SQL)
- XSS prevention (Content-Security-Policy header)

### Network Security
- CORS restricted to localhost origins
- Trusted host middleware prevents host header injection
- Security headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- All API communication over HTTP (localhost only in development)

### Data Protection
- Sensitive data redacted before AI transmission
- Evidence redacted in reports
- No credentials stored in source code
- Environment variables for all secrets

## Technology Stack

| Layer | Technology | Version |
|-------|-----------|---------|
| Backend Language | Python | 3.14 |
| Backend Framework | FastAPI | 0.168.4 |
| ASGI Server | Uvicorn | 0.58.0 |
| Database | MongoDB (Atlas) | 4.x+ |
| Database Driver | PyMongo | 4.20.3 |
| DNS Library | dnspython | 2.9.2 |
| JWT | PyJWT | 2.15.1 |
| Password Hashing | Argon2-cffi | 21.1.0 |
| Frontend Framework | React | 18+ |
| Frontend Build Tool | Vite | 8.4.5 |
| Frontend Routing | React Router DOM | 7.18.8 |
| Frontend Plugin | @vitejs/plugin-react | 6.4.0 |
| Testing | pytest | 9.2.0 |
| HTTP Client | httpx2 | 2.18.1 |

## Deployment Architecture

### Development (Current)

```
Backend:    http://127.0.0.1:8000
Frontend:   http://127.0.0.1:5173
Database:   MongoDB Atlas (cloud)
```

### Production (Recommended)

```
┌─────────────────┐      HTTPS      ┌──────────────────┐
│   Load Balancer │────────────────▶│   FastAPI App    │
│   (Nginx)       │                 │   (Uvicorn)      │
│   Port 443      │                 │   Port 8000      │
└─────────────────┘                 └──────────────────┘
                                              │
                                              │ MongoDB
                                              │ (Atlas)
                                              ▼
                                      ┌───────────────┐
                                      │  MongoDB      │
                                      │   Atlas       │
                                      │   (Cloud)     │
                                      └───────────────┘
```

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `SHADOW_APP_NAME` | Application name | "SHADOW - Security Assessment Platform" |
| `SHADOW_VERSION` | Application version | "1.0.0" |
| `SHADOW_HOST` | Backend host | "127.0.0.1" |
| `SHADOW_PORT` | Backend port | "8000" |
| `SHADOW_DEBUG` | Debug mode | "false" |
| `MONGODB_URI` | MongoDB connection string | "" |
| `MONGODB_DB_NAME` | Database name | "shadow_db" |
| `JWT_SECRET_KEY` | JWT signing secret | "" |
| `JWT_ALGORITHM` | JWT algorithm | "HS256" |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | Token expiry minutes | "30" |
| `ASSESSMENT_ALLOWED_HOSTS` | Authorized targets | "127.0.0.1,localhost" |
| `ASSESSMENT_MAX_CONCURRENT` | Max concurrent assessments | "3" |
| `ASSESSMENT_TIMEOUT_SECONDS` | Assessment timeout | "300" |
| `RATE_LIMIT_REQUESTS_PER_MINUTE` | Rate limit | "60" |
| `RECON_DNS_TIMEOUT_SECONDS` | DNS timeout | "10" |
| `RECON_SSL_TIMEOUT_SECONDS` | SSL timeout | "10" |
| `RECON_HTTP_TIMEOUT_SECONDS` | HTTP timeout | "10" |
| `RECON_MAX_SUBDOMAINS` | Max subdomains | "5" |
| `VULN_CVSS_ENABLED` | CVSS scoring enabled | "true" |
| `VULN_MAX_FINDINGS_PER_SCAN` | Max findings per scan | "100" |
| `ZAP_API_URL` | ZAP API URL | "" |
| `ZAP_API_KEY` | ZAP API key | "" |
| `ZAP_TIMEOUT_SECONDS` | ZAP timeout | "30" |
| `ZAP_MAX_SCAN_DURATION` | ZAP max duration | "600" |
| `AI_PROVIDER` | AI provider type | "openai" |
| `AI_API_URL` | AI API URL | "" |
| `AI_API_KEY` | AI API key | "" |
| `AI_MODEL` | AI model | "gpt-3.5-turbo" |
| `AI_MAX_TOKENS` | Max tokens | "2000" |
| `AI_TEMPERATURE` | Temperature | "0.7" |
| `AI_REQUESTS_PER_MINUTE` | AI rate limit | "20" |
| `AI_STREAMING_ENABLED` | Streaming enabled | "false" |
| `AI_TIMEOUT_SECONDS` | AI timeout | "30" |
| `REPORT_STORAGE_PATH` | Report storage path | "./reports" |
| `REPORT_MAX_FILE_SIZE_MB` | Max file size MB | "10" |
| `REPORT_RETENTION_DAYS` | Retention days | "30" |
