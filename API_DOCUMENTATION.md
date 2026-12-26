# SHADOW – API Documentation

**Project:** SHADOW – Security Assessment Platform  
**Base URL:** `http://127.0.0.1:8000`  
**Interactive Docs:** `http://127.0.0.1:8000/docs`  
**Alternative Docs:** `http://127.0.0.1:8000/redoc`

## Authentication

Most endpoints require JWT Bearer authentication. Obtain a token via `/auth/login` and include it in the `Authorization` header:

```
Authorization: Bearer <access_token>
```

## Base Response Format

All API responses return JSON. Error responses follow this format:

```json
{
  "error": "Error message description"
}
```

Success responses vary by endpoint.

---

## 1. Root Endpoint

### GET /

Returns project information.

**Response:**

```json
{
  "project": "SHADOW - Security Assessment Platform",
  "phase": 1,
  "stage": "foundation",
  "version": "1.0.0",
  "status": "operational"
}
```

---

## 2. Health Endpoints

### GET /health

Returns backend health status.

**Response:**

```json
{
  "status": "healthy",
  "service": "shadow-backend"
}
```

### GET /health/database

Returns MongoDB connection health status.

**Response:**

```json
{
  "status": "healthy",
  "service": "shadow-backend",
  "database": "mongodb",
  "connected": true
}
```

---

## 3. Authentication Routes

### POST /auth/register

Register a new user account.

**Request Body:**

```json
{
  "username": "string (1-50 chars)",
  "email": "string (valid email)",
  "password": "string (8-128 chars)"
}
```

**Response (201 Created):**

```json
{
  "id": "string",
  "username": "string",
  "email": "string",
  "role": "user",
  "is_active": true,
  "created_at": "datetime"
}
```

**Errors:**
- 400: Email already registered or Username already taken
- 422: Validation error

### POST /auth/login

Authenticate and receive a JWT access token.

**Request Body:**

```json
{
  "email": "string",
  "password": "string"
}
```

**Response (200 OK):**

```json
{
  "access_token": "string",
  "token_type": "bearer"
}
```

**Errors:**
- 401: Invalid email or password or User account is inactive
- 422: Validation error

### GET /auth/me

Get current authenticated user profile.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "id": "string",
  "username": "string",
  "email": "string",
  "role": "user",
  "is_active": true,
  "created_at": "datetime"
}
```

**Errors:**
- 401: Invalid or expired token
- 503: Database unavailable

### GET /auth/roles

List available user roles (public endpoint).

**Response (200 OK):**

```json
{
  "roles": ["admin", "analyst", "user"]
}
```

---

## 4. Target Management Routes

### POST /targets

Register a new assessment target.

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

```json
{
  "host": "string (1-253 chars)",
  "port": 443 (1-65535),
  "protocol": "https" (http or https),
  "description": "string (max 500 chars)"
}
```

**Response (201 Created):**

```json
{
  "id": "string",
  "host": "string",
  "port": 443,
  "protocol": "https",
  "description": "string",
  "owner_id": "string",
  "created_at": "datetime",
  "updated_at": "datetime"
}
```

**Errors:**
- 400: Host not in authorized targets list
- 422: Validation error
- 503: Database unavailable

### GET /targets

List all targets owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "host": "string",
    "port": 443,
    "protocol": "https",
    "description": "string",
    "owner_id": "string",
    "created_at": "datetime",
    "updated_at": "datetime"
  }
]
```

### DELETE /targets/{target_id}

Delete a target owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (204 No Content):**

No content on success.

**Errors:**
- 404: Target not found or not owned by this user
- 429: Rate limit exceeded

---

## 5. Assessment Routes

### POST /assessments

Create a new security assessment for a registered target.

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

```json
{
  "target_id": "string"
}
```

**Response (201 Created):**

```json
{
  "id": "string",
  "target_id": "string",
  "owner_id": "string",
  "status": "pending",
  "created_at": "datetime",
  "started_at": null,
  "completed_at": null,
  "error_message": null,
  "findings_count": 0
}
```

**Errors:**
- 400: Target not found or not owned by user
- 429: Rate limit exceeded
- 503: Database unavailable

### GET /assessments

List all assessments owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "target_id": "string",
    "owner_id": "string",
    "status": "pending|running|completed|failed|cancelled",
    "created_at": "datetime",
    "started_at": "datetime|null",
    "completed_at": "datetime|null",
    "error_message": "string|null",
    "findings_count": 0
  }
]
```

### GET /assessments/{assessment_id}

Get assessment status and details.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

Same as assessment object above.

**Errors:**
- 404: Assessment not found or not owned by this user

### POST /assessments/{assessment_id}/cancel

Cancel a pending or running assessment.

**Headers:** `Authorization: Bearer <token>`

**Response (204 No Content):** No content on success.

**Errors:**
- 404: Assessment not found, not owned, or not cancellable

### GET /assessments/{assessment_id}/findings

List all findings for a specific assessment.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `severity` (optional): Filter by severity level (critical, high, medium, low, info)

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "assessment_id": "string",
    "title": "string",
    "description": "string",
    "severity": "info|low|medium|high|critical",
    "evidence": "string",
    "remediation": "string",
    "timestamp": "datetime"
  }
]
```

---

## 6. Vulnerability Routes

### POST /vulnerabilities/scan

Run vulnerability assessment against an authorized target.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `target`: Target host string
- `modules` (optional): Comma-separated module list (sqli, xss, misconfig, auth, info_exposure, cookies, headers, all)

**Response (201 Created):**

```json
{
  "scan_id": "string",
  "target": "string",
  "owner_id": "string",
  "vulnerabilities_found": 0,
  "by_severity": {},
  "by_status": {},
  "created_at": "datetime"
}
```

**Errors:**
- 400: Target not authorized
- 500: Scan failed

### GET /vulnerabilities

List all vulnerabilities owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "title": "string",
    "description": "string",
    "severity": "info|low|medium|high|critical",
    "confidence": "potential|confirmed",
    "cvss_score": 0.0,
    "cvss_vector": "string",
    "owasp_category": "string",
    "cwe_id": "string",
    "remediation": "string",
    "status": "open|under_review|confirmed|false_positive|resolved",
    "target": "string",
    "source_module": "string",
    "created_at": "datetime",
    "updated_at": "datetime",
    "evidence": []
  }
]
```

### GET /vulnerabilities/summary

Get vulnerability summary counts.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "by_severity": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "info": 0
  },
  "by_status": {
    "open": 0,
    "under_review": 0,
    "confirmed": 0,
    "false_positive": 0,
    "resolved": 0
  },
  "total": 0
}
```

### GET /vulnerabilities/{vuln_id}

Get vulnerability detail.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):** Same as vulnerability object in list.

**Errors:**
- 404: Vulnerability not found or not owned by this user

### PATCH /vulnerabilities/{vuln_id}/status

Update vulnerability status.

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

```json
{
  "status": "open|under_review|confirmed|false_positive|resolved",
  "notes": "string|null"
}
```

**Response (204 No Content):** No content on success.

**Errors:**
- 400: Status is required
- 404: Vulnerability not found or not owned by this user

---

## 7. Reconnaissance Routes

### POST /recon/scan

Run passive reconnaissance scan against an authorized target.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `target`: Target host string

**Response (200 OK):**

```json
{
  "id": "string",
  "target": "string",
  "owner_id": "string",
  "created_at": "datetime",
  "dns_record_count": 0,
  "has_ssl": true,
  "technology_count": 0,
  "http_status": 200,
  "findings_count": 0
}
```

**Errors:**
- 400: Target not authorized
- 500: Reconnaissance failed

### GET /recon

List all reconnaissance results owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):** Array of reconnaissance result objects.

### GET /recon/{result_id}

Get detailed reconnaissance results.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "id": "string",
  "target": "string",
  "ip_address": "string|null",
  "dns_records": [],
  "ssl_certificate": {...}|null,
  "web_technologies": [],
  "http_status": 200,
  "http_status_category": "success",
  "security_headers": {},
  "missing_security_headers": [],
  "findings": [],
  "owner_id": "string",
  "created_at": "datetime"
}
```

### GET /recon/{result_id}/dns

Get DNS records from a reconnaissance result.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "record_type": "A|AAAA|MX|TXT|NS|CNAME",
    "name": "string",
    "value": "string",
    "ttl": 0,
    "asset_id": "string",
    "discovered_at": "datetime"
  }
]
```

### GET /recon/{result_id}/ssl

Get SSL certificate from a reconnaissance result.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "id": "string",
  "domain": "string",
  "issuer": "string",
  "subject": "string",
  "expiration_date": "datetime|null",
  "is_valid": true,
  "days_until_expiry": 30,
  "asset_id": "string",
  "discovered_at": "datetime"
}
```

### GET /recon/{result_id}/technologies

Get detected web technologies.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "name": "string",
    "version": "string|null",
    "confidence": 0.0,
    "evidence": "string",
    "asset_id": "string",
    "discovered_at": "datetime"
  }
]
```

### GET /recon/assets

List all assets owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "name": "string",
    "asset_type": "domain|ip_address|certificate|service",
    "description": "string",
    "owner_id": "string",
    "created_at": "datetime",
    "updated_at": "datetime"
  }
]
```

### GET /recon/assets/{asset_type}

List assets by type.

**Headers:** `Authorization: Bearer <token>`

**Path Parameters:**
- `asset_type`: domain|ip_address|certificate|service

**Response (200 OK):** Array of assets filtered by type.

### GET /recon/assets/graph

Get asset relationship graph.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "nodes": [
    {
      "id": "string",
      "label": "string",
      "type": "domain|ip_address|certificate|service",
      "description": "string"
    }
  ],
  "edges": [
    {
      "id": "string",
      "source": "string",
      "target": "string",
      "label": "resolves_to|has_certificate|runs_service",
      "description": "string"
    }
  ]
}
```

---

## 8. AI Assistant Routes

### GET /ai/connection

Check AI provider connection status.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "connected": true,
  "zap_version": null,
  "api_url": "https://api.openai.com/v1",
  "error_message": null,
  "last_checked": "datetime"
}
```

### POST /ai/chat

Send a message to the AI assistant.

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

```json
{
  "message": "string (1-4000 chars)",
  "conversation_id": "string|null",
  "target": "string|null",
  "include_evidence": true,
  "include_target_context": true
}
```

**Response (200 OK):**

```json
{
  "message": "string",
  "conversation_id": "string",
  "message_id": "string",
  "token_count": 0,
  "provider": "openai",
  "model": "gpt-3.5-turbo",
  "redacted_fields": [],
  "warnings": []
}
```

**Errors:**
- 401: Invalid API key
- 429: Rate limit exceeded
- 503: Provider unavailable
- 500: Provider error

### POST /ai/conversations

Create a new AI conversation.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `title`: Conversation title
- `target`: Optional target host for context

**Response (201 Created):**

```json
{
  "id": "string",
  "title": "string",
  "target": "string|null",
  "status": "active",
  "owner_id": "string",
  "created_at": "datetime",
  "updated_at": "datetime",
  "message_count": 0
}
```

### GET /ai/conversations

List all AI conversations owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):** Array of conversation objects.

### GET /ai/conversations/{conversation_id}

Get a conversation with its messages.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "id": "string",
  "title": "string",
  "target": "string|null",
  "status": "active",
  "owner_id": "string",
  "created_at": "datetime",
  "updated_at": "datetime",
  "messages": [
    {
      "id": "string",
      "conversation_id": "string",
      "role": "user|assistant",
      "content": "string",
      "token_count": 0,
      "created_at": "datetime"
    }
  ]
}
```

### DELETE /ai/conversations/{conversation_id}

Delete a conversation and its messages.

**Headers:** `Authorization: Bearer <token>`

**Response (204 No Content):** No content on success.

**Errors:**
- 404: Conversation not found or not owned by this user

### GET /ai/suggested-questions

Get suggested questions based on existing security findings.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "question": "string",
    "category": "string",
    "related_findings": []
  }
]
```

### GET /ai/token-usage

Get AI token usage statistics.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
{
  "input_tokens": 0,
  "output_tokens": 0,
  "total_tokens": 0,
  "request_count": 0,
  "last_request_at": "datetime|null"
}
```

---

## 9. Reporting Routes

### POST /reports/generate

Generate a security assessment report.

**Headers:** `Authorization: Bearer <token>`

**Request Body:**

```json
{
  "title": "string (1-200 chars)",
  "report_type": "vulnerability|assessment|comprehensive|executive",
  "report_format": "pdf|html|csv|json",
  "target": "string|null",
  "include_evidence": true,
  "include_remediation": true,
  "date_range_days": 30
}
```

**Response (201 Created):**

```json
{
  "id": "string",
  "title": "string",
  "report_type": "string",
  "report_format": "string",
  "target": "string|null",
  "owner_id": "string",
  "status": "pending",
  "created_at": "datetime",
  "vulnerability_count": 0,
  "findings_by_severity": {}
}
```

**Errors:**
- 400: Invalid request data
- 500: Report generation failed

### GET /reports

List all reports owned by the current user.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):**

```json
[
  {
    "id": "string",
    "title": "string",
    "report_type": "string",
    "report_format": "string",
    "target": "string|null",
    "owner_id": "string",
    "status": "pending|generating|completed|failed",
    "file_path": "string|null",
    "file_size": 0,
    "created_at": "datetime",
    "updated_at": "datetime",
    "completed_at": "datetime|null",
    "error_message": "string|null",
    "vulnerability_count": 0,
    "findings_by_severity": {}
  }
]
```

### GET /reports/{report_id}

Get report details.

**Headers:** `Authorization: Bearer <token>`

**Response (200 OK):** Same report object.

**Errors:**
- 404: Report not found or not owned by this user

### GET /reports/{report_id}/download

Download a generated report file.

**Headers:** `Authorization: Bearer <token>`

**Response:** Binary file with `Content-Disposition: attachment` header.

**Errors:**
- 404: Report not found, not owned, or file not available

### DELETE /reports/{report_id}

Delete a report and its associated file.

**Headers:** `Authorization: Bearer <token>`

**Response (204 No Content):** No content on success.

**Errors:**
- 404: Report not found or not owned by this user

### GET /reports/analytics/summary

Get analytics summary.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `days`: Number of days to look back (default: 30)

**Response (200 OK):**

```json
{
  "total_vulnerabilities": 0,
  "total_assessments": 0,
  "severity_distribution": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0,
    "info": 0,
    "total": 0
  },
  "trend_analysis": {
    "period": "daily",
    "data_points": [],
    "total_assessments": 0,
    "total_vulnerabilities": 0
  },
  "remediation_progress": {
    "total_vulnerabilities": 0,
    "resolved": 0,
    "in_progress": 0,
    "open": 0,
    "false_positive": 0,
    "completion_percentage": 0.0
  },
  "top_targets": [],
  "recent_activity": []
}
```

### GET /reports/analytics/severity-distribution

Get vulnerability severity distribution.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `days`: Number of days to look back

**Response (200 OK):**

```json
{
  "critical": {"count": 0, "percentage": 0.0},
  "high": {"count": 0, "percentage": 0.0},
  "medium": {"count": 0, "percentage": 0.0},
  "low": {"count": 0, "percentage": 0.0},
  "info": {"count": 0, "percentage": 0.0},
  "total": 0
}
```

### GET /reports/analytics/trends

Get historical trend analysis.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `period`: daily|weekly|monthly (default: weekly)
- `days`: Number of days to look back (default: 90)

**Response (200 OK):**

```json
{
  "period": "weekly",
  "data_points": [
    {
      "date": "2026-01-01",
      "count": 5,
      "critical": 0,
      "high": 1,
      "medium": 2,
      "low": 1,
      "info": 1
    }
  ],
  "total_assessments": 10,
  "total_vulnerabilities": 25
}
```

### GET /reports/analytics/comparison

Get assessment comparison for the same target.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `target`: Target host to compare
- `days`: Number of days to look back

**Response (200 OK):**

```json
{
  "target": "string",
  "assessments": [
    {
      "date": "string",
      "total": 0,
      "new": 0,
      "recurring": 0,
      "resolved": 0,
      "titles": []
    }
  ],
  "vulnerability_count_trend": [0, 5, 3, 8],
  "new_vulnerabilities": 5,
  "resolved_vulnerabilities": 2,
  "recurring_vulnerabilities": 1
}
```

### GET /reports/analytics/remediation-progress

Get remediation progress tracking data.

**Headers:** `Authorization: Bearer <token>`

**Query Parameters:**
- `days`: Number of days to look back

**Response (200 OK):**

```json
{
  "total_vulnerabilities": 0,
  "resolved": 0,
  "in_progress": 0,
  "open": 0,
  "false_positive": 0,
  "completion_percentage": 0.0
}
```

---

## Error Response Formats

### 400 Bad Request

```json
{
  "error": "Error description"
}
```

### 401 Unauthorized

```json
{
  "error": "Not authenticated"
}
```

### 403 Forbidden

```json
{
  "error": "Insufficient permissions"
}
```

### 404 Not Found

```json
{
  "error": "Resource not found"
}
```

### 422 Unprocessable Entity

```json
{
  "detail": [
    {
      "loc": ["body", "field"],
      "msg": "field required",
      "type": "value_error.missing"
    }
  ]
}
```

### 429 Too Many Requests

```json
{
  "error": "Rate limit exceeded. Please try again later."
}
```

### 500 Internal Server Error

```json
{
  "error": "internal server error"
}
```

### 503 Service Unavailable

```json
{
  "error": "Database unavailable"
}
```

---

## Rate Limits

| Endpoint Type | Limit | Window |
|--------------|-------|--------|
| All authenticated endpoints | 60 requests | 60 seconds |
| AI chat endpoint | 20 requests | 60 seconds |

---

## Security

- All authenticated endpoints require a valid JWT Bearer token
- Tokens are obtained via `/auth/login`
- Resource ownership is enforced on all data endpoints
- Rate limiting is applied per user ID
- Sensitive data is redacted in API responses
- No credentials are returned in API responses
